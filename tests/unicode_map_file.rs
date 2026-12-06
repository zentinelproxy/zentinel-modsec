//! `SecUnicodeMapFile <file> <code page>` loads the code page's section of a
//! unicode map, which `t:urlDecodeUni` consults for every `%uXXXX`, as in
//! ModSecurity v3 (`ConfigUnicodeMap::loadConfig` in
//! `src/rules_set_properties.cc`, `src/actions/transformations/url_decode_uni.cc`).

mod common;

use std::path::Path;
use zentinel_modsec::ModSecurity;

/// Two code pages in the format of ModSecurity's `unicode.mapping`: a
/// section starts with the code page number and its name, and lists
/// `code:byte` pairs in hex.
const MAP: &str = "\
(MAC - Roman)

1250  (ANSI - Central Europe)
2019:41 00c0:41

20127 (US-ASCII)
2019:27 00c0:41

20261 (T.61)
2019:42
";

/// Rules that report the byte `t:urlDecodeUni` makes of `ARGS:q`. Rule 1
/// stands before the directive: the map is the rule set's, wherever the
/// directive is.
const RULES: &str = "\
SecRuleEngine On
SecRule ARGS:q \"@streq '\" \"id:1,phase:1,pass,t:urlDecodeUni\"
SecUnicodeMapFile unicode.mapping CODEPAGE
SecRule ARGS:q \"@streq A\" \"id:2,phase:1,pass,t:urlDecodeUni\"
SecRule ARGS:q \"@streq B\" \"id:3,phase:1,pass,t:urlDecodeUni\"
SecRule ARGS:q \"@streq .\" \"id:4,phase:1,pass,t:urlDecodeUni\"
";

/// Write the map and a rule file beside it, the directive naming the map
/// relative to the rule file, and load the rule file from another
/// directory.
fn try_load(map: Option<&str>, code_page: &str) -> (zentinel_modsec::Result<ModSecurity>, String) {
    let dir = tempfile::tempdir().unwrap();
    if let Some(map) = map {
        std::fs::write(dir.path().join("unicode.mapping"), map).unwrap();
    }
    let rules = dir.path().join("rules.conf");
    std::fs::write(&rules, RULES.replace("CODEPAGE", code_page)).unwrap();
    common::capture_log(|| ModSecurity::from_file(path(&rules)))
}

fn load(map: Option<&str>, code_page: &str) -> (ModSecurity, String) {
    let (loaded, log) = try_load(map, code_page);
    (loaded.expect("the rules load"), log)
}

/// The error a configuration that v3 refuses fails to load with.
fn load_error(map: Option<&str>, code_page: &str) -> String {
    match try_load(map, code_page).0 {
        Ok(_) => panic!("the rules load"),
        Err(error) => error.to_string(),
    }
}

fn path(p: &Path) -> &str {
    p.to_str().unwrap()
}

fn matched(engine: &ModSecurity, q: &str) -> Vec<String> {
    let mut tx = engine.new_transaction();
    tx.process_uri(&format!("/?q={q}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn the_code_page_section_maps_percent_u_escapes() {
    let (engine, log) = load(Some(MAP), "20127");
    assert!(!log.contains("WARN"), "{log}");
    assert_eq!(matched(&engine, "%u2019"), ["1"]);
    assert_eq!(matched(&engine, "%U00C0"), ["2"]);
}

#[test]
fn the_section_ends_at_the_next_code_page() {
    let (engine, _) = load(Some(MAP), "1250");
    assert_eq!(matched(&engine, "%u2019"), ["2"]);
}

/// v3 maps the full stops of RFC 3490 section 3.1 whatever the code page.
#[test]
fn full_stops_are_mapped_whatever_the_code_page() {
    for code_page in ["20127", "1250"] {
        let (engine, _) = load(Some(MAP), code_page);
        for stop in ["%u3002", "%uff0e", "%uFF61"] {
            assert_eq!(matched(&engine, stop), ["4"], "{code_page} {stop}");
        }
    }
}

/// A code page the file does not list maps nothing but the full stops, as
/// in v3, and is reported.
#[test]
fn a_code_page_the_file_does_not_list_maps_only_the_full_stops() {
    let (engine, log) = load(Some(MAP), "437");
    assert!(log.contains("WARN") && log.contains("437"), "{log}");
    assert_eq!(matched(&engine, "%u3002"), ["4"]);
    assert!(matched(&engine, "%u2019").is_empty());
}

/// v3 refuses the configuration when the file cannot be read
/// (`ConfigUnicodeMap::loadConfig` in `src/rules_set_properties.cc`), so a
/// typo in the path cannot silently leave `t:urlDecodeUni` without a map.
#[test]
fn a_missing_map_file_fails_the_load() {
    let error = load_error(None, "20127");
    assert!(
        error.contains("SecUnicodeMapFile: cannot read")
            && error.contains("unicode.mapping")
            && error.contains("rules.conf:"),
        "{error}"
    );
}

#[test]
fn an_empty_map_file_fails_the_load() {
    let error = load_error(Some(""), "20127");
    assert!(
        error.contains("SecUnicodeMapFile: cannot read")
            && error.contains("unicode.mapping")
            && error.contains("empty"),
        "{error}"
    );
}

/// v3's parser refuses a directive without a code page or whose code page is
/// no number (`seclang-parser.yy`, `seclang-scanner.ll`).
#[test]
fn a_directive_without_a_numeric_code_page_fails_the_load() {
    for code_page in ["", "US-ASCII", "20127x"] {
        let error = load_error(Some(MAP), code_page);
        assert!(
            error.contains("SecUnicodeMapFile") && error.contains("code page"),
            "{code_page}: {error}"
        );
    }
}

/// A `t:urlDecodeUni` that `SecRuleUpdateActionById` adds consults the map
/// too: v3 runs the update's transformations with the rule's own, through
/// the same transaction and its rule set's map (`executeTransformations` in
/// `src/rule_with_actions.cc`).
#[test]
fn a_url_decode_uni_added_by_an_update_uses_the_map() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("unicode.mapping"), MAP).unwrap();
    let rules = dir.path().join("rules.conf");
    std::fs::write(
        &rules,
        "SecRuleEngine On\n\
         SecUnicodeMapFile unicode.mapping 20127\n\
         SecRule ARGS:q \"@streq '\" \"id:5,phase:1,pass\"\n\
         SecRuleUpdateActionById 5 \"t:urlDecodeUni\"\n",
    )
    .unwrap();
    let engine = ModSecurity::from_file(path(&rules)).expect("the rules load");
    assert_eq!(matched(&engine, "%u2019"), ["5"]);
}

/// A code point the map leaves out is decoded as without a map, to its low
/// byte (url_decode_uni.cc:83-98).
#[test]
fn a_code_point_the_map_leaves_out_keeps_its_low_byte() {
    let (engine, _) = load(Some(MAP), "20127");
    assert_eq!(matched(&engine, "%u4f41"), ["2"]);
    assert_eq!(matched(&engine, "%u2042"), ["3"]);
}
