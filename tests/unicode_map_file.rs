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
fn load(map: Option<&str>, code_page: &str) -> (ModSecurity, String) {
    let dir = tempfile::tempdir().unwrap();
    if let Some(map) = map {
        std::fs::write(dir.path().join("unicode.mapping"), map).unwrap();
    }
    let rules = dir.path().join("rules.conf");
    std::fs::write(&rules, RULES.replace("CODEPAGE", code_page)).unwrap();
    let (loaded, log) = common::capture_log(|| ModSecurity::from_file(path(&rules)));
    (loaded.expect("the rules load"), log)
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

/// v3 refuses the configuration when the file cannot be read. This engine
/// skipped the directive before it knew it, and still loads such a
/// configuration, with a warning and no map.
#[test]
fn a_missing_map_file_is_reported_and_the_rules_still_load() {
    let (engine, log) = load(None, "20127");
    assert!(
        log.contains("WARN") && log.contains("unicode.mapping"),
        "{log}"
    );
    assert!(matched(&engine, "%u2019").is_empty());
    assert!(matched(&engine, "%u3002").is_empty());
}

#[test]
fn a_directive_without_a_code_page_is_reported_and_skipped() {
    let (engine, log) = load(Some(MAP), "");
    assert!(
        log.contains("WARN") && log.contains("numeric code page"),
        "{log}"
    );
    assert!(matched(&engine, "%u2019").is_empty());
}

/// A code point the map leaves out is decoded as without a map, to its low
/// byte (url_decode_uni.cc:83-98).
#[test]
fn a_code_point_the_map_leaves_out_keeps_its_low_byte() {
    let (engine, _) = load(Some(MAP), "20127");
    assert_eq!(matched(&engine, "%u4f41"), ["2"]);
    assert_eq!(matched(&engine, "%u2042"), ["3"]);
}
