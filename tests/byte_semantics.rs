//! Request bytes as ModSecurity sees them.
//!
//! libmodsecurity v3 decodes and matches bytes. These tests drive CRS-shaped
//! rules through a transaction and check that values which are not UTF-8,
//! decoded paths, byte-oriented patterns and multipart framing reach the
//! rules as they reach ModSecurity's.

use zentinel_modsec::ModSecurity;

/// Run a GET through both request phases; the IDs of the rules that matched.
fn get(rules: &str, uri: &str) -> Vec<String> {
    let m = ModSecurity::from_string(&format!("SecRuleEngine DetectionOnly\n{rules}"))
        .expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

/// Run a POST with `body` through both request phases; the IDs of the rules
/// that matched.
fn post(rules: &str, content_type: &str, body: &[u8]) -> Vec<String> {
    let m = ModSecurity::from_string(&format!(
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n{rules}"
    ))
    .expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.add_request_header("Content-Type", content_type).unwrap();
    tx.add_request_header("Content-Length", &body.len().to_string())
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

fn matched(ids: &[String], id: &str) -> bool {
    ids.iter().any(|i| i == id)
}

// ---------------------------------------------------------------------------
// @validateUtf8Encoding sees bytes that are not UTF-8
// ---------------------------------------------------------------------------

/// CRS 920250, as the corpus configures it.
const RULE_920250: &str = "SecRule REQUEST_FILENAME|ARGS|ARGS_NAMES \"@validateUtf8Encoding\" \
     \"id:920250,phase:2,pass,t:none\"";

#[test]
fn an_overlong_slash_in_an_argument_is_invalid_utf8() {
    assert!(matched(&get(RULE_920250, "/?a=%c0%af"), "920250"));
    assert!(matched(&get(RULE_920250, "/?%c0%af=1"), "920250"));
}

#[test]
fn a_truncated_sequence_in_a_form_body_is_invalid_utf8() {
    let ids = post(
        RULE_920250,
        "application/x-www-form-urlencoded",
        b"name=caf%c3",
    );
    assert!(matched(&ids, "920250"));
}

#[test]
fn raw_invalid_bytes_in_a_form_body_are_invalid_utf8() {
    let ids = post(
        RULE_920250,
        "application/x-www-form-urlencoded",
        b"name=\xff\xfe",
    );
    assert!(matched(&ids, "920250"));
}

#[test]
fn valid_utf8_passes() {
    assert!(!matched(&get(RULE_920250, "/?a=caf%c3%a9"), "920250"));
    assert!(!matched(&get(RULE_920250, "/?a=%e2%80%99"), "920250"));
}

#[test]
fn byte_range_judges_the_byte_itself() {
    let rule = "SecRule ARGS \"@validateByteRange 1-255\" \"id:1,phase:2,pass,t:none\"";
    assert!(!matched(&get(rule, "/?a=%ff"), "1"));
    let rule = "SecRule ARGS \"@validateByteRange 1-254\" \"id:2,phase:2,pass,t:none\"";
    assert!(matched(&get(rule, "/?a=%ff"), "2"));
}

// ---------------------------------------------------------------------------
// t:urlDecode decodes a value whose result is not UTF-8
// ---------------------------------------------------------------------------

/// Run a GET with one extra request header; the IDs of the rules that matched.
fn get_with_header(rules: &str, name: &str, value: &str) -> Vec<String> {
    let m = ModSecurity::from_string(&format!("SecRuleEngine DetectionOnly\n{rules}"))
        .expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.add_request_header(name, value).unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn url_decoding_does_not_stop_at_a_byte_that_is_not_utf8() {
    // CRS-shaped: a header URL-decoded before an XSS pattern
    let rule = "SecRule REQUEST_HEADERS:Referer \"@rx (?i)<script[^>]*>\" \
         \"id:941100,phase:1,pass,t:none,t:urlDecode\"";
    let ids = get_with_header(rule, "Referer", "%3Cscript%3Ealert(1)%3C/script%3E%ff");
    assert!(matched(&ids, "941100"));
    let rule = rule.replace("t:urlDecode", "t:urlDecodeUni");
    let ids = get_with_header(&rule, "Referer", "%ff%3Cscript%3E");
    assert!(matched(&ids, "941100"));
}

#[test]
fn url_decoded_invalid_utf8_is_seen_by_validate_utf8_encoding() {
    let rule = "SecRule REQUEST_HEADERS:X-Path \"@validateUtf8Encoding\" \
         \"id:1,phase:1,pass,t:none,t:urlDecode\"";
    assert!(matched(
        &get_with_header(rule, "X-Path", "..%c0%af..%c0%af"),
        "1"
    ));
    assert!(!matched(&get_with_header(rule, "X-Path", "caf%c3%a9"), "1"));
}

#[test]
fn url_decoding_turns_plus_into_a_space() {
    // As v3's t:urlDecode and t:urlDecodeUni do; CRS 932200 reads a command's
    // arguments after t:urlDecodeUni
    for t in ["t:urlDecode", "t:urlDecodeUni"] {
        let rule = format!(
            "SecRule REQUEST_HEADERS:X-Cmd \"@rx cat /etc/passwd\" \"id:1,phase:1,pass,t:none,{t}\""
        );
        assert!(
            matched(&get_with_header(&rule, "X-Cmd", "cat+/etc/passwd"), "1"),
            "{t}"
        );
    }
}

// ---------------------------------------------------------------------------
// The path variables are URI-decoded, as processURI sets them
// ---------------------------------------------------------------------------

#[test]
fn request_filename_is_uri_decoded() {
    // CRS-shaped: 932130 reads REQUEST_FILENAME with no URL decoding of its own
    let rule =
        "SecRule REQUEST_FILENAME \"@rx \\$\\(\" \"id:932130,phase:2,pass,t:none,t:cmdLine\"";
    assert!(matched(&get(rule, "/path/%24%28id%29"), "932130"));
}

#[test]
fn path_variables_are_decoded_and_raw_ones_are_not() {
    let rules = "SecRule REQUEST_FILENAME \"@streq /a b/$(id)+x\" \"id:1,phase:1,pass,t:none\"\n\
         SecRule REQUEST_BASENAME \"@streq $(id)+x\" \"id:2,phase:1,pass,t:none\"\n\
         SecRule REQUEST_URI \"@streq /a b/$(id)+x?q=%zz&r=?\" \"id:3,phase:1,pass,t:none\"\n\
         SecRule REQUEST_URI_RAW \"@streq /a%20b/%24%28id%29+x?q=%zz&r=%3f#frag\" \"id:4,phase:1,pass,t:none\"\n\
         SecRule QUERY_STRING \"@streq q=%zz&r=%3f\" \"id:5,phase:1,pass,t:none\"\n\
         SecRule REQUEST_LINE \"@contains %24%28id%29\" \"id:6,phase:1,pass,t:none\"";
    let ids = get(rules, "/a%20b/%24%28id%29+x?q=%zz&r=%3f#frag");
    assert_eq!(ids, ["1", "2", "3", "4", "5", "6"]);
}

#[test]
fn a_decoded_question_mark_does_not_end_the_path() {
    let rule = "SecRule REQUEST_FILENAME \"@streq /a?b.php\" \"id:1,phase:1,pass,t:none\"";
    assert!(matched(&get(rule, "/a%3fb.php?x=1"), "1"));
}

#[test]
fn request_uri_of_an_absolute_form_uri_starts_at_its_path() {
    let rules = "SecRule REQUEST_URI \"@streq /p/<x>?a=1\" \"id:1,phase:1,pass,t:none\"\n\
         SecRule REQUEST_URI_RAW \"@beginsWith http://example.com/\" \"id:2,phase:1,pass,t:none\"";
    let ids = get(rules, "http://example.com/p/%3cx%3e?a=1");
    assert_eq!(ids, ["1", "2"]);
}

// ---------------------------------------------------------------------------
// @rx matches bytes, with DOTALL, as PCRE does for ModSecurity
// ---------------------------------------------------------------------------

#[test]
fn rx_byte_escapes_match_the_utf8_of_a_character() {
    // CRS 942432: its class names the UTF-8 bytes of ´ and ’
    let rule = r#"SecRule ARGS "@rx ((?:(?:[!-\+\-:->@\[\]\^`\{-~]|\x{c2}\x{b4}|\x{e2}\x80[\x98\x99])[^!-\+\-:->@\[\]\^`\{-~]*?){2})" "id:942432,phase:2,pass,t:none""#;
    assert!(matched(&get(rule, "/?a=x%e2%80%99y%e2%80%99z"), "942432"));
    assert!(!matched(&get(rule, "/?a=plain"), "942432"));
}

#[test]
fn rx_matches_bytes_that_are_not_utf8() {
    // CRS 944100-shaped: Java serialization magic bytes in a raw body
    let rule = r#"SecRule REQUEST_BODY "@rx \xac\xed\x00\x05" "id:944100,phase:2,pass,t:none""#;
    let ids = post(
        rule,
        "application/octet-stream",
        b"\xac\xed\x00\x05sr\x00\x0ejava.util.Map",
    );
    assert!(matched(&ids, "944100"));
}

#[test]
fn rx_dot_matches_a_newline() {
    let rule = r#"SecRule ARGS "@rx <script>.*</script>" "id:1,phase:2,pass,t:none""#;
    assert!(matched(
        &get(rule, "/?a=%3Cscript%3E%0Aalert(1)%3C/script%3E"),
        "1"
    ));
}

#[test]
fn rx_classes_and_case_folding_are_ascii() {
    let rule = r#"SecRule ARGS "@rx ^\w+$" "id:1,phase:2,pass,t:none""#;
    assert!(!matched(&get(rule, "/?a=caf%c3%a9"), "1"));
    let rule = r#"SecRule ARGS "@rx (?i)^k$" "id:2,phase:2,pass,t:none""#;
    assert!(
        !matched(&get(rule, "/?a=%e2%84%aa"), "2"),
        "U+212A KELVIN SIGN"
    );
    assert!(matched(&get(rule, "/?a=K"), "2"));
}

// ---------------------------------------------------------------------------
// MULTIPART_STRICT_ERROR and the MULTIPART_* flags
// ---------------------------------------------------------------------------

/// The rules modsecurity.conf-recommended ships for multipart bodies.
const RULES_200003: &str = "SecRule MULTIPART_STRICT_ERROR \"!@eq 0\" \
     \"id:200003,phase:2,t:none,log,pass\"\n\
     SecRule MULTIPART_UNMATCHED_BOUNDARY \"@eq 1\" \"id:200004,phase:2,t:none,log,pass\"";

const CRLF_BODY: &[u8] = b"--XyZ\r\n\
    Content-Disposition: form-data; name=\"field\"\r\n\
    \r\n\
    value\r\n\
    --XyZ--\r\n";

#[test]
fn a_well_formed_multipart_body_passes_strict_validation() {
    let ids = post(RULES_200003, "multipart/form-data; boundary=XyZ", CRLF_BODY);
    assert!(
        !matched(&ids, "200003") && !matched(&ids, "200004"),
        "{ids:?}"
    );
}

#[test]
fn strict_validation_fails_for_each_irregularity() {
    let lf: Vec<u8> = CRLF_BODY
        .split(|&b| b == b'\r')
        .flatten()
        .copied()
        .collect();
    let folded =
        b"--XyZ\r\nContent-Disposition: form-data;\r\n name=\"field\"\r\n\r\nv\r\n--XyZ--\r\n";
    let cases: [(&str, &str, Vec<u8>); 6] = [
        ("LF line endings", "multipart/form-data; boundary=XyZ", lf),
        (
            "data before the first boundary",
            "multipart/form-data; boundary=XyZ",
            [b"preamble\r\n".as_slice(), CRLF_BODY].concat(),
        ),
        (
            "data after the last boundary",
            "multipart/form-data; boundary=XyZ",
            [CRLF_BODY, b"trailer".as_slice()].concat(),
        ),
        (
            "a quoted boundary",
            "multipart/form-data; boundary=\"XyZ\"",
            CRLF_BODY.to_vec(),
        ),
        (
            "a missing semicolon",
            "multipart/form-data boundary=XyZ",
            CRLF_BODY.to_vec(),
        ),
        (
            "header folding",
            "multipart/form-data; boundary=XyZ",
            folded.to_vec(),
        ),
    ];
    for (what, content_type, body) in cases {
        let ids = post(RULES_200003, content_type, &body);
        assert!(matched(&ids, "200003"), "{what}: {ids:?}");
    }
}

#[test]
fn each_multipart_flag_is_its_own_variable() {
    let rules = "SecRule MULTIPART_LF_LINE \"@eq 1\" \"id:1,phase:2,pass,t:none\"\n\
         SecRule MULTIPART_CRLF_LF_LINES \"@eq 0\" \"id:2,phase:2,pass,t:none\"\n\
         SecRule MULTIPART_BOUNDARY_QUOTED \"@eq 0\" \"id:3,phase:2,pass,t:none\"\n\
         SecRule MULTIPART_DATA_BEFORE \"@eq 0\" \"id:4,phase:2,pass,t:none\"\n\
         SecRule MULTIPART_STRICT_ERROR \"@eq 1\" \"id:5,phase:2,pass,t:none\"\n\
         SecRule REQBODY_ERROR \"@eq 0\" \"id:6,phase:2,pass,t:none\"";
    let body = b"--XyZ\nContent-Disposition: form-data; name=\"a\"\n\nb\n--XyZ--\n";
    let ids = post(rules, "multipart/form-data; boundary=XyZ", body);
    assert_eq!(ids, ["1", "2", "3", "4", "5", "6"]);
}

#[test]
fn a_line_resembling_another_boundary_is_unmatched() {
    let body = b"--XyZ\r\n\
        Content-Disposition: form-data; name=\"a\"\r\n\
        \r\n\
        --Other\r\n\
        --XyZ--\r\n";
    let rules = format!(
        "{RULES_200003}\nSecRule MULTIPART_UNMATCHED_BOUNDARY \"!@eq 0\" \"id:1,phase:2,pass,t:none\""
    );
    let ids = post(&rules, "multipart/form-data; boundary=XyZ", body);
    // Not a strict error. v3 reports 2 once a later delimiter closes the
    // part, so 200004 (`@eq 1`) does not fire either.
    assert_eq!(ids, ["1"]);
}

#[test]
fn a_multipart_parse_error_is_a_body_error() {
    let rules = "SecRule REQBODY_ERROR \"!@eq 0\" \"id:200002,phase:2,pass,t:none\"\n\
         SecRule MULTIPART_STRICT_ERROR \"!@eq 0\" \"id:200003,phase:2,pass,t:none\"";
    let body = b"--XyZ\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nb\r\n--XyZ junk\r\n";
    let ids = post(rules, "multipart/form-data; boundary=XyZ", body);
    assert_eq!(ids, ["200002", "200003"]);
}

#[test]
fn the_multipart_flags_are_absent_without_a_multipart_body() {
    let ids = get(RULES_200003, "/?a=1");
    assert!(ids.is_empty(), "{ids:?}");
}
