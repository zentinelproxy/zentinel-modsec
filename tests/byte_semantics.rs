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
