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
