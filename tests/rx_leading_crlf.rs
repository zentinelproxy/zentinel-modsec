//! A `\r\n` at the start of an `@rx` pattern is part of it (#199).
//!
//! ModSecurity v3 hands the argument to PCRE with its escapes
//! (`src/operators/rx.cc`). CRS 932301 and 932321 start with `\r\n`, to match
//! an SMTP or POP3 command on a line of its own.

use zentinel_modsec::ModSecurity;

fn denied(operator: &str, uri: &str) -> bool {
    let rules = format!(
        "SecRuleEngine On\n\
         SecRule ARGS:a \"{operator}\" \"id:1,phase:1,deny,status:403\"\n"
    );
    let modsec = ModSecurity::from_string(&rules).unwrap();
    let mut tx = modsec.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.intervention().is_some()
}

#[test]
fn pattern_with_leading_crlf_matches_only_after_crlf() {
    for operator in [r"@rx \r\nQUIT", r"\r\nQUIT"] {
        assert!(denied(operator, "/?a=x%0D%0AQUIT"), "{operator}");
        assert!(!denied(operator, "/?a=xQUIT"), "{operator}");
        assert!(!denied(operator, "/?a=x%0AQUIT"), "{operator}");
    }
}

#[test]
fn negated_pattern_with_leading_crlf() {
    let operator = r"!@rx \r\nQUIT";
    assert!(!denied(operator, "/?a=x%0D%0AQUIT"));
    assert!(denied(operator, "/?a=xQUIT"));
}

#[test]
fn pattern_with_crlf_further_in_is_unchanged() {
    assert!(denied(r"@rx x\r\nQUIT", "/?a=x%0D%0AQUIT"));
    assert!(!denied(r"@rx x\r\nQUIT", "/?a=xQUIT"));
}
