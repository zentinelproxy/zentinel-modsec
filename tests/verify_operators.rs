//! `@verifyCC` finds a number as ModSecurity v3 does: its argument is a
//! regular expression that finds candidates, and the first candidate that
//! passes the operator's check is the match. With `capture` it is `TX:0`.

mod common;

use zentinel_modsec::ModSecurity;

/// Whether `@<operator> <pattern>` matches the argument `a=<value>`, and
/// the `TX:0` it captures.
fn run(operator: &str, pattern: &str, value: &str) -> (bool, Option<String>) {
    let rules = format!(
        "SecRuleEngine DetectionOnly\n\
         SecRule ARGS:a \"@{operator} {pattern}\" \"id:1,phase:2,pass,capture,t:none\"\n"
    );
    let modsec = ModSecurity::from_string(&rules).expect("rules load");
    let mut tx = modsec.new_transaction();
    tx.process_uri(&format!("/?a={value}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let matched = tx.matched_rules().iter().any(|id| id == "1");
    (matched, tx.tx().values("0").first().cloned())
}

// @verifyCC (src/operators/verify_cc.cc): the pattern runs from every
// offset of the value in turn, and a match passes with the Luhn check.

fn verify_cc(pattern: &str, value: &str) -> (bool, Option<String>) {
    run("verifyCC", pattern, value)
}

const DIGITS: &str = r"\b\d{13,16}\b";
const GROUPED: &str = r"(?:\d{4}[- ]?){3}\d{4}";

#[test]
fn a_card_number_that_passes_the_luhn_check_matches() {
    for number in [
        "4111111111111111", // Visa
        "4012888888881881", // Visa
        "5555555555554444", // Mastercard
        "6011111111111117", // Discover
        "378282246310005",  // American Express, 15 digits
    ] {
        assert_eq!(
            verify_cc(DIGITS, number),
            (true, Some(number.to_owned())),
            "{number}"
        );
    }
}

#[test]
fn a_card_number_that_fails_the_luhn_check_does_not_match() {
    for number in ["4111111111111112", "5555555555554440", "1234567890123"] {
        assert_eq!(verify_cc(DIGITS, number), (false, None), "{number}");
    }
    assert_eq!(verify_cc(DIGITS, "no-card-here"), (false, None));
    assert_eq!(verify_cc(DIGITS, ""), (false, None));
}

#[test]
fn card_separators_the_pattern_takes_are_skipped_by_the_check() {
    for number in [
        "4111-1111-1111-1111",
        "4111%201111%201111%201111",
        "5555-5555-5555-4444",
    ] {
        let (matched, captured) = verify_cc(GROUPED, number);
        assert!(matched, "{number}");
        assert_eq!(captured.unwrap(), number.replace("%20", " "));
    }
    assert_eq!(verify_cc(GROUPED, "4111-1111-1111-1112"), (false, None));
}

#[test]
fn the_card_is_found_after_a_number_that_fails() {
    assert_eq!(
        verify_cc(DIGITS, "order%204111111111111112%20card%204111111111111111"),
        (true, Some("4111111111111111".to_owned()))
    );
}

#[test]
fn a_card_match_from_every_offset_is_checked() {
    // The first match, from offset 0, is 9411111111111111 and fails the
    // check. A search going on after it would find no other; v3 searches
    // again from offset 1 and finds 4111111111111111.
    assert_eq!(
        verify_cc(r"\d{16}", "94111111111111111"),
        (true, Some("4111111111111111".to_owned()))
    );
}

#[test]
fn an_unbounded_pattern_finds_a_card_inside_a_longer_number() {
    // From offset 3 of 4111111111111112, `\d{13,16}` finds 1111111111112,
    // which passes the check: v3 reports it, and so does this engine.
    assert_eq!(
        verify_cc(r"\d{13,16}", "4111111111111112"),
        (true, Some("1111111111112".to_owned()))
    );
}

#[test]
fn caret_and_dollar_match_at_line_breaks_in_verify_cc() {
    // v3 compiles the pattern with PCRE2_MULTILINE
    assert_eq!(
        verify_cc(r"^\d{16}$", "ref%0a4111111111111111%0aend"),
        (true, Some("4111111111111111".to_owned()))
    );
}

#[test]
fn a_negated_verify_cc_matches_a_value_without_a_card() {
    let rules = "SecRuleEngine DetectionOnly\n\
                 SecRule ARGS:a \"!@verifyCC \\b\\d{13,16}\\b\" \"id:2,phase:2,pass,t:none\"\n";
    let modsec = ModSecurity::from_string(rules).unwrap();
    for (value, expected) in [("4111111111111111", false), ("4111111111111112", true)] {
        let mut tx = modsec.new_transaction();
        tx.process_uri(&format!("/?a={value}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(!tx.matched_rules().is_empty(), expected, "{value}");
    }
}

/// The operators this file covers
const OPERATORS: &[&str] = &["verifyCC"];

#[test]
fn a_pattern_the_engine_cannot_compile_is_reported_and_never_matches() {
    for operator in OPERATORS {
        // PCRE takes the look-behind; the `regex` crate does not
        let rules = format!(
            "SecRuleEngine DetectionOnly\n\
             SecRule ARGS:a \"!@{operator} (?<!\\d)\\d{{9}}\" \"id:3,phase:2,pass,t:none\"\n"
        );
        let (loaded, log) = common::capture_log(|| ModSecurity::from_string(&rules));
        let modsec = loaded.expect("the rest of the ruleset loads");
        assert!(
            log.contains("rule_id=3") && log.contains("can never match"),
            "{operator}: {log}"
        );
        let mut tx = modsec.new_transaction();
        tx.process_uri("/?a=x", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert!(tx.matched_rules().is_empty(), "{operator}");
    }
}
