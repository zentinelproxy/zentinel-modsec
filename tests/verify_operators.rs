//! `@verifyCC`, `@verifySSN` and `@verifyCPF` find a number as ModSecurity
//! v3 does: the
//! argument is a regular expression that finds candidates, and the first
//! candidate that passes the operator's check is the match. With `capture`
//! it is `TX:0`.

mod common;

use zentinel_modsec::operators::{Operator, VerifyCpfOperator, VerifySsnOperator};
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

// @verifySSN (src/operators/verify_ssn.cc): the pattern is searched in each
// suffix of the value in turn, and every group of every match is a
// candidate, the last first. A candidate passes with nine digits that are
// not all one digit or one run, an area other than 000, 666 and 740 to 999,
// a group other than 00 and a serial other than 0000.

fn verify_ssn(pattern: &str, value: &str) -> (bool, Option<String>) {
    run("verifySSN", pattern, value)
}

const SSN: &str = r"\d{3}[- ]?\d{2}[- ]?\d{4}";

#[test]
fn a_valid_ssn_matches_with_or_without_separators() {
    for ssn in [
        "536-22-8726",
        "536228726",
        "536%2022%208726",
        "219-09-9999",
        "078-05-1120",
        "001-01-0001",
        "665-99-9999",
        "739-01-0001",
    ] {
        assert_eq!(
            verify_ssn(SSN, ssn),
            (true, Some(ssn.replace("%20", " "))),
            "{ssn}"
        );
    }
}

#[test]
fn an_ssn_v3_rules_out_does_not_match() {
    for ssn in [
        "000-12-3456", // area 000
        "666-12-3456", // area 666
        "740-12-3456", // area 740 and above
        "900-12-3456",
        "536-00-8726", // group 00
        "536-22-0000", // serial 0000
        "123-45-6789", // one ascending run
        "111-11-1111", // one digit
        "53-622-8726", // not the pattern
        "",
    ] {
        assert_eq!(verify_ssn(SSN, ssn), (false, None), "{ssn}");
    }
}

#[test]
fn an_ssn_candidate_needs_exactly_nine_digits() {
    // From offset 0 the pattern takes ten digits, which fail; from offset 1
    // it takes nine, which pass.
    assert_eq!(
        verify_ssn(r"\d{9,10}", "5362287261"),
        (true, Some("362287261".into()))
    );
    assert_eq!(verify_ssn(r"\d{10}", "5362287261"), (false, None));
}

#[test]
fn the_last_ssn_match_is_checked_first() {
    assert_eq!(
        verify_ssn(SSN, "536-22-8726%20and%20219-09-9999"),
        (true, Some("219-09-9999".to_owned()))
    );
}

#[test]
fn a_capture_group_is_a_candidate_before_its_match() {
    assert_eq!(
        verify_ssn(r"\D(\d{3}-\d{2}-\d{4})\D", "ssn:536-22-8726;"),
        (true, Some("536-22-8726".to_owned()))
    );
}

#[test]
fn caret_anchors_at_the_start_of_each_suffix() {
    // v3 searches the substring from each offset as a value of its own
    assert_eq!(
        verify_ssn(r"^\d{9}", "id536228726"),
        (true, Some("536228726".to_owned()))
    );
}

/// Whether `operator` finds nothing in `value` within `limit`. The search
/// runs on its own thread, so a slow one fails the test at the limit.
fn finds_nothing_within(
    operator: impl Operator + 'static,
    value: String,
    limit: std::time::Duration,
) -> bool {
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || sender.send(operator.execute(&value).matched));
    !receiver
        .recv_timeout(limit)
        .unwrap_or_else(|_| panic!("no result within {limit:?}"))
}

/// One megabyte of `text` repeated
fn megabyte_of(text: &str) -> String {
    text.repeat((1 << 20) / text.len())
}

/// `pattern`, between word boundaries, and at the start of each suffix:
/// the usual ways to write it
fn with_assertions_that_read_back(pattern: &str) -> [String; 3] {
    [
        pattern.to_owned(),
        format!(r"\b{pattern}\b"),
        format!("^{pattern}"),
    ]
}

/// Values of a megabyte where v3's loop would search every suffix to its
/// end: no digit, digits only, and lines whose candidates all fail.
fn large_values_without_a_number() -> [String; 3] {
    [
        megabyte_of("lorem ipsum dolor sit amet, "),
        megabyte_of("1"),
        megabyte_of("ref 000-12-3456, card 1111111111111111, cpf 111.111.111-11;\n"),
    ]
}

#[test]
fn a_large_value_is_searched_for_an_ssn_in_reasonable_time() {
    for pattern in with_assertions_that_read_back(SSN) {
        for value in large_values_without_a_number() {
            let operator = VerifySsnOperator::new(&pattern).unwrap();
            assert!(finds_nothing_within(operator, value, LIMIT), "{pattern}");
        }
    }
}

/// Far above the time these searches take, and far below the hours a
/// search of each suffix to its end takes for a megabyte
const LIMIT: std::time::Duration = std::time::Duration::from_secs(60);

#[test]
fn a_negated_verify_ssn_matches_a_value_without_an_ssn() {
    let rules = "SecRuleEngine DetectionOnly\n\
                 SecRule ARGS:a \"!@verifySSN \\d{3}-\\d{2}-\\d{4}\" \"id:2,phase:2,pass,t:none\"\n";
    let modsec = ModSecurity::from_string(rules).unwrap();
    for (value, expected) in [("536-22-8726", false), ("666-22-8726", true)] {
        let mut tx = modsec.new_transaction();
        tx.process_uri(&format!("/?a={value}"), "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();
        tx.process_request_body().unwrap();
        assert_eq!(!tx.matched_rules().is_empty(), expected, "{value}");
    }
}

// @verifyCPF (src/operators/verify_cpf.cc): candidates are found as for
// @verifySSN. A candidate passes when its first eleven digits are not one
// of v3's list of placeholder numbers and end in the two check digits of
// the first nine.

fn verify_cpf(pattern: &str, value: &str) -> (bool, Option<String>) {
    run("verifyCPF", pattern, value)
}

const CPF: &str = r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}";

#[test]
fn a_valid_cpf_matches_with_or_without_separators() {
    for cpf in [
        "529.982.247-25",
        "52998224725",
        "111.444.777-35",
        "390.533.447-05",
        "123.456.789-09",
        "000.000.001-91",
    ] {
        assert_eq!(verify_cpf(CPF, cpf), (true, Some(cpf.to_owned())), "{cpf}");
    }
}

#[test]
fn a_cpf_v3_rules_out_does_not_match() {
    for cpf in [
        "529.982.247-26", // second check digit
        "529.982.247-15", // first check digit
        "111.111.111-11", // placeholders
        "000.000.000-00",
        "012.345.678-90",
        "529.982.247",
        "",
    ] {
        assert_eq!(verify_cpf(CPF, cpf), (false, None), "{cpf}");
    }
}

#[test]
fn a_cpf_candidate_is_read_from_its_first_eleven_digits() {
    // Digits after the eleventh are not read
    assert_eq!(
        verify_cpf(r"\b\d{11,14}\b", "52998224725999"),
        (true, Some("52998224725999".to_owned()))
    );
}

#[test]
fn the_last_cpf_match_is_checked_first() {
    assert_eq!(
        verify_cpf(CPF, "529.982.247-25,111.444.777-35"),
        (true, Some("111.444.777-35".to_owned()))
    );
}

#[test]
fn a_large_value_is_searched_for_a_cpf_in_reasonable_time() {
    for pattern in with_assertions_that_read_back(CPF) {
        for value in large_values_without_a_number() {
            let operator = VerifyCpfOperator::new(&pattern).unwrap();
            assert!(finds_nothing_within(operator, value, LIMIT), "{pattern}");
        }
    }
}

/// The operators this file covers
const OPERATORS: &[&str] = &["verifyCC", "verifySSN", "verifyCPF"];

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
