//! `@rx` anchors at line boundaries, as ModSecurity v3 compiles it.
//!
//! libmodsecurity builds `@rx` with PCRE's MULTILINE flag unless it was
//! configured with `MODSEC_REGEX_DOLLAR_ENDONLY` (`src/operators/rx.cc`), so
//! `^` and `$` match at the start and end of every line of a value. `\A` and
//! `\z` still anchor to the whole value. A newline is a line feed, PCRE's
//! default: a carriage return ends no line.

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

fn fires(rule: &str, uri: &str) -> bool {
    get(rule, uri).iter().any(|id| id == "1")
}

#[test]
fn a_caret_matches_after_a_newline() {
    let rule = "SecRule ARGS \"@rx ^foo\" \"id:1,phase:2,pass\"";
    assert!(fires(rule, "/?a=bar%0Afoo"));
    assert!(!fires(rule, "/?a=barfoo"));
}

#[test]
fn a_dollar_matches_before_a_newline() {
    let rule = "SecRule ARGS \"@rx bar$\" \"id:1,phase:2,pass\"";
    assert!(fires(rule, "/?a=bar%0Abaz"));
    assert!(!fires(rule, "/?a=barbaz"));
}

#[test]
fn a_carriage_return_ends_no_line() {
    assert!(!fires(
        "SecRule ARGS \"@rx foo$\" \"id:1,phase:2,pass\"",
        "/?a=foo%0D%0Abar"
    ));
    assert!(!fires(
        "SecRule ARGS \"@rx ^bar\" \"id:1,phase:2,pass\"",
        "/?a=foo%0Dbar"
    ));
}

#[test]
fn value_anchors_still_anchor_to_the_whole_value() {
    assert!(!fires(
        "SecRule ARGS \"@rx \\Afoo\" \"id:1,phase:2,pass\"",
        "/?a=bar%0Afoo"
    ));
    assert!(!fires(
        "SecRule ARGS \"@rx bar\\z\" \"id:1,phase:2,pass\"",
        "/?a=bar%0Abaz"
    ));
}

#[test]
fn an_expanded_pattern_anchors_at_lines_too() {
    let rules = "SecAction \"id:2,phase:1,pass,nolog,setvar:tx.word=foo\"\n\
        SecRule ARGS \"@rx ^%{tx.word}\" \"id:1,phase:2,pass\"";
    assert!(fires(rules, "/?a=bar%0Afoo"));
}

/// PCRE's multi-line `^` does not match after a newline that ends the value
/// (pcre2test: `/^$/m` finds no match in `a\n`), so an allow-list anchored
/// with `^...$` has no empty last line to accept.
#[test]
fn a_caret_does_not_match_after_a_newline_that_ends_the_value() {
    let allow_list = "SecRule ARGS:id \"!@rx ^[a-z0-9]*$\" \"id:1,phase:2,pass\"";
    assert!(fires(allow_list, "/?id=1%20or%201=1%0A"));
    assert!(!fires(allow_list, "/?id=abc%0A"));
    // A match found (no groups), and one captured (with groups)
    assert!(!fires(
        "SecRule ARGS \"@rx ^$\" \"id:1,phase:2,pass\"",
        "/?a=x%0A"
    ));
    assert!(!fires(
        "SecRule ARGS \"@rx (^)$\" \"id:1,phase:2,pass,capture\"",
        "/?a=x%0A"
    ));
    assert!(fires(
        "SecRule ARGS \"@rx ^$\" \"id:1,phase:2,pass\"",
        "/?a=x%0A%0Ay"
    ));
}

/// The empty match after the final newline still counts where something other
/// than `^` allows it: PCRE finds `/^$|\z/m` in `ab\n` at its end.
#[test]
fn an_empty_match_at_the_end_still_counts_without_a_caret() {
    assert!(fires(
        "SecRule ARGS \"@rx ^$|\\z\" \"id:1,phase:2,pass\"",
        "/?a=ab%0A"
    ));
    assert!(fires(
        "SecRule ARGS \"@rx (^)|($)\" \"id:1,phase:2,pass,capture\"",
        "/?a=ab%0A"
    ));
}
