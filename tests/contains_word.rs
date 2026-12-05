//! `@containsWord` finds its argument only where no ASCII letter adjoins it,
//! as ModSecurity v3 does (operators/contains_word.cc).

use zentinel_modsec::operators::create_operator;
use zentinel_modsec::parser::OperatorName;
use zentinel_modsec::ModSecurity;

#[test]
fn a_word_matches_only_without_adjacent_ascii_letters() {
    for (word, input, matches) in [
        ("", "", true),
        ("", "report", true),
        ("report", "", false),
        ("report", "report", true),
        ("report", "reports", false),
        ("report", "xreport", false),
        ("report", "xreporty", false),
        ("report", "reports/report", true),
        ("report", "Report", false),
        ("report", "2report_3", true),
        ("report", "(report)", true),
        ("report", "\0report\u{1}", true),
        ("report", "\u{e9}report\u{e9}", true),
        ("--", "x---", true), // A later, overlapping occurrence is eligible.
    ] {
        let op = create_operator(OperatorName::ContainsWord, word).unwrap();
        let result = op.execute(input);
        assert_eq!(result.matched, matches, "{word:?} in {input:?}");
        assert_eq!(
            result.matched_value.as_deref(),
            matches.then_some(word),
            "{word:?} in {input:?}"
        );
    }
}

fn matched_rules(rules: &str, uri: &str) -> Vec<String> {
    let engine = ModSecurity::from_string(rules).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn rules_with_literal_negated_and_expanded_words() {
    let rules = r#"SecAction "id:1,phase:1,pass,nolog,setvar:tx.word=%{ARGS_GET.word}"
SecRule ARGS_GET:q "@containsWord label" "id:2,phase:2,pass"
SecRule ARGS_GET:q "!@containsWord label" "id:3,phase:2,pass"
SecRule ARGS_GET:q "@containsWord %{tx.word}" "id:4,phase:2,pass""#;
    assert_eq!(matched_rules(rules, "/?q=label_2&word=lab"), ["1", "2"]);
    assert_eq!(matched_rules(rules, "/?q=relabeled&word=lab"), ["1", "3"]);
    assert_eq!(matched_rules(rules, "/?q=lab.el&word=lab"), ["1", "3", "4"]);
}
