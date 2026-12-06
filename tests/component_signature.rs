//! `SecComponentSignature "<name>"` adds a name to the rule set's components,
//! in the order written, as in ModSecurity v3 (`CONFIG_COMPONENT_SIG` in
//! `src/parser/seclang-parser.yy`, `m_components` in
//! `headers/modsecurity/rules_set_properties.h`). v3 writes them into the
//! audit log's producer section (`Transaction::toJSON` in
//! `src/transaction.cc`); here an embedding log writer reads them.

mod common;

use zentinel_modsec::ModSecurity;

fn components(rules: &str) -> (Vec<String>, String) {
    let (engine, log) = common::capture_log(|| ModSecurity::from_string(rules));
    (
        engine
            .expect("the rules load")
            .ruleset()
            .components()
            .to_vec(),
        log,
    )
}

#[test]
fn signatures_are_kept_in_order() {
    let (names, log) = components(
        "SecComponentSignature \"OWASP_CRS/4.25.0\"\r\n\
         SecAction \"id:1,phase:1,pass\"\r\n\
         SecComponentSignature \"site rules/1.2\" # with a comment\n",
    );
    assert_eq!(names, ["OWASP_CRS/4.25.0", "site rules/1.2"]);
    assert!(!log.contains("SecComponentSignature"), "{log}");
}

#[test]
fn a_rule_set_without_signatures_has_no_components() {
    assert!(components("SecAction \"id:1,phase:1,pass\"").0.is_empty());
}

/// v3's parser rejects a signature without a value or with more than one;
/// such a line still loads here, without adding a component, with a warning.
#[test]
fn a_malformed_signature_is_skipped_with_a_warning() {
    for line in ["SecComponentSignature", "SecComponentSignature \"a\" \"b\""] {
        let (names, log) = components(&format!("{line}\nSecAction \"id:1,phase:1,pass\"\n"));
        assert!(names.is_empty(), "{line}: {names:?}");
        assert!(
            log.contains("WARN") && log.contains("SecComponentSignature"),
            "{line}: {log}"
        );
    }
}
