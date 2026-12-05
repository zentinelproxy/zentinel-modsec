//! A `ctl:ruleRemoveTargetById` or `ctl:ruleRemoveTargetByTag` whose target
//! can name no value of a rule is reported when the rules load, and the rules
//! still load. ModSecurity v3 compares the target as written with each value's
//! `COLLECTION:key` (`RuleWithOperator::evaluate`, `src/rule_with_operator.cc`),
//! so an unknown variable, a regular expression or a list of targets takes
//! nothing out there either.

mod common;

use zentinel_modsec::ModSecurity;

fn load_log(rules: &str) -> String {
    let (loaded, log) = common::capture_log(|| ModSecurity::from_string(rules));
    loaded.expect("rules with an ineffective ctl: target still load");
    log
}

fn ctl_rule(id: u32, ctl: &str) -> String {
    format!("SecRule REQUEST_URI \"@beginsWith /\" \"id:{id},phase:1,pass,nolog,ctl:{ctl}\"\n")
}

#[test]
fn an_unknown_variable_is_reported_once_with_a_count() {
    let rules = format!(
        "SecRuleEngine On\n{}{}{}",
        ctl_rule(1, "ruleRemoveTargetById=942100;TYPO:x"),
        ctl_rule(2, "ruleRemoveTargetById=942100;TYPO:x"),
        ctl_rule(3, "ruleRemoveTargetByTag=attack-sqli;TYPO:y"),
    );
    let log = load_log(&rules);
    assert_eq!(
        log.matches("will leave nothing out").count(),
        2,
        "one warning per distinct directive: {log}"
    );
    assert!(
        log.contains("ruleRemoveTargetById=942100;TYPO:x") && log.contains("rules_affected=2"),
        "{log}"
    );
    assert!(
        log.contains("ruleRemoveTargetByTag=attack-sqli;TYPO:y"),
        "{log}"
    );
}

#[test]
fn a_regex_or_a_list_of_targets_is_reported() {
    let rules = format!(
        "SecRuleEngine On\n{}{}",
        ctl_rule(1, "ruleRemoveTargetById=942100;ARGS:/^tok/"),
        ctl_rule(2, "ruleRemoveTargetByTag=attack-sqli;ARGS:a|ARGS:b"),
    );
    let log = load_log(&rules);
    assert!(log.contains("ARGS:/^tok/"), "{log}");
    assert!(log.contains("ARGS:a|ARGS:b"), "{log}");
    assert_eq!(log.matches("will leave nothing out").count(), 2, "{log}");
}

#[test]
fn a_target_that_names_values_is_not_reported() {
    let rules = format!(
        "SecRuleEngine On\n{}{}{}",
        ctl_rule(1, "ruleRemoveTargetById=942100;ARGS:password"),
        ctl_rule(2, "ruleRemoveTargetByTag=xss-perf-disable;REQUEST_FILENAME"),
        ctl_rule(3, "ruleRemoveTargetById=942100;REQUEST_HEADERS:User-Agent"),
    );
    let log = load_log(&rules);
    assert!(!log.contains("will leave nothing out"), "{log}");
}
