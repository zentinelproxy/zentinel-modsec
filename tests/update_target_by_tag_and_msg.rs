//! `SecRuleUpdateTargetByTag` and `SecRuleUpdateTargetByMsg` update the
//! targets of every rule carrying a tag or a message, as ModSecurity v3 does
//! (`RulesExceptions::loadUpdateTargetByTag` and `loadUpdateTargetByMsg` in
//! `src/rules_exceptions.cc`, applied through `RuleWithActions::containsTag`
//! and `containsMsg` in `RuleWithOperator::getVariablesExceptions`,
//! `src/rule_with_operator.cc`).

mod common;

use zentinel_modsec::ModSecurity;

/// Load `rules` and run `GET uri` with `headers` through both request phases,
/// reporting whether the request was blocked.
fn blocked_with(rules: &str, uri: &str, headers: &[(&str, &str)]) -> bool {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    for (name, value) in headers {
        tx.add_request_header(name, value).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

fn blocked(rules: &str, uri: &str) -> bool {
    blocked_with(rules, uri, &[])
}

/// Two rules carrying `attack-sqli` and one that does not, each blocking any
/// request whose ARGS contain its word.
const RULES: &str = "SecRuleEngine On\n\
     SecRule ARGS \"@contains one\" \"id:1,phase:2,deny,tag:'attack-sqli'\"\n\
     SecRule ARGS \"@contains two\" \"id:2,phase:2,deny,tag:'paranoia-level/1',tag:'attack-sqli'\"\n\
     SecRule ARGS \"@contains three\" \"id:3,phase:2,deny,tag:'attack-xss'\"";

#[test]
fn an_exclusion_stops_every_tagged_rule_inspecting_the_target() {
    let rules = format!("{RULES}\nSecRuleUpdateTargetByTag attack-sqli \"!ARGS:password\"");

    assert!(!blocked(&rules, "/?password=one"));
    assert!(!blocked(&rules, "/?password=two"));
    // Other arguments are still inspected by the tagged rules...
    assert!(blocked(&rules, "/?comment=one"));
    assert!(blocked(&rules, "/?comment=two"));
    // ...and a rule without the tag keeps the target.
    assert!(blocked(&rules, "/?password=three"));
}

#[test]
fn the_directive_applies_wherever_it_is_written() {
    let rules = format!("SecRuleUpdateTargetByTag \"attack-sqli\" \"!ARGS:password\"\n{RULES}");
    assert!(!blocked(&rules, "/?password=one"));
}

#[test]
fn the_tag_is_compared_exactly() {
    for tag in ["Attack-sqli", "attack", "attack-sqli-x"] {
        let rules = format!("{RULES}\nSecRuleUpdateTargetByTag {tag} \"!ARGS:password\"");
        assert!(blocked(&rules, "/?password=one"), "{tag}");
    }
}

#[test]
fn a_target_is_appended_to_every_tagged_rule() {
    let rules = format!("{RULES}\nSecRuleUpdateTargetByTag attack-sqli REQUEST_HEADERS:X-Custom");

    assert!(blocked_with(&rules, "/", &[("X-Custom", "one")]));
    assert!(blocked_with(&rules, "/", &[("X-Custom", "two")]));
    assert!(!blocked_with(&rules, "/", &[("X-Custom", "three")]));
}

#[test]
fn a_list_mixes_exclusions_and_additions() {
    let rules = format!(
        "{RULES}\nSecRuleUpdateTargetByTag attack-sqli \"!ARGS:password|REQUEST_HEADERS:X-Custom\""
    );

    assert!(!blocked(&rules, "/?password=one"));
    assert!(blocked_with(&rules, "/", &[("X-Custom", "one")]));
}

#[test]
fn a_replaced_target_is_reported_and_the_directive_skipped() {
    // ModSecurity v3 takes one list of targets after the tag
    // (`seclang-parser.yy`); the replaced target of SecRuleUpdateTargetById
    // has no counterpart here.
    let rules = format!(
        "{RULES}\nSecRuleUpdateTargetByTag attack-sqli \"ARGS:safe\" \"ARGS\"\n\
         SecRuleUpdateTargetByTag attack-sqli \"!ARGS:password\""
    );
    let (loaded, log) = common::capture_log(|| ModSecurity::from_string(&rules));
    loaded.expect("the rules still load");
    assert!(log.contains("SecRuleUpdateTargetByTag"), "{log}");
    assert!(log.contains("skipped"), "{log}");

    // The skipped directive replaced nothing; the next one applies.
    assert!(blocked(&rules, "/?comment=one"));
    assert!(!blocked(&rules, "/?password=one"));
}

/// Rules told apart by their message only.
const MSG_RULES: &str = "SecRuleEngine On\n\
     SecRule ARGS \"@contains one\" \"id:1,phase:2,deny,msg:'SQL Injection Attack'\"\n\
     SecRule ARGS \"@contains two\" \"id:2,phase:2,deny,msg:'SQL Injection Attack'\"\n\
     SecRule ARGS \"@contains three\" \"id:3,phase:2,deny,msg:'SQL Injection Attack Detected'\"";

#[test]
fn an_exclusion_by_message_applies_to_every_rule_with_that_message() {
    let rules = format!(
        "{MSG_RULES}\nSecRuleUpdateTargetByMsg \"SQL Injection Attack\" \"!ARGS:password\""
    );

    assert!(!blocked(&rules, "/?password=one"));
    assert!(!blocked(&rules, "/?password=two"));
    assert!(blocked(&rules, "/?comment=one"));
    // The message is compared whole, not as a prefix.
    assert!(blocked(&rules, "/?password=three"));
}

#[test]
fn a_target_is_appended_by_message() {
    let rules = format!(
        "{MSG_RULES}\nSecRuleUpdateTargetByMsg \"SQL Injection Attack Detected\" REQUEST_HEADERS:X-Custom"
    );

    assert!(blocked_with(&rules, "/", &[("X-Custom", "three")]));
    assert!(!blocked_with(&rules, "/", &[("X-Custom", "one")]));
}
