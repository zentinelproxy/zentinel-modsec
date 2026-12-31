//! `Transaction::apply_control`: the embedding application applies a `ctl:`
//! directive to one transaction itself.
//!
//! A rule set says "for this request, without rule 942100" with a rule that
//! matches the request and carries `ctl:ruleRemoveById=942100`. An application
//! that keeps such exceptions in its own configuration (per site, per path,
//! per tenant) would have to write them out as rules and compile a rule set
//! for each combination. With `apply_control` it shares one compiled rule set
//! and applies the directives of the request before the first phase.
//!
//! The effect is the one the same directive has when a rule applies it
//! (`src/engine/control.rs`), and it ends with the transaction.

use zentinel_modsec::engine::CtlDirective;
use zentinel_modsec::parser::ControlAction;
use zentinel_modsec::{ModSecurity, Transaction};

const RULES: &str = "SecRuleEngine On\nSecRequestBodyAccess On\n\
    SecRule ARGS \"@rx attack\" \"id:100,phase:2,deny,t:none,tag:'injection'\"\n\
    SecRule ARGS \"@rx other\" \"id:200,phase:2,deny,t:none\"";

fn ctl(directive: &str, value: &str) -> CtlDirective {
    CtlDirective::parse(&ControlAction {
        directive: directive.to_string(),
        value: value.to_string(),
    })
}

/// A GET of `uri` after the application applied `controls`.
fn request(m: &ModSecurity, uri: &str, controls: Vec<CtlDirective>) -> Transaction {
    let mut tx = m.new_transaction();
    for control in controls {
        tx.apply_control(control);
    }
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

#[test]
fn a_removed_rule_does_not_run() {
    let m = ModSecurity::from_string(RULES).expect("rules load");
    assert!(request(&m, "/?a=attack", vec![]).has_intervention());
    let tx = request(&m, "/?a=attack", vec![ctl("ruleRemoveById", "100")]);
    assert!(!tx.has_intervention());
    assert!(tx.matched_rules().is_empty());
    // The other rules still do
    assert!(request(&m, "/?a=other", vec![ctl("ruleRemoveById", "100")]).has_intervention());
}

#[test]
fn it_ends_with_the_transaction() {
    let m = ModSecurity::from_string(RULES).expect("rules load");
    assert!(!request(&m, "/?a=attack", vec![ctl("ruleRemoveById", "100")]).has_intervention());
    assert!(request(&m, "/?a=attack", vec![]).has_intervention());
}

#[test]
fn a_tag_and_a_target_can_be_removed() {
    let m = ModSecurity::from_string(RULES).expect("rules load");
    assert!(
        !request(&m, "/?a=attack", vec![ctl("ruleRemoveByTag", "injection")]).has_intervention()
    );
    let only_a = vec![ctl("ruleRemoveTargetById", "100;ARGS:a")];
    assert!(!request(&m, "/?a=attack", only_a.clone()).has_intervention());
    assert!(request(&m, "/?b=attack", only_a).has_intervention());
}

/// What a site in "log only" mode asks for: the rules match and nothing is
/// blocked.
#[test]
fn detection_only_matches_and_does_not_block() {
    let m = ModSecurity::from_string(RULES).expect("rules load");
    let tx = request(&m, "/?a=attack", vec![ctl("ruleEngine", "DetectionOnly")]);
    assert!(!tx.has_intervention());
    assert_eq!(tx.matched_rules(), ["100"]);
    let tx = request(&m, "/?a=attack", vec![ctl("ruleEngine", "Off")]);
    assert!(!tx.has_intervention());
    assert!(tx.matched_rules().is_empty());
}

/// The same as a rule that applies the directive: `REQBODY_PROCESSOR` names
/// the processor from phase 1 on, and the body is read with it.
#[test]
fn a_body_processor_is_set_as_a_rule_sets_it() {
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\n\
        SecRule REQBODY_PROCESSOR \"@streq JSON\" \"id:1,phase:1,pass,nolog,setvar:tx.seen=1\"\n\
        SecRule TX:seen \"@eq 1\" \"id:2,phase:2,deny,chain\"\n\
            SecRule ARGS:json.user \"@rx ^admin$\" \"t:none\"";
    let m = ModSecurity::from_string(rules).expect("rules load");
    let post = |controls: Vec<CtlDirective>| {
        let mut tx = m.new_transaction();
        for control in controls {
            tx.apply_control(control);
        }
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.add_request_header("Content-Type", "text/plain").unwrap();
        tx.process_request_headers().unwrap();
        tx.append_request_body(br#"{"user":"admin"}"#).unwrap();
        tx.process_request_body().unwrap();
        tx.has_intervention()
    };
    assert!(!post(vec![]));
    assert!(post(vec![ctl("requestBodyProcessor", "JSON")]));
}

/// The rules at the start of phase 1 that read only TX are not run: the state
/// they leave was prepared when the rule set loaded. A directive applied
/// before the phase can remove one of them, so the prepared state does not
/// stand for this transaction.
#[test]
fn it_counts_for_the_rules_whose_state_is_prepared() {
    let rules = "SecRuleEngine On\n\
        SecAction \"id:1,phase:1,pass,nolog,setvar:tx.strict=1\"\n\
        SecRule TX:strict \"@eq 1\" \"id:2,phase:1,deny\"";
    let m = ModSecurity::from_string(rules).expect("rules load");
    let run = |controls: Vec<CtlDirective>| {
        let mut tx = m.new_transaction();
        for control in controls {
            tx.apply_control(control);
        }
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.has_intervention()
    };
    assert!(run(vec![]));
    assert!(!run(vec![ctl("ruleRemoveById", "1")]));
}
