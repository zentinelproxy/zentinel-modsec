//! The phases a transaction evaluates after a rule allows or intervenes, as
//! in ModSecurity v3 (`RulesSet::evaluate`, src/rules_set.cc:131-144, 162).
//!
//! * The logging phase runs after an intervention: v3 clears the
//!   intervention when the connector reads it (src/transaction.cc:1386) and
//!   evaluates phase 5 regardless (src/transaction.cc:1312).
//! * `allow` leaves every phase but logging unevaluated, `allow:request` the
//!   request phases, and `allow:phase` the rest of its own phase. Any of them
//!   ends the phase it matches in.
//! * An `allow` is disruptive, and so does nothing unless the engine is On
//!   (src/rule_with_actions.cc:315-323).

use zentinel_modsec::{Intervention, ModSecurity};

/// The rules that matched over a whole transaction, and its intervention.
fn run(rules: &str) -> (Vec<String>, Option<Intervention>) {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.process_response_headers().unwrap();
    tx.process_response_body().unwrap();
    tx.process_logging().unwrap();
    (tx.matched_rules().to_vec(), tx.intervention().cloned())
}

#[test]
fn the_logging_phase_runs_after_an_intervention() {
    let (matched, intervention) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:1,deny"
SecAction "id:2,phase:2,pass"
SecAction "id:3,phase:5,pass"
SecAction "id:4,phase:5,deny,status:418"
SecAction "id:5,phase:5,pass"
"#);
    // A rule that intervenes while logging ends the phase, and the answer
    // the transaction has stands.
    assert_eq!(matched, ["1", "3", "4"]);
    assert_eq!(intervention.unwrap().status, 403);
}

#[test]
fn allow_leaves_the_logging_phase_to_run() {
    let (matched, intervention) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:1,allow"
SecAction "id:2,phase:1,deny"
SecAction "id:3,phase:2,deny"
SecAction "id:4,phase:3,deny"
SecAction "id:5,phase:5,pass"
"#);
    assert_eq!(matched, ["1", "5"]);
    assert!(intervention.is_none());
}

#[test]
fn allow_phase_ends_only_its_own_phase() {
    let (matched, _) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:1,allow:phase"
SecAction "id:2,phase:1,pass"
SecAction "id:3,phase:2,pass"
SecAction "id:4,phase:5,pass"
"#);
    assert_eq!(matched, ["1", "3", "4"]);
}

#[test]
fn allow_request_leaves_the_response_phases_to_run() {
    let (matched, _) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:1,allow:request"
SecAction "id:2,phase:1,pass"
SecAction "id:3,phase:2,pass"
SecAction "id:4,phase:3,pass"
SecAction "id:5,phase:4,pass"
SecAction "id:6,phase:5,pass"
"#);
    assert_eq!(matched, ["1", "4", "5", "6"]);
}

#[test]
fn allow_request_in_a_response_phase_ends_that_phase() {
    let (matched, _) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:3,allow:request"
SecAction "id:2,phase:3,pass"
SecAction "id:3,phase:4,pass"
"#);
    assert_eq!(matched, ["1", "3"]);
}

#[test]
fn allow_does_nothing_while_the_engine_only_detects() {
    for allow in ["allow", "allow:phase", "allow:request"] {
        let (matched, _) = run(&format!(
            r#"
SecRuleEngine DetectionOnly
SecAction "id:1,phase:1,{allow}"
SecAction "id:2,phase:1,pass"
SecAction "id:3,phase:2,pass"
"#
        ));
        assert_eq!(matched, ["1", "2", "3"], "{allow}");
    }
}

/// v3 reads the scope regardless of case (src/actions/disruptive/allow.cc:34).
#[test]
fn the_allow_scope_is_read_regardless_of_case() {
    let (matched, _) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:1,allow:PHASE"
SecAction "id:2,phase:1,pass"
SecAction "id:3,phase:2,pass"
"#);
    assert_eq!(matched, ["1", "3"]);
    let (matched, _) = run(r#"
SecRuleEngine On
SecAction "id:1,phase:1,allow:Request"
SecAction "id:2,phase:2,pass"
SecAction "id:3,phase:3,pass"
"#);
    assert_eq!(matched, ["1", "3"]);
}

/// v3 refuses an `allow` scope other than phase or request
/// (src/actions/disruptive/allow.cc:42-45).
#[test]
fn an_unknown_allow_scope_does_not_load() {
    let error = ModSecurity::from_string(
        r#"
SecRuleEngine On
SecAction "id:1,phase:1,allow:requets"
"#,
    )
    .expect_err("an unknown allow scope should not load");
    assert_eq!(
        error.to_string(),
        "invalid argument for action 'allow': scope must be phase or request, not 'requets'"
    );
}
