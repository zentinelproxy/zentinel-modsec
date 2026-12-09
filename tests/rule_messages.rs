//! A matched rule's message, its `msg` and `logdata` expanded at the match,
//! as ModSecurity v3 records and logs it (`Transaction::messages`,
//! `RuleMessage::log_line`).

use zentinel_modsec::ModSecurity;

const RULES: &str = r#"SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:10,phase:2,pass,msg:'Attack in %{MATCHED_VAR_NAME}',logdata:'Matched Data: %{MATCHED_VAR}',severity:'CRITICAL',ver:'test/1',tag:'attack-generic',setvar:'tx.score=+5'"
SecRule ARGS:q "@contains attack" "id:11,phase:2,pass,nolog,msg:'Never logged'"
SecRule ARGS:q "@contains benign" "id:12,phase:2,pass,msg:'Not matched'"
SecRule ARGS:q "@contains attack" "id:13,phase:2,pass"
SecRule TX:score "@ge 5" "id:20,phase:2,deny,status:403,msg:'Score exceeded (Total: %{TX.score})'"
"#;

const NOLOG_DENY: &str = r#"SecRuleEngine On
SecRule ARGS:q "@contains attack" "id:30,phase:2,deny,status:403,nolog,msg:'Denied quietly: %{MATCHED_VAR}'"
"#;

fn transaction(uri: &str) -> zentinel_modsec::Transaction {
    let m = ModSecurity::from_string(RULES).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

#[test]
fn each_logging_match_leaves_its_message_expanded() {
    let tx = transaction("/?q=an%20attack%20%22here%22");
    let lines: Vec<String> = tx.messages().iter().map(|m| m.log_line()).collect();
    assert_eq!(
        lines,
        [
            r#"[id "10"] [rev ""] [msg "Attack in ARGS:q"] [data "Matched Data: an attack \x22here\x22"] [severity "2"] [ver "test/1"] [maturity "0"] [accuracy "0"] [tag "attack-generic"]"#,
            r#"[id "13"] [rev ""] [msg ""] [data ""] [severity "0"] [ver ""] [maturity "0"] [accuracy "0"]"#,
            r#"[id "20"] [rev ""] [msg "Score exceeded (Total: 5)"] [data ""] [severity "0"] [ver ""] [maturity "0"] [accuracy "0"]"#,
        ],
        "nolog (11) and a rule that did not match (12) leave none; one without \
         msg or logdata (13) leaves one, as in v3"
    );
}

#[test]
fn the_intervention_carries_the_expanded_message() {
    let tx = transaction("/?q=attack");
    let intervention = tx.intervention().expect("20 denies");
    assert_eq!(intervention.status, 403);
    assert_eq!(
        intervention.metadata[0].msg.as_deref(),
        Some("Score exceeded (Total: 5)"),
        "the intervention's message is expanded too"
    );
    assert!(
        tx.messages()
            .iter()
            .any(|m| m.msg.as_deref() == Some("Score exceeded (Total: 5)")),
        "{:?}",
        tx.messages()
    );
}

#[test]
fn a_clean_request_leaves_no_message() {
    assert!(transaction("/?q=hello").messages().is_empty());
}

#[test]
fn a_nolog_rule_that_denies_logs_nothing_and_still_reports_its_intervention() {
    let m = ModSecurity::from_string(NOLOG_DENY).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri("/?q=attack", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.messages().is_empty(), "{:?}", tx.messages());
    let intervention = tx.intervention().expect("30 denies");
    assert_eq!(
        intervention.metadata[0].msg.as_deref(),
        Some("Denied quietly: attack")
    );
}

#[test]
fn reading_between_phases_preserves_match_order_and_the_block_report() {
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,msg:'initial'"
SecRule ARGS:q "@streq tea" "id:2,phase:1,pass,msg:'header %{MATCHED_VAR}'"
SecRule ARGS:r "@streq milk" "id:3,phase:2,deny,status:418,msg:'blocked %{MATCHED_VAR}',chain"
SecRule ARGS:r "@streq milk" "t:none"
"#;
    let engine = ModSecurity::from_string(rules).unwrap();
    for read_ids in [false, true] {
        for read_messages in [false, true] {
            let mut tx = engine.new_transaction();
            tx.process_uri("/?q=tea&r=milk", "GET", "HTTP/1.1").unwrap();
            tx.process_request_headers().unwrap();
            assert!(tx.intervention().is_none());
            if read_ids {
                assert_eq!(tx.matched_rules(), ["1", "2"]);
            }
            if read_messages {
                assert_eq!(tx.messages().len(), 2);
                assert_eq!(tx.messages()[1].msg.as_deref(), Some("header tea"));
            }
            tx.process_request_body().unwrap();
            let block = tx.intervention().expect("the chain denies");
            assert_eq!(block.rule_ids, ["3"]);
            assert_eq!(block.log.as_deref(), Some("blocked milk"));
            assert_eq!(tx.matched_rules(), ["1", "2", "3"]);
            let messages: Vec<_> = tx.messages().iter().map(|msg| msg.msg.as_deref()).collect();
            assert_eq!(
                messages,
                [Some("initial"), Some("header tea"), Some("blocked milk")]
            );
        }
    }
}

/// A byte that is not UTF-8 is logged as v3's `toHexIfNeeded` writes it, one
/// `\xHH`, and counts as one byte for the 200-byte cut of `data` (`limitTo`).
#[test]
fn a_byte_that_is_not_utf8_is_logged_as_itself() {
    let rules = r#"SecRuleEngine On
SecRule REQUEST_HEADERS:X-Test "@rx \xff" "id:1,phase:1,pass,msg:'Saw %{MATCHED_VAR}',logdata:'%{MATCHED_VAR}'"
"#;
    let engine = ModSecurity::from_string(rules).unwrap();
    let line = |value: &[u8]| {
        let mut tx = engine.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header_bytes(b"X-Test", value).unwrap();
        tx.process_request_headers().unwrap();
        tx.messages()[0].log_line()
    };
    assert_eq!(
        line(b"a\xffb"),
        r#"[id "1"] [rev ""] [msg "Saw a\xffb"] [data "a\xffb"] [severity "0"] [ver ""] [maturity "0"] [accuracy "0"]"#
    );
    let mut long = vec![b'a'; 199];
    long.extend_from_slice(b"\xffb");
    assert!(
        line(&long).contains(&format!(
            r#"[data "{}\xff (1 characters omitted)"]"#,
            "a".repeat(199)
        )),
        "{}",
        line(&long)
    );
}

/// `log`, `nolog`, `auditlog` and `noauditlog` run in the order written, after
/// the phase's `SecDefaultAction`, each setting whether the match leaves a
/// message (`m_saveMessage`): `log` and `auditlog` set it, `nolog` and
/// `noauditlog` clear it (`actions/log.cc`, `actions/no_log.cc`,
/// `actions/audit_log.cc`, `actions/no_audit_log.cc`). `auditlog` and
/// `noauditlog` also set whether the message is for the audit log
/// (`m_noAuditLog`), which decides whether a `RelevantOnly` audit log keeps the
/// transaction (`AuditLog::saveIfRelevant`, `audit_log/audit_log.cc`).
#[test]
fn logging_actions_decide_the_message_in_the_order_written() {
    let rules = r#"SecRuleEngine On
SecDefaultAction "phase:1,log,auditlog,pass"
SecDefaultAction "phase:2,log,noauditlog,pass"
SecRule ARGS:q "@streq tea" "id:1,phase:1,pass,nolog,auditlog"
SecRule ARGS:q "@streq tea" "id:2,phase:1,pass,auditlog,nolog"
SecRule ARGS:q "@streq tea" "id:3,phase:1,pass,log,noauditlog"
SecRule ARGS:q "@streq tea" "id:4,phase:1,pass,noauditlog,log"
SecRule ARGS:q "@streq tea" "id:5,phase:1,pass"
SecRule ARGS:q "@streq tea" "id:6,phase:2,pass"
SecRule ARGS:q "@streq tea" "id:7,phase:2,pass,log"
SecRule ARGS:q "@streq tea" "id:8,phase:2,pass,auditlog"
"#;
    let engine = ModSecurity::from_string(rules).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/?q=tea", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let messages: Vec<_> = tx
        .messages()
        .iter()
        .map(|m| (m.rule_id.as_deref().unwrap(), m.no_audit_log))
        .collect();
    assert_eq!(
        messages,
        [
            ("1", false),
            ("4", true),
            ("5", false),
            ("7", true),
            ("8", false)
        ],
        "the last of log, nolog, auditlog and noauditlog decides whether a \
         message is left; auditlog and noauditlog whether it is for the audit log"
    );
}

/// A chain's links run their logging actions on the message the starter
/// leaves, deepest link first and each after its phase's `SecDefaultAction`,
/// before the starter's own (`RuleWithOperator::evaluate`,
/// `src/rule_with_operator.cc`, which completes the child's match before
/// running the starter's `executeActionsAfterFullMatch`). A link's `nolog` or
/// `noauditlog` holds unless the starter or the defaults set the flag again.
#[test]
fn chain_links_set_the_logging_flags_before_the_starter() {
    let flags = |rules: &str| {
        let engine = ModSecurity::from_string(rules).unwrap();
        let mut tx = engine.new_transaction();
        tx.process_uri("/?q=tea", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        tx.messages()
            .iter()
            .map(|m| (m.rule_id.clone().unwrap(), m.no_audit_log))
            .collect::<Vec<_>>()
    };
    let chain = |starter: &str, link: &str| {
        format!(
            "SecRuleEngine On\nSecRule ARGS:q \"@streq tea\" \"id:10,phase:1,pass,{starter}chain\"\nSecRule ARGS:q \"@streq tea\" \"{link}\"\n"
        )
    };
    assert_eq!(flags(&chain("log,", "noauditlog")), [("10".into(), true)]);
    assert_eq!(flags(&chain("", "nolog")), []);
    assert_eq!(
        flags(&chain("auditlog,", "noauditlog")),
        [("10".into(), false)]
    );
    assert_eq!(
        flags(&format!(
            "SecDefaultAction \"phase:1,log,auditlog,pass\"\n{}",
            chain("", "noauditlog")
        )),
        [("10".into(), false)],
        "the starter's defaults run after the link's actions"
    );
    // A link runs the defaults of its starter's phase, not phase 2's
    // (`Driver::addSecRule`, `src/parser/driver.cc`, gives it the starter's).
    assert_eq!(
        flags(&format!(
            "SecDefaultAction \"phase:2,nolog,pass\"\n{}",
            chain("", "t:none")
        )),
        [("10".into(), false)]
    );
    assert_eq!(
        flags(&format!(
            "SecDefaultAction \"phase:1,log,noauditlog,pass\"\nSecDefaultAction \"phase:2,log,auditlog,pass\"\n{}",
            chain("auditlog,", "t:none")
        )),
        [("10".into(), false)],
        "the link's phase 1 defaults, then the starter's, then its auditlog"
    );
    assert_eq!(
        flags(&format!(
            "SecDefaultAction \"phase:1,log,auditlog,pass\"\nSecDefaultAction \"phase:2,log,noauditlog,pass\"\n{}",
            chain("", "t:none")
        )),
        [("10".into(), false)]
    );
}

/// A `SecAction` runs its phase's `SecDefaultAction` before its own actions,
/// logging ones included (`RuleUnconditional::evaluate`,
/// `src/rule_unconditional.cc`), and a `SecRuleUpdateActionById` between the
/// two.
#[test]
fn a_secaction_runs_the_logging_actions_of_its_phase_defaults() {
    let rules = r#"SecRuleEngine On
SecDefaultAction "phase:1,noauditlog,pass"
SecDefaultAction "phase:2,nolog,pass"
SecAction "id:1,phase:1,pass,msg:'x'"
SecAction "id:2,phase:1,pass,auditlog"
SecAction "id:3,phase:2,pass"
SecAction "id:4,phase:2,pass,log"
SecAction "id:5,phase:2,pass"
SecRuleUpdateActionById 5 "noauditlog,log"
"#;
    let engine = ModSecurity::from_string(rules).unwrap();
    let mut tx = engine.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    let messages: Vec<_> = tx
        .messages()
        .iter()
        .map(|m| (m.rule_id.as_deref().unwrap(), m.no_audit_log))
        .collect();
    assert_eq!(messages, [("2", false), ("4", false), ("5", true)]);
}
