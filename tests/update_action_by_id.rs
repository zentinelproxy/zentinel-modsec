//! `SecRuleUpdateActionById` runs extra actions with the rule it names, as
//! ModSecurity v3 does. v3 stores the actions as exceptions keyed by the rule
//! id (`RulesExceptions::loadUpdateActionById`, `src/rules_exceptions.cc`) and
//! runs them when the rule is evaluated (`src/rule_with_actions.cc`): the
//! transformations after the rule's own, the rest once the rule (its whole
//! chain) has matched, in place of the rule's disruptive action.

mod common;

use zentinel_modsec::{ModSecurity, Transaction};

/// Load `rules` and run `GET uri` through both request phases.
fn run(rules: &str, uri: &str) -> Transaction {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx
}

fn blocked(rules: &str, uri: &str) -> bool {
    run(rules, uri).has_intervention()
}

/// The log lines of the messages `GET uri` leaves.
fn messages(rules: &str, uri: &str) -> Vec<String> {
    run(rules, uri)
        .messages()
        .iter()
        .map(|m| m.log_line())
        .collect()
}

/// What loading `rules` logs. The rules must still load.
fn load_log(rules: &str) -> String {
    let (loaded, log) = common::capture_log(|| ModSecurity::from_string(rules));
    loaded.expect("rules should load");
    log
}

const DENY: &str = "SecRuleEngine On\n\
     SecRule ARGS \"@contains attack\" \"id:1,phase:2,deny,msg:'Attack'\"\n";

// ModSecurity v3's regression test config-update-action-by-id.json (3/n).
#[test]
fn the_update_replaces_the_disruptive_action() {
    assert!(blocked(DENY, "/?q=attack"));
    let rules = format!("{DENY}SecRuleUpdateActionById 1 \"pass\"");
    assert!(!blocked(&rules, "/?q=attack"));
    assert_eq!(
        messages(&rules, "/?q=attack").len(),
        1,
        "the rule still matches and logs"
    );
}

#[test]
fn the_update_applies_wherever_it_is_written() {
    let rules = format!("SecRuleUpdateActionById 1 pass\n{DENY}");
    assert!(!blocked(&rules, "/?q=attack"));
}

// v3 (5/n): `block` resolves to the default disruptive action, and an update
// replaces it too.
#[test]
fn the_update_replaces_block() {
    let rules = "SecRuleEngine On\n\
         SecRuleUpdateActionById 1 \"allow\"\n\
         SecDefaultAction \"phase:2,log,deny\"\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,block\"\n\
         SecRule ARGS \"@contains attack\" \"id:2,phase:2,deny\"";
    let tx = run(rules, "/?q=attack");
    assert!(!tx.has_intervention());
    assert_eq!(tx.matched_rules(), ["1"], "the allow skips rule 2");
}

// v3 (6/n).
#[test]
fn a_redirect_replaces_the_rules_deny() {
    let rules = "SecRuleEngine On\n\
         SecRuleUpdateActionById 1 \"redirect:https://example.org/\"\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,block,deny\"";
    let tx = run(rules, "/?q=attack");
    let intervention = tx.intervention().expect("the redirect intervenes");
    assert_eq!(intervention.status, 302);
    assert_eq!(intervention.url.as_deref(), Some("https://example.org/"));
}

/// `Block::evaluate` (`src/actions/block.cc`) runs the disruptive action of
/// the rule's phase's `SecDefaultAction`.
#[test]
fn block_in_the_update_takes_the_default_disruptive_action() {
    let rules = "SecRuleEngine On\n\
         SecDefaultAction \"phase:2,log,deny\"\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass\"\n\
         SecRuleUpdateActionById 1 block";
    let intervention = run(rules, "/?q=attack").intervention().cloned();
    assert_eq!(intervention.map(|i| i.status), Some(403));
}

#[test]
fn a_status_in_the_update_goes_with_its_deny() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass\"\n\
         SecRuleUpdateActionById 1 \"deny,status:404\"";
    let intervention = run(rules, "/?q=attack").intervention().cloned();
    assert_eq!(intervention.map(|i| i.status), Some(404));
}

/// v3 marks the rule's disruptive action as done as soon as the update has
/// any action that runs after the match (`executeActionsAfterFullMatch`,
/// `src/rule_with_actions.cc`), so the rule's own `deny` no longer runs.
#[test]
fn an_update_without_a_disruptive_action_drops_the_rules_own() {
    let rules = format!("{DENY}SecRuleUpdateActionById 1 \"tag:'reviewed'\"");
    assert!(!blocked(&rules, "/?q=attack"));
    assert!(
        messages(&rules, "/?q=attack")[0].contains("[tag \"reviewed\"]"),
        "the match still logs, with the tag"
    );
}

/// Transformations are not run after the match, so they leave the rule's
/// disruptive action alone.
#[test]
fn transformations_are_appended_to_the_rules_own() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@streq attack\" \"id:1,phase:2,deny,t:lowercase\"\n\
         SecRuleUpdateActionById 1 \"t:removeWhitespace\"";
    assert!(blocked(rules, "/?q=AT%20TACK"));
}

/// The update's `t:none` only drops the transformations written before it in
/// the update: the rule's own have already run (`executeTransformations`).
#[test]
fn t_none_in_the_update_keeps_the_rules_own_transformations() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@streq attack\" \"id:1,phase:2,deny,t:lowercase\"\n\
         SecRuleUpdateActionById 1 \"t:urlDecode,t:none,t:removeWhitespace\"";
    assert!(blocked(rules, "/?q=AT%20TACK"));

    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@streq attack\" \"id:1,phase:2,deny\"\n\
         SecRuleUpdateActionById 1 \"t:lowercase,t:none\"";
    assert!(!blocked(rules, "/?q=ATTACK"));
}

/// The rule's own `msg`, `logdata` and `severity` run after the update's and
/// win; the update's stand in for those the rule does not have.
#[test]
fn the_rules_own_metadata_wins_over_the_update() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass,msg:'Own',severity:2\"\n\
         SecRuleUpdateActionById 1 \"msg:'Updated',severity:5,logdata:'Data'\"";
    assert_eq!(
        messages(rules, "/?q=attack"),
        [
            r#"[id "1"] [rev ""] [msg "Own"] [data "Data"] [severity "2"] [ver ""] [maturity "0"] [accuracy "0"]"#
        ]
    );
}

/// Tags are added after the rule's own, but v3 does not select the rule by
/// them (`RuleWithActions::containsTag` reads the rule's own tags only).
#[test]
fn tags_are_appended_but_do_not_select_the_rule() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass,tag:'own'\"\n\
         SecRuleUpdateActionById 1 \"tag:'updated'\"\n\
         SecRuleRemoveByTag updated";
    let messages = messages(rules, "/?q=attack");
    assert_eq!(messages.len(), 1, "the rule is not removed");
    assert!(
        messages[0].ends_with(r#"[tag "own"] [tag "updated"]"#),
        "{messages:?}"
    );
}

/// The rule's own `setvar` runs for each value it matched; the update's runs
/// once, after the match.
#[test]
fn the_updates_setvar_runs_once_per_match_of_the_rule() {
    let rules = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass,setvar:tx.own=+1\"\n\
         SecRuleUpdateActionById 1 \"setvar:tx.updated=+1\"";
    let tx = run(rules, "/?a=attack&b=attack");
    assert_eq!(tx.tx().values("own"), ["2"]);
    assert_eq!(tx.tx().values("updated"), ["1"]);
}

const CHAIN: &str = "SecRuleEngine On\n\
     SecRule ARGS:a \"@contains attack\" \"id:1,phase:2,deny,chain\"\n\
     SecRule ARGS:b \"@contains attack\" \"\"\n";

/// The update names the chain by its starter and runs once the whole chain
/// has matched.
#[test]
fn an_update_to_a_chain_runs_when_the_whole_chain_matches() {
    let rules = format!("{CHAIN}SecRuleUpdateActionById 1 \"setvar:tx.chained=1\"");
    let tx = run(&rules, "/?a=attack");
    assert_eq!(tx.tx().values("chained"), [] as [&str; 0]);
    let tx = run(&rules, "/?a=attack&b=attack");
    assert_eq!(tx.tx().values("chained"), ["1"]);
    assert!(!tx.has_intervention(), "the setvar replaces the deny too");

    let rules = format!("{CHAIN}SecRuleUpdateActionById 1 pass");
    assert!(blocked(CHAIN, "/?a=attack&b=attack"));
    assert!(!blocked(&rules, "/?a=attack&b=attack"));
}

/// `nolog` runs after the defaults (`SecDefaultAction`) but before the
/// rule's own actions.
#[test]
fn nolog_overrides_a_default_log_but_not_the_rules_own() {
    let defaults = "SecRuleEngine On\nSecDefaultAction \"phase:2,log,pass\"\n";
    let rules = format!(
        "{defaults}SecRule ARGS \"@contains attack\" \"id:1,phase:2\"\n\
         SecRuleUpdateActionById 1 nolog"
    );
    assert!(messages(&rules, "/?q=attack").is_empty());

    let rules = format!(
        "{defaults}SecRule ARGS \"@contains attack\" \"id:1,phase:2,log\"\n\
         SecRuleUpdateActionById 1 nolog"
    );
    assert_eq!(messages(&rules, "/?q=attack").len(), 1);
}

/// v3 ignores the actions that configure a rule (`id`, `phase`, `chain`,
/// `rev`, ...) in an update, so the update below changes nothing.
#[test]
fn id_and_phase_in_the_update_are_ignored_with_a_warning() {
    let rules = format!("{DENY}SecRuleUpdateActionById 1 \"id:2,phase:1\"");
    let log = load_log(&rules);
    assert!(log.contains("SecRuleUpdateActionById"), "{log}");
    assert!(log.contains("phase"), "{log}");
    let tx = run(&rules, "/?q=attack");
    let intervention = tx.intervention().expect("the rule still denies");
    assert_eq!(
        intervention.phase,
        zentinel_modsec::engine::phase::Phase::RequestBody
    );
    assert_eq!(intervention.rule_ids, ["1"]);
}

/// v3 reads the id with `std::stod` (`seclang-parser.yy`), which stops at
/// the first character that is not part of a number: a range or a chain
/// offset names its first rule only.
#[test]
fn a_range_or_offset_names_its_first_rule_only() {
    let two = "SecRule ARGS \"@contains other\" \"id:2,phase:2,deny\"\n";
    for selector in ["1-2", "1:1"] {
        let rules = format!("{DENY}{two}SecRuleUpdateActionById {selector} pass");
        let log = load_log(&rules);
        assert!(log.contains(selector), "{selector}: {log}");
        assert!(!blocked(&rules, "/?q=attack"), "{selector}");
        assert!(blocked(&rules, "/?q=other"), "{selector}");
    }
}

/// What v3 rejects at load is skipped with a warning, so a configuration
/// that loaded while the directive was ignored still loads.
#[test]
fn an_update_v3_rejects_is_skipped_with_a_warning() {
    for update in [
        "SecRuleUpdateActionById abc pass",
        "SecRuleUpdateActionById 1 \"nosuchaction\"",
        "SecRuleUpdateActionById 1",
    ] {
        let rules = format!("{DENY}{update}");
        let log = load_log(&rules);
        assert!(log.contains("SecRuleUpdateActionById"), "{update}: {log}");
        assert!(blocked(&rules, "/?q=attack"), "{update}");
    }
}

/// An update without a disruptive action of its own takes the rule's away,
/// as in v3, which turns off the blocking of a rule tuned with, say, `nolog`.
/// That is reported when the rules load, naming the rule and the action,
/// including one the rule inherited from `SecDefaultAction` through `block`.
#[test]
fn an_update_that_removes_a_blocking_action_warns() {
    let inherited = "SecRuleEngine On\n\
         SecDefaultAction \"phase:2,log,deny\"\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,block\"\n";
    let redirect = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,redirect:https://example.org/\"\n";
    let drop = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,drop\"\n";
    for (rules, action) in [
        (DENY, "deny"),
        (inherited, "deny"),
        (redirect, "redirect"),
        (drop, "drop"),
    ] {
        let rules = format!("{rules}SecRuleUpdateActionById 1 nolog");
        let log = load_log(&rules);
        assert!(log.contains("rule_id=1"), "{action}: {log}");
        assert!(log.contains(&format!("`{action}`")), "{action}: {log}");
        assert!(log.contains("no longer blocks"), "{action}: {log}");
        assert!(!blocked(&rules, "/?q=attack"), "{action}");
    }
}

/// `block` in an update takes the phase's `SecDefaultAction` disruptive
/// action, as v3's `Block::evaluate` does. Where that is `pass`, as in CRS's
/// anomaly scoring mode, the update stops the rule from blocking just as one
/// without a disruptive action does, which is reported the same way.
#[test]
fn an_update_whose_block_resolves_to_pass_warns() {
    let rules = "SecRuleEngine On\n\
         SecDefaultAction \"phase:2,log,pass\"\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,deny\"\n\
         SecRuleUpdateActionById 1 block";
    let log = load_log(rules);
    assert!(log.contains("rule_id=1"), "{log}");
    assert!(log.contains("`deny`"), "{log}");
    assert!(log.contains("`block` that resolves to `pass`"), "{log}");
    assert!(log.contains("no longer blocks"), "{log}");
    assert!(!blocked(rules, "/?q=attack"));
}

#[test]
fn an_update_that_keeps_the_rule_blocking_or_passing_does_not_warn() {
    let pass = "SecRuleEngine On\n\
         SecRule ARGS \"@contains attack\" \"id:1,phase:2,pass\"\n";
    for rules in [
        format!("{DENY}SecRuleUpdateActionById 1 \"deny,nolog\""),
        format!("{DENY}SecRuleUpdateActionById 1 \"t:lowercase\""),
        format!("{pass}SecRuleUpdateActionById 1 nolog"),
        format!("{pass}SecDefaultAction \"phase:2,log,pass\"\nSecRuleUpdateActionById 1 block"),
        format!(
            "SecDefaultAction \"phase:2,log,deny\"\n{DENY}SecRuleUpdateActionById 1 \"block,nolog\""
        ),
    ] {
        let log = load_log(&rules);
        assert!(!log.contains("SecRuleUpdateActionById"), "{rules}: {log}");
    }
}

/// v3 says nothing about an update naming an ID no rule has; it is reported
/// here, as a mistyped ID would otherwise go unnoticed.
#[test]
fn an_update_naming_no_rule_warns() {
    let log = load_log(&format!("{DENY}SecRuleUpdateActionById 2 nolog"));
    assert!(log.contains("SecRuleUpdateActionById"), "{log}");
    assert!(log.contains("rule_id=2"), "{log}");
    assert!(log.contains("no rule has"), "{log}");
}
