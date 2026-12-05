//! `@pmf` is ModSecurity's alias for `@pmFromFile`, and `@ipMatchF` for
//! `@ipMatchFromFile`. Both aliases must load their argument as a file.

mod common;

use zentinel_modsec::ModSecurity;

fn denied_by(rules: &str, uri: &str, client: Option<&str>) -> bool {
    let msc = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = msc.new_transaction();
    if let Some(ip) = client {
        tx.set_client_addr(ip, 12345);
    }
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

fn phrase_file() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("phrases.txt");
    std::fs::write(&path, "evilphrase\n").unwrap();
    let p = path.to_string_lossy().into_owned();
    (dir, p)
}

#[test]
fn pmfromfile_denies_phrase_from_file() {
    let (_d, p) = phrase_file();
    let rules = format!("SecRuleEngine On\nSecRule ARGS \"@pmFromFile {p}\" \"id:1,phase:2,deny\"");
    assert!(denied_by(&rules, "/?q=xx_evilphrase_xx", None));
}

#[test]
fn pmf_denies_phrase_from_file() {
    let (_d, p) = phrase_file();
    let rules = format!("SecRuleEngine On\nSecRule ARGS \"@pmf {p}\" \"id:1,phase:2,deny\"");
    assert!(
        denied_by(&rules, "/?q=xx_evilphrase_xx", None),
        "@pmf must behave like @pmFromFile"
    );
}

#[test]
fn pmf_does_not_match_its_own_file_name() {
    let (_d, p) = phrase_file();
    let rules = format!("SecRuleEngine On\nSecRule ARGS \"@pmf {p}\" \"id:1,phase:2,deny\"");
    // Input containing only the literal path, not any phrase from the file.
    let uri = format!("/?q={p}");
    assert!(
        !denied_by(&rules, &uri, None),
        "@pmf must not treat the file name as a phrase"
    );
}

#[test]
fn pmf_relative_path_resolves_next_to_rule_file() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("phrases.txt"), "evilphrase\n").unwrap();
    let conf = dir.path().join("rules.conf");
    std::fs::write(
        &conf,
        "SecRuleEngine On\nSecRule ARGS \"@pmf phrases.txt\" \"id:1,phase:2,deny\"\n",
    )
    .unwrap();
    let msc = ModSecurity::from_file(conf.to_str().unwrap()).expect("rules should load");
    let mut tx = msc.new_transaction();
    tx.process_uri("/?q=evilphrase", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    assert!(
        tx.has_intervention(),
        "relative @pmf file must resolve like @pmFromFile"
    );
}

#[test]
fn ipmatchf_denies_address_from_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ips.txt");
    std::fs::write(&path, "203.0.113.0/24\n").unwrap();
    let p = path.to_string_lossy();
    let rules =
        format!("SecRuleEngine On\nSecRule REMOTE_ADDR \"@ipMatchF {p}\" \"id:1,phase:1,deny\"");
    let msc = ModSecurity::from_string(&rules);
    assert!(msc.is_ok(), "@ipMatchF must load its file: {:?}", msc.err());
    assert!(denied_by(&rules, "/", Some("203.0.113.7")));
}

#[test]
fn a_phrase_file_without_phrases_loads_and_matches_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("phrases.txt");
    std::fs::write(&path, "# filled at deployment\n\n").unwrap();
    let p = path.to_string_lossy();
    for op in ["@pmFromFile", "@pmf"] {
        let rules = format!(
            "SecRuleEngine On\nSecRule ARGS|REQUEST_URI \"{op} {p}\" \"id:1,phase:2,deny\""
        );
        assert!(!denied_by(&rules, "/?q=x&r=%23+filled", None), "{op}");
        // Negated, the rule matches every value.
        let negated = rules.replace(&format!("\"{op}"), &format!("\"!{op}"));
        assert!(denied_by(&negated, "/?q=x", None), "!{op}");
    }
}

#[test]
fn a_phrase_file_without_phrases_is_reported_at_load() {
    let dir = tempfile::tempdir().unwrap();
    let empty = dir.path().join("empty.txt");
    std::fs::write(&empty, "# filled at deployment\n").unwrap();
    let (_d, filled) = phrase_file();
    let rules = format!(
        "SecRuleEngine On\n\
         SecRule ARGS \"@pmFromFile {}\" \"id:21,phase:2,deny\"\n\
         SecRule ARGS \"@pmf {filled}\" \"id:22,phase:2,deny\"\n",
        empty.display()
    );
    let (msc, log) = common::capture_log(|| ModSecurity::from_string(&rules));
    msc.expect("an empty phrase file loads");
    assert_eq!(log.matches("holds no phrase").count(), 1, "{log}");
    assert!(log.contains("rule_id=21"), "{log}");
    assert!(log.contains(&empty.display().to_string()), "{log}");
}
