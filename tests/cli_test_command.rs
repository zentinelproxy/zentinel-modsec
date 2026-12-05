//! `zentinel-modsec test` runs the request body phase for a request without
//! `--body` too, as a ModSecurity v3 connector calls `processRequestBody` for
//! every request, so a phase 2 rule over the method, the query string or a
//! header decides it.

use std::io::Write;
use std::process::Command;

#[test]
fn a_phase_two_rule_blocks_a_request_without_a_body() {
    let mut rules = tempfile::NamedTempFile::new().unwrap();
    writeln!(
        rules,
        r#"SecRuleEngine On
SecRule REQUEST_METHOD "@streq GET" "id:12,phase:2,deny,status:403""#
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_zentinel-modsec"))
        .args(["test", "--uri", "/", "--rules"])
        .arg(rules.path())
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout.contains("BLOCKED (Phase 2)"), "{stdout}");
    assert!(stdout.contains("Rules: [\"12\"]"), "{stdout}");
}
