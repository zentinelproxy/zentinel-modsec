use zentinel_modsec::{engine::control::AuditEngineMode, ModSecurity};

#[test]
fn audit_overrides_are_ordered_and_transaction_local() {
    let waf = ModSecurity::from_string(r#"
        SecRule REQUEST_URI "@streq /private" "id:1,phase:1,pass,ctl:auditEngine=Off,ctl:auditLogParts=-B"
        SecRule REQUEST_URI "@streq /private" "id:2,phase:2,pass,ctl:auditEngine=RelevantOnly,ctl:auditLogParts=+E,ctl:auditLogParts=+B,ctl:auditLogParts=-E"
    "#).unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/private", "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.audit_engine_override(), Some(AuditEngineMode::Off));
    assert_eq!(tx.audit_log_parts("ABHZ"), "AHZ");
    tx.process_request_body().unwrap();
    assert_eq!(
        tx.audit_engine_override(),
        Some(AuditEngineMode::RelevantOnly)
    );
    assert_eq!(tx.audit_log_parts("ABHZ"), "ABHZ");
    let mut other = waf.new_transaction();
    other.process_uri("/public", "GET", "HTTP/1.1").unwrap();
    other.process_request_headers().unwrap();
    assert_eq!(other.audit_engine_override(), None);
    assert_eq!(other.audit_log_parts("ABHZ"), "ABHZ");
    assert!(!tx.has_intervention());
}
