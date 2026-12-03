use zentinel_modsec::ModSecurity;

fn policy(request_action: &str, mode: &str) -> ModSecurity {
    ModSecurity::from_string(&format!(
        r#"
        SecRuleEngine {mode}
        SecRequestBodyLimit 4
        SecRequestBodyLimitAction {request_action}
        SecResponseBodyLimit 4
        SecResponseBodyLimitAction {request_action}
        SecRule INBOUND_DATA_ERROR "@eq 1" "id:1,phase:2,pass"
        SecRule OUTBOUND_DATA_ERROR "@eq 1" "id:2,phase:4,pass"
        SecRule REQUEST_BODY "@streq abcd" "id:3,phase:2,pass"
        SecRule RESPONSE_BODY "@streq abcd" "id:4,phase:4,pass"
    "#
    ))
    .unwrap()
}

#[test]
fn exact_limit_is_allowed_and_partial_overflow_is_visible() {
    let waf = policy("ProcessPartial", "On");
    let mut tx = waf.new_transaction();
    tx.append_request_body(b"ab").unwrap();
    tx.append_request_body(b"cd").unwrap();
    tx.process_request_body().unwrap();
    assert_eq!(tx.matched_rules(), &["3"]);
    assert!(!tx.has_intervention());

    let mut tx = waf.new_transaction();
    tx.append_request_body(b"ab").unwrap();
    tx.append_request_body(b"cdef").unwrap();
    tx.append_request_body(b"ignored").unwrap();
    tx.process_request_body().unwrap();
    tx.append_response_body(b"abcdef").unwrap();
    tx.process_response_body().unwrap();
    assert_eq!(tx.matched_rules(), &["1", "3", "2", "4"]);
    assert!(!tx.has_intervention());
}

#[test]
fn rejection_discards_overflowing_chunk_and_detection_only_does_not_block() {
    for mode in ["On", "DetectionOnly", "Off"] {
        let waf = policy("Reject", mode);
        let mut tx = waf.new_transaction();
        tx.append_request_body(b"ab").unwrap();
        tx.append_request_body(b"cdef").unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            if mode == "On" { Some(403) } else { None }
        );
        let mut tx = waf.new_transaction();
        tx.append_response_body(b"abcdef").unwrap();
        assert_eq!(
            tx.intervention().map(|i| i.status),
            if mode == "On" { Some(403) } else { None }
        );
    }
}

#[test]
fn access_and_mime_settings_control_body_visibility() {
    let waf = ModSecurity::from_string(
        r#"
        SecRequestBodyAccess Off
        SecResponseBodyMimeType text/plain
        SecResponseBodyMimeType application/json
        SecRule REQUEST_BODY "@contains secret" "id:1,phase:2,deny"
        SecRule RESPONSE_BODY "@contains secret" "id:2,phase:4,deny"
    "#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.append_request_body(b"secret").unwrap();
    tx.process_request_body().unwrap();
    assert!(!tx.has_intervention());
    for (media, blocked) in [
        ("text/plain", true),
        ("application/json; charset=utf-8", true),
        ("image/png", false),
    ] {
        let mut tx = waf.new_transaction();
        tx.add_response_header("Content-Type", media).unwrap();
        tx.append_response_body(b"secret").unwrap();
        tx.process_response_body().unwrap();
        assert_eq!(tx.has_intervention(), blocked, "{media}");
    }
}

#[test]
fn invalid_limits_fail_loading_and_zero_is_unbounded() {
    for directive in [
        "SecRequestBodyLimit -1",
        "SecResponseBodyLimit nonsense",
        "SecRequestBodyLimit 1 extra",
        "SecResponseBodyLimitAction invalid",
    ] {
        assert!(ModSecurity::from_string(directive).is_err(), "{directive}");
    }
    let waf = ModSecurity::from_string("SecRequestBodyLimit 0\nSecRequestBodyLimitAction Reject")
        .unwrap();
    let mut tx = waf.new_transaction();
    tx.append_request_body(b"longer than zero").unwrap();
    assert!(!tx.has_intervention());
}
