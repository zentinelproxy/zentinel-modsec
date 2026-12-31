//! A body is form data only when its Content-Type says so.
//!
//! ModSecurity v3 reads the arguments of a request body in one place:
//! `Transaction::processRequestBody` (`src/transaction.cc`) calls
//! `extractArguments("POST", ...)` only when `m_requestBodyType` is
//! `WWWFormUrlEncoded`, which `addRequestHeader` sets from a Content-Type that
//! starts with `application/x-www-form-urlencoded`. A body of any other type
//! that no processor claims, or of no declared type, leaves `ARGS_POST` empty.
//!
//! Parsing such a body as a form invents arguments out of bytes that are not
//! one: an uploaded image or archive is split at every `&` and `=`, and the
//! pieces are then matched by every rule on `ARGS`. With the CRS that blocks
//! ordinary binary uploads at paranoia level 1.

use zentinel_modsec::ModSecurity;

/// Whether a rule on `target` matching `rx` fires for a POST with this body.
fn fires(target: &str, rx: &str, content_type: Option<&str>, body: &[u8]) -> bool {
    let rules = format!(
        "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule {target} \"@rx {rx}\" \"id:1,phase:2,deny,t:none\""
    );
    let m = ModSecurity::from_string(&rules).expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    if let Some(content_type) = content_type {
        tx.add_request_header("Content-Type", content_type).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

const BODY: &[u8] = b"name=value&other=<script>";

#[test]
fn a_form_body_gives_arguments() {
    let form = Some("application/x-www-form-urlencoded");
    assert!(fires("ARGS_POST:name", "^value$", form, BODY));
    assert!(fires("ARGS", "<script>", form, BODY));
    assert!(fires("ARGS_NAMES", "^other$", form, BODY));
    // The type is compared as v3 does: lowercased, by prefix
    assert!(fires(
        "ARGS_POST:name",
        "^value$",
        Some("Application/X-WWW-Form-Urlencoded; charset=UTF-8"),
        BODY
    ));
}

#[test]
fn a_binary_body_gives_no_arguments() {
    for content_type in ["application/octet-stream", "image/png", "application/zip"] {
        let content_type = Some(content_type);
        assert!(!fires("ARGS_POST:name", "^value$", content_type, BODY));
        assert!(!fires("ARGS", "<script>", content_type, BODY));
        assert!(!fires("ARGS_NAMES", ".", content_type, BODY));
        assert!(!fires("ARGS_POST_NAMES", ".", content_type, BODY));
    }
}

#[test]
fn a_text_body_gives_no_arguments() {
    let text = Some("text/plain");
    assert!(!fires("ARGS", "<script>", text, BODY));
    assert!(!fires("ARGS_NAMES", ".", text, BODY));
}

#[test]
fn a_body_of_no_declared_type_gives_no_arguments() {
    assert!(!fires("ARGS", "<script>", None, BODY));
    assert!(!fires("ARGS_NAMES", ".", None, BODY));
}

/// The bytes are still there for the rules that read the body as it came.
#[test]
fn the_raw_body_is_still_there() {
    assert!(fires(
        "REQUEST_BODY",
        "<script>",
        Some("application/octet-stream"),
        BODY
    ));
}

#[test]
fn the_query_string_is_still_read() {
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\nSecRule ARGS:q \"@rx ^1$\" \"id:1,phase:2,deny,t:none\"";
    let m = ModSecurity::from_string(rules).expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/upload?q=1", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/octet-stream")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(BODY).unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.has_intervention());
}

/// `ctl:requestBodyProcessor=URLENCODED` is how a rule set asks for the form
/// parser when the header does not: that still works.
#[test]
fn a_rule_can_ask_for_the_form_parser() {
    let rules = "SecRuleEngine On\nSecRequestBodyAccess On\n\
        SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor=URLENCODED\"\n\
        SecRule ARGS_POST:name \"@rx ^value$\" \"id:2,phase:2,deny,t:none\"";
    let m = ModSecurity::from_string(rules).expect("rules load");
    let mut tx = m.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/octet-stream")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(BODY).unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.has_intervention());
}
