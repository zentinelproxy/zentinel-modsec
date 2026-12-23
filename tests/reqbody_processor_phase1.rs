//! `REQBODY_PROCESSOR` before the body is processed (#200).
//!
//! ModSecurity v3 sets it to MULTIPART or URLENCODED when the Content-Type
//! header is added (`Transaction::addRequestHeader`, `src/transaction.cc`), and
//! to the processor `ctl:requestBodyProcessor` names when the action runs
//! (`src/actions/ctl/`). CRS 920400 reads it in phase 1.

use zentinel_modsec::{ModSecurity, Transaction};

fn headers_processed(rules: &str, content_types: &[&str]) -> Transaction {
    let rules = format!("SecRuleEngine On\nSecRequestBodyAccess On\n{rules}\n");
    let mut tx = ModSecurity::from_string(&rules).unwrap().new_transaction();
    tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    for content_type in content_types {
        tx.add_request_header("Content-Type", content_type).unwrap();
    }
    tx.process_request_headers().unwrap();
    tx
}

fn denied_in_phase1(rules: &str, content_types: &[&str]) -> bool {
    headers_processed(rules, content_types)
        .intervention()
        .is_some()
}

fn is_processor(name: &str) -> String {
    format!("SecRule REQBODY_PROCESSOR \"@streq {name}\" \"id:2,phase:1,deny\"")
}

const MULTIPART: &str = "multipart/form-data; boundary=x";
const FORM: &str = "application/x-www-form-urlencoded";

#[test]
fn content_type_sets_multipart_and_urlencoded() {
    for (content_type, name) in [
        (MULTIPART, "MULTIPART"),
        (" Multipart/Form-Data; boundary=x", "MULTIPART"),
        (FORM, "URLENCODED"),
        (
            "application/x-www-form-urlencoded; charset=utf-8",
            "URLENCODED",
        ),
    ] {
        assert!(
            denied_in_phase1(&is_processor(name), &[content_type]),
            "{content_type}"
        );
    }
}

/// v3 leaves the variable alone for these, and CRS 901340 fires on them.
#[test]
fn other_content_types_select_none() {
    let any = "SecRule REQBODY_PROCESSOR \"@rx .\" \"id:2,phase:1,deny\"";
    for content_types in [
        &["application/json"][..],
        &["text/xml"],
        &["text/plain"],
        &[],
    ] {
        assert!(!denied_in_phase1(any, content_types), "{content_types:?}");
    }
}

/// The body is processed by the first Content-Type, so the variable must not
/// name the processor of another.
#[test]
fn first_content_type_decides() {
    assert!(denied_in_phase1(
        &is_processor("MULTIPART"),
        &[MULTIPART, FORM]
    ));
    assert!(denied_in_phase1(
        &is_processor("URLENCODED"),
        &[FORM, MULTIPART]
    ));
}

#[test]
fn ctl_sets_it_for_the_rules_that_follow() {
    for name in ["JSON", "XML", "URLENCODED", "MULTIPART"] {
        let rules = format!(
            "SecAction \"id:1,phase:1,pass,nolog,ctl:requestBodyProcessor={name}\"\n{}",
            is_processor(name)
        );
        assert!(denied_in_phase1(&rules, &["text/plain"]), "{name}");
        // It replaces what the Content-Type selected.
        assert!(denied_in_phase1(&rules, &[FORM]), "{name} over a form");
    }
}

/// The shape of CRS 920400, the upload limit.
#[test]
fn upload_limit_applies_to_multipart_only() {
    let rules = "SecAction \"id:1,phase:1,pass,nolog,setvar:tx.max_file_size=100\"\n\
         SecRule &TX:MAX_FILE_SIZE \"@eq 1\" \"id:920400,phase:1,deny,chain\"\n\
             SecRule REQBODY_PROCESSOR \"@streq MULTIPART\" \"chain\"\n\
                 SecRule REQUEST_HEADERS:Content-Type \"@rx boundary\" \"t:none\"";
    assert!(denied_in_phase1(rules, &[MULTIPART]));
    assert!(!denied_in_phase1(rules, &[FORM]));
}

/// Knowing the processor in phase 1 changes nothing about the body.
#[test]
fn body_is_still_processed_in_phase_2() {
    let rules = "SecRule ARGS:a \"@streq attack\" \"id:1,phase:2,deny\"";
    let mut tx = headers_processed(rules, &[FORM]);
    tx.append_request_body(b"a=attack").unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.intervention().is_some());

    let mut tx = headers_processed(rules, &[MULTIPART]);
    tx.append_request_body(
        b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nattack\r\n--x--\r\n",
    )
    .unwrap();
    tx.process_request_body().unwrap();
    assert!(tx.intervention().is_some());
}
