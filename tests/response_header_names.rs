//! `RESPONSE_HEADERS_NAMES` lists the response header names the way
//! `REQUEST_HEADERS_NAMES` lists the request's.

use zentinel_modsec::ModSecurity;

#[test]
fn response_header_names_are_listed_once_per_value() {
    let engine = ModSecurity::from_string(
        r#"SecRuleEngine DetectionOnly
SecRule &RESPONSE_HEADERS_NAMES "@eq 3" "id:1,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES "@streq x-color" "id:2,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES:X-Color "@streq x-color" "id:3,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES:/^x-/ "@streq x-color" "id:4,phase:3,pass"
SecRule RESPONSE_HEADERS_NAMES:x-missing "@unconditionalMatch" "id:5,phase:3,pass""#,
    )
    .unwrap();
    let mut tx = engine.new_transaction();
    tx.add_response_header("X-Color", "green").unwrap();
    tx.add_response_header("x-color", "blue").unwrap();
    tx.add_response_header("Server", "test").unwrap();
    tx.set_response_status(200, "HTTP/1.1");
    tx.process_response_headers().unwrap();
    assert_eq!(tx.matched_rules(), ["1", "2", "3", "4"]);
    assert_eq!(
        tx.matched_data()[1].variable,
        "RESPONSE_HEADERS_NAMES:x-color"
    );
}
