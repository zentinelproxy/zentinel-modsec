use zentinel_modsec::ModSecurity;

#[test]
fn invalid_header_bytes_reach_byte_operators_in_both_directions() {
    let waf = ModSecurity::from_string(
        r#"
        SecRule REQUEST_HEADERS:X-Test "@rx ^\xff$" "id:1,phase:1,pass"
        SecRule REQUEST_HEADERS:X-Test "@validateUtf8Encoding" "id:2,phase:1,pass"
        SecRule RESPONSE_HEADERS:X-Test "@rx ^\xfe$" "id:3,phase:3,pass"
        SecRule RESPONSE_HEADERS:X-Test "@validateByteRange 32-126" "id:4,phase:3,pass"
    "#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
    tx.add_request_header_bytes(b"X-Test", b"\xff").unwrap();
    tx.process_request_headers().unwrap();
    tx.add_response_header_bytes(b"X-Test", b"\xfe").unwrap();
    tx.process_response_headers().unwrap();
    assert_eq!(tx.matched_rules(), &["1", "2", "3", "4"]);
}

#[test]
fn utf8_headers_match_the_existing_text_api() {
    let waf = ModSecurity::from_string(
        r#"
        SecRule REQUEST_HEADERS:X-Test "@streq café" "id:1,phase:1,pass"
        SecRule RESPONSE_HEADERS:X-Test "@streq café" "id:2,phase:3,pass"
    "#,
    )
    .unwrap();
    let run = |bytes| {
        let mut tx = waf.new_transaction();
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        if bytes {
            tx.add_request_header_bytes(b"X-Test", "café".as_bytes())
                .unwrap();
            tx.add_response_header_bytes(b"X-Test", "café".as_bytes())
                .unwrap();
        } else {
            tx.add_request_header("X-Test", "café").unwrap();
            tx.add_response_header("X-Test", "café").unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.process_response_headers().unwrap();
        tx.matched_rules().to_vec()
    };
    assert_eq!(run(true), ["1", "2"]);
    assert_eq!(run(true), run(false));
}
