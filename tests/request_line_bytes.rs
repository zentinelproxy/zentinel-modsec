use zentinel_modsec::ModSecurity;

#[test]
fn invalid_request_line_bytes_reach_byte_operators() {
    let waf = ModSecurity::from_string(
        r#"
        SecRule REQUEST_URI_RAW "@rx ^/a\xff\?q=\xfe$" "id:1,phase:1,pass"
        SecRule REQUEST_FILENAME "@rx ^/a\xff$" "id:2,phase:1,pass"
        SecRule ARGS_GET:q "@validateUtf8Encoding" "id:3,phase:1,pass"
        SecRule REQUEST_METHOD "@rx ^G\xfd$" "id:4,phase:1,pass"
        SecRule REQUEST_PROTOCOL "@validateByteRange 32-126" "id:5,phase:1,pass"
    "#,
    )
    .unwrap();
    let mut tx = waf.new_transaction();
    tx.process_uri_bytes(b"/a\xff?q=\xfe", b"G\xfd", b"HTTP/1.\xfc")
        .unwrap();
    tx.process_request_headers().unwrap();
    assert_eq!(tx.matched_rules(), &["1", "2", "3", "4", "5"]);
}

#[test]
fn utf8_request_line_matches_the_existing_text_api() {
    let waf = ModSecurity::from_string(
        r#"
        SecRule REQUEST_URI "@streq /café?q=thé" "id:1,phase:1,pass"
        SecRule ARGS_GET:q "@streq thé" "id:2,phase:1,pass"
        SecRule REQUEST_METHOD "@streq GET" "id:3,phase:1,pass"
        SecRule REQUEST_PROTOCOL "@streq HTTP/1.1" "id:4,phase:1,pass"
    "#,
    )
    .unwrap();
    let run = |bytes| {
        let mut tx = waf.new_transaction();
        if bytes {
            tx.process_uri_bytes("/café?q=thé".as_bytes(), b"GET", b"HTTP/1.1")
                .unwrap();
        } else {
            tx.process_uri("/café?q=thé", "GET", "HTTP/1.1").unwrap();
        }
        tx.process_request_headers().unwrap();
        tx.matched_rules().to_vec()
    };
    assert_eq!(run(true), ["1", "2", "3", "4"]);
    assert_eq!(run(true), run(false));
}
