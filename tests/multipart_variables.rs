//! The variables the multipart body processor fills besides `ARGS_POST`,
//! `FILES` and `MULTIPART_PART_HEADERS`: the part names and filenames, the
//! charset and language of an extended (`filename*`) filename, and the
//! duplicate part header flag.

use zentinel_modsec::ModSecurity;

/// The ids of the rules a multipart body with boundary `B` matched.
fn matched(rules: &str, body: &[u8]) -> Vec<String> {
    let engine = ModSecurity::from_string(&format!(
        "SecRuleEngine DetectionOnly\nSecRequestBodyAccess On\n{rules}"
    ))
    .expect("rules should load");
    let mut tx = engine.new_transaction();
    tx.process_uri("/upload", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "multipart/form-data; boundary=B")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().iter().map(ToString::to_string).collect()
}

/// A body of one part with this Content-Disposition value and content.
fn body(disposition: &str, content: &str) -> Vec<u8> {
    format!("--B\r\nContent-Disposition: {disposition}\r\n\r\n{content}\r\n--B--\r\n").into_bytes()
}

const STRICT: &str = r#"SecRule REQBODY_ERROR "!@eq 0" "id:200002,phase:2,pass"
SecRule MULTIPART_STRICT_ERROR "!@eq 0" "id:200003,phase:2,pass""#;

#[test]
fn part_names_and_filenames_are_collections_keyed_by_part_name() {
    let rules = r#"SecRule MULTIPART_NAME "@streq field" "id:1,phase:2,pass"
SecRule MULTIPART_FILENAME:upload "@streq a;b.php" "id:2,phase:2,pass"
SecRule &MULTIPART_FILENAME "@eq 1" "id:3,phase:2,pass"
SecRule FILES_NAMES "@streq upload" "id:4,phase:2,pass"
SecRule &FILES_NAMES "@eq 1" "id:5,phase:2,pass""#;
    let mut input = body(r#"form-data; name="field""#, "value");
    input.truncate(input.len() - "--B--\r\n".len());
    input.extend(body(
        r#"form-data; name="upload"; filename="a;b.php""#,
        "content",
    ));
    assert_eq!(matched(rules, &input), ["1", "2", "3", "4", "5"]);
}

#[test]
fn a_well_formed_body_sets_no_flag() {
    let rules = format!(
        "{STRICT}\n\
         SecRule MULTIPART_STRICT_ERROR \"@eq 0\" \"id:1,phase:2,pass\"\n\
         SecRule MULTIPART_DUPLICATE_PART_HEADER \"@eq 0\" \"id:2,phase:2,pass\"\n\
         SecRule MULTIPART_INVALID_QUOTING \"@eq 0\" \"id:3,phase:2,pass\""
    );
    let input = body(r#"form-data; name="f""#, "abc");
    assert_eq!(matched(&rules, &input), ["1", "2", "3"]);
    // LF line endings frame a body as well, but fail the strict check, as
    // in ModSecurity (MULTIPART_LF_LINE).
    let input = b"--B\nContent-Disposition: form-data; name=\"f\"\n\nabc\n--B--\n";
    assert_eq!(matched(&rules, input), ["200003", "2", "3"]);
}

#[test]
fn a_repeated_part_header_keeps_the_first_reading_and_is_flagged() {
    let rules = format!(
        "SecRule FILES \"@streq a\" \"id:1,phase:2,pass\"\n\
         SecRule MULTIPART_DUPLICATE_PART_HEADER \"@eq 1\" \"id:2,phase:2,pass\"\n{STRICT}"
    );
    let input = b"--B\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\
        Content-Disposition: form-data; name=\"f\"; filename=\"b\"\r\n\r\nabc\r\n--B--\r\n";
    assert_eq!(matched(&rules, input), ["1", "2", "200003"]);
}

#[test]
fn an_extended_filename_is_decoded_and_a_quoted_one_is_a_body_error() {
    let rules = format!(
        "SecRule FILES \"@streq evil;.txt\" \"id:1,phase:2,pass\"\n\
         SecRule MULTIPART_FILENAME:f \"@streq evil;.txt\" \"id:2,phase:2,pass\"\n\
         SecRule MULTIPART_INVALID_QUOTING \"@eq 1\" \"id:3,phase:2,pass\"\n{STRICT}"
    );
    let input = body(
        r#"form-data; name="f"; filename*=utf-8''evil%3B.txt"#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["1", "2"]);
    // An extended value is not a quoted string: ModSecurity rejects the
    // header, and the part has no filename.
    let input = body(
        r#"form-data; name="f"; filename*="utf-8''evil%3B.txt""#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["200002"]);
}

/// PHP takes a part for a file only by `filename=`: with whitespace before the
/// `=` it reads a form field, which here would be a file no `ARGS` rule sees.
/// ModSecurity v3 rejects whitespace on either side of the `=`, for `name` too.
#[test]
fn whitespace_beside_the_equals_sign_is_a_body_error() {
    for disposition in [
        r#"form-data; name="f"; filename ="a.txt""#,
        "form-data; name=\"f\"; filename\t=\"a.txt\"",
        r#"form-data; name="f"; filename= "a.txt""#,
        "form-data; name=f; filename =a",
        "form-data; name=f; filename* =utf-8''a",
        // one parameter as it should be does not excuse the other
        "form-data; name=f; filename =a; filename*=utf-8''a",
        r#"form-data; name="filename="; filename ="a.txt""#,
        r#"form-data; name ="f""#,
        r#"form-data; name= "f"; filename="a.txt""#,
    ] {
        assert_eq!(
            matched(STRICT, &body(disposition, "abc")),
            ["200002"],
            "{disposition}"
        );
    }
    // A folded header has whitespace where the line broke; folding alone fails
    // the strict check (MULTIPART_HEADER_FOLDING)
    for disposition in [
        "form-data; name=f; filename\r\n =a",
        "form-data; name=f; filename=\r\n\ta",
    ] {
        assert_eq!(
            matched(STRICT, &body(disposition, "abc")),
            ["200002", "200003"],
            "{disposition}"
        );
    }
    // Whitespace between parameters, and in a value, is fine
    let input = body("form-data ;\tname=\"f\" ;  filename=\"a = b.txt\"", "abc");
    assert!(matched(STRICT, &input).is_empty());
}

/// ModSecurity v3 (`request_body_processor/multipart.cc`,
/// `parse_content_disposition`) keys `MULTIPART_FILENAME_CHARSET` and
/// `MULTIPART_FILENAME_LANGUAGE` by part name, and sets them only when the
/// part's filename comes from `filename*`, the language only when it is not
/// empty.
const EXTENDED: &str = r#"SecRule MULTIPART_FILENAME:f "@streq my file;.txt" "id:1,phase:2,pass"
SecRule FILES:f "@streq my file;.txt" "id:2,phase:2,pass"
SecRule MULTIPART_FILENAME_CHARSET:f "@streq UTF-8" "id:3,phase:2,pass"
SecRule MULTIPART_FILENAME_LANGUAGE:f "@streq en" "id:4,phase:2,pass"
SecRule &MULTIPART_FILENAME_CHARSET "@eq 0" "id:5,phase:2,pass"
SecRule &MULTIPART_FILENAME_LANGUAGE "@eq 0" "id:6,phase:2,pass"
SecRule MULTIPART_FILENAME:f "@streq a.txt" "id:7,phase:2,pass""#;

#[test]
fn an_extended_filename_gives_its_charset_and_language_keyed_by_part_name() {
    let rules = format!("{EXTENDED}\n{STRICT}");
    let input = body(
        r#"form-data; name="f"; filename="a.txt"; filename*=UTF-8'en'my%20file%3B.txt"#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["1", "2", "3", "4"]);
    // The language is optional; an empty one is not set
    let input = body(
        r#"form-data; name="f"; filename*=UTF-8''my%20file%3b.txt"#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["1", "2", "3", "6"]);
}

#[test]
fn a_plain_or_empty_extended_filename_sets_no_charset_or_language() {
    let rules = format!("{EXTENDED}\n{STRICT}");
    let input = body(r#"form-data; name="f"; filename="a.txt""#, "abc");
    assert_eq!(matched(&rules, &input), ["5", "6", "7"]);
    // An empty `filename*` value leaves the plain filename in place, and
    // with it no charset or language
    let input = body(
        r#"form-data; name="f"; filename="a.txt"; filename*=UTF-8'en'"#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["5", "6", "7"]);
}

#[test]
fn a_malformed_extended_filename_sets_no_charset_or_language() {
    let rules = format!(
        "{EXTENDED}\n{STRICT}\n\
         SecRule MULTIPART_INVALID_QUOTING \"@eq 1\" \"id:8,phase:2,pass\""
    );
    // A bad percent escape (v3's -18) rejects the header
    let input = body(
        r#"form-data; name="f"; filename*=UTF-8'en'bad%G1.txt"#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["5", "6", "200002"]);
    // As does an unknown parameter after a valid `filename*` (-11): v3 sets
    // the charset and language only once the whole header has parsed
    let input = body(
        r#"form-data; name="f"; filename*=UTF-8'en'ok.txt; size=3"#,
        "abc",
    );
    assert_eq!(matched(&rules, &input), ["5", "6", "200002"]);
    // No closing quote after the language (-17) is invalid quoting as well
    let input = body(r#"form-data; name="f"; filename*=UTF-8'en"#, "abc");
    assert_eq!(matched(&rules, &input), ["5", "6", "200002", "200003", "8"]);
}
