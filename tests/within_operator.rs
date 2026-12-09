//! `@within` matches when the value occurs anywhere in the expanded list, and
//! an empty value always matches, as ModSecurity v3's `Within::evaluate`
//! (`src/operators/within.cc`) searches the list with `std::string::find`.
//! CRS writes its lists with delimiters (`/proxy/`, `.bak/`, `|text/xml|`) so
//! that a substring search finds only whole entries.

use zentinel_modsec::ModSecurity;

fn matched(rules: &str, uri: &str) -> Vec<String> {
    let m = ModSecurity::from_string(rules).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri(uri, "GET", "HTTP/1.1").unwrap();
    tx.process_request_headers().unwrap();
    tx.process_request_body().unwrap();
    tx.matched_rules().to_vec()
}

#[test]
fn the_value_is_found_anywhere_in_a_written_list() {
    let rules = r#"SecRuleEngine On
SecRule ARGS:x "@within HTTP/1.1 HTTP/2.0" "id:1,phase:2,pass"
SecRule ARGS:x "!@within HTTP/1.1 HTTP/2.0" "id:2,phase:2,pass"
"#;
    assert_eq!(matched(rules, "/?x=HTTP/2.0"), ["1"]);
    assert_eq!(matched(rules, "/?x=1.1"), ["1"], "part of an entry");
    assert_eq!(matched(rules, "/?x=1%20HTTP"), ["1"], "across two entries");
    assert_eq!(matched(rules, "/?x=HTTP/3"), ["2"]);
}

#[test]
fn an_empty_value_is_within_any_list() {
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.words=coffee tea'"
SecRule ARGS:x "@within coffee tea" "id:2,phase:2,pass"
SecRule ARGS:x "!@within %{tx.words}" "id:3,phase:2,pass"
SecRule ARGS:x "@within %{tx.words}cake" "id:4,phase:2,pass"
"#;
    assert_eq!(matched(rules, "/?x="), ["1", "2", "4"]);
}

#[test]
fn a_list_from_a_macro_is_searched_the_same_way() {
    // 3 borrows the list from TX; 4 expands a macro with text after it.
    let rules = r#"SecRuleEngine On
SecAction "id:1,phase:1,pass,nolog,setvar:'tx.words=coffee tea'"
SecRule ARGS:x "@within %{tx.words}" "id:3,phase:2,pass"
SecRule ARGS:x "@within %{tx.words}cake" "id:4,phase:2,pass"
"#;
    assert_eq!(matched(rules, "/?x=te"), ["1", "3", "4"]);
    assert_eq!(matched(rules, "/?x=teacake"), ["1", "4"]);
    assert_eq!(matched(rules, "/?x=milk"), ["1"]);
}
