//! `t:htmlEntityDecode` decodes an entity with or without its `;`.
//!
//! ModSecurity v3 takes the `;` as optional
//! (`src/actions/transformations/html_entity_decode.cc`), as browsers do for
//! numeric entities and names such as `&lt`. CRS XSS rules run their patterns
//! on the decoded value.

use zentinel_modsec::ModSecurity;

/// Whether `operator` matches the argument after `t:htmlEntityDecode` and the
/// transformations in `then`.
fn matches(operator: &str, value: &str, then: &str) -> bool {
    let modsec = ModSecurity::from_string(&format!(
        "SecRuleEngine On\n\
         SecRule ARGS:a \"{operator}\" \
         \"id:1,phase:1,deny,status:403,t:none,t:htmlEntityDecode{then}\"\n"
    ))
    .unwrap();
    let mut tx = modsec.new_transaction();
    tx.process_uri(&format!("/?a={value}"), "GET", "HTTP/1.1")
        .unwrap();
    tx.add_request_header("Host", "example.com").unwrap();
    tx.process_request_headers().unwrap();
    tx.intervention().is_some()
}

#[test]
fn entity_without_semicolon_is_decoded() {
    // &#60script&#62, &#x3cscript&#x3e, &ltscript&gt
    for value in [
        "%26%2360script%26%2362",
        "%26%23x3cscript%26%23x3e",
        "%26ltscript%26gt",
    ] {
        assert!(matches("@streq <script>", value, ""), "{value}");
    }
}

#[test]
fn entity_with_semicolon_is_decoded() {
    // &#60;script&#62;, &lt;script&gt;
    for value in ["%26%2360;script%26%2362;", "%26lt;script%26gt;"] {
        assert!(matches("@streq <script>", value, ""), "{value}");
    }
}

#[test]
fn ampersand_that_starts_no_entity_is_kept() {
    for (value, kept) in [
        ("%26%23script%26%23", "&#script&#"),
        ("%26lscript%26g", "&lscript&g"),
    ] {
        assert!(matches(&format!("@streq {kept}"), value, ""), "{value}");
    }
}

/// CRS 941140 looks for `url(javascript` after `t:removeWhitespace`. In v3
/// that removes the byte 0xA0, which `&nbsp;` decodes to
/// (`src/actions/transformations/remove_whitespace.cc`).
#[test]
fn decoded_nbsp_is_removed_as_whitespace() {
    for value in [
        "url(%26nbsp;javascript",
        "url(java%26%23160;script",
        "url(java%26%23xa0script",
        "url(%26NonBreakingSpace;java%0ascript",
        "url(%a0javascript",
        "url(%c2%a0javascript",
    ] {
        assert!(
            matches("@streq url(javascript", value, ",t:removeWhitespace"),
            "{value}"
        );
    }
}
