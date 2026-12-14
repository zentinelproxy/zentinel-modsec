//! `SecParseXmlIntoArgs` and `ctl:parseXmlIntoArgs` (#189), as ModSecurity v3
//! implements them in `request_body_processor/xml.cc`.
//!
//! - `Off`, the default: the document is in `XML:` and not in `ARGS`.
//! - `On`: in `XML:`, and each leaf element is an argument in `ARGS`.
//! - `OnlyArgs`: each leaf element is in `ARGS`, and `XML:` is empty.
//!
//! An argument is named `xml.` and the local names of the leaf's path, its
//! value the leaf's text as written. Attributes never reach `ARGS`.
//! `REQUEST_BODY` stays the raw body in every mode.

use zentinel_modsec::ModSecurity;

const BODY: &[u8] = br#"<order id="7"><item> widget </item><note/></order>"#;

fn blocked(rules: &str, body: &[u8]) -> bool {
    let m =
        ModSecurity::from_string(&format!("SecRuleEngine On\n{rules}")).expect("rules should load");
    let mut tx = m.new_transaction();
    tx.process_uri("/api", "POST", "HTTP/1.1").unwrap();
    tx.add_request_header("Content-Type", "application/xml")
        .unwrap();
    tx.process_request_headers().unwrap();
    tx.append_request_body(body).unwrap();
    tx.process_request_body().unwrap();
    tx.has_intervention()
}

/// Whether a rule on `target` with `operator` fires under `mode` (no directive
/// when empty).
fn sees(mode: &str, target: &str, operator: &str) -> bool {
    let directive = if mode.is_empty() {
        String::new()
    } else {
        format!("SecParseXmlIntoArgs {mode}\n")
    };
    blocked(
        &format!("{directive}SecRule {target} \"{operator}\" \"id:1,phase:2,deny\""),
        BODY,
    )
}

#[test]
fn off_is_the_default_and_keeps_xml_out_of_args() {
    for mode in ["", "Off"] {
        assert!(!sees(mode, "&ARGS", "@gt 0"), "mode {mode:?}");
        assert!(
            !sees(mode, "ARGS_NAMES", "@beginsWith xml."),
            "mode {mode:?}"
        );
        assert!(sees(mode, "XML:/*", "@contains widget"), "mode {mode:?}");
        assert!(sees(mode, "XML://@*", "@streq 7"), "mode {mode:?}");
    }
}

#[test]
fn on_adds_the_leaf_elements_to_args_and_keeps_xml() {
    assert!(sees("On", "ARGS:xml.order.item", "@rx ^ widget $"));
    // An empty leaf is an argument with an empty value.
    assert!(sees("On", "&ARGS:xml.order.note", "@eq 1"));
    // Only leaves: `order` has children; `id` is an attribute.
    assert!(sees("On", "&ARGS", "@eq 2"));
    assert!(sees("On", "XML:/*", "@contains widget"));
    assert!(sees("On", "XML://@*", "@streq 7"));
}

#[test]
fn only_args_fills_args_and_leaves_xml_empty() {
    assert!(sees("OnlyArgs", "ARGS:xml.order.item", "@rx ^ widget $"));
    assert!(sees("OnlyArgs", "&ARGS", "@eq 2"));
    assert!(!sees("OnlyArgs", "&XML", "@gt 0"));
}

#[test]
fn request_body_stays_raw_in_every_mode() {
    for mode in ["Off", "On", "OnlyArgs"] {
        assert!(
            sees(mode, "REQUEST_BODY", "@contains <item> widget </item>"),
            "{mode}"
        );
    }
}

#[test]
fn the_directive_is_case_insensitive_and_checked() {
    assert!(sees("onlyargs", "&ARGS", "@eq 2"));
    let err = ModSecurity::from_string("SecParseXmlIntoArgs Yes").err();
    assert!(err.is_some(), "an invalid value must fail the load");
}

#[test]
fn ctl_turns_it_on_for_one_transaction() {
    let rules = "SecAction \"id:1,phase:1,pass,nolog,ctl:parseXmlIntoArgs=On\"\n\
                 SecRule ARGS:xml.order.item \"@contains widget\" \"id:2,phase:2,deny\"";
    assert!(blocked(rules, BODY));
}

#[test]
fn ctl_overrides_the_directive() {
    let rules = "SecParseXmlIntoArgs On\n\
                 SecAction \"id:1,phase:1,pass,nolog,ctl:parseXmlIntoArgs=Off\"\n\
                 SecRule &ARGS \"@gt 0\" \"id:2,phase:2,deny\"";
    assert!(!blocked(rules, BODY));
    let rules = "SecAction \"id:1,phase:1,pass,nolog,ctl:parseXmlIntoArgs=OnlyArgs\"\n\
                 SecRule &XML \"@eq 0\" \"id:2,phase:2,deny\"";
    assert!(blocked(rules, BODY));
}

/// CDATA and entity references are text, so they reach the argument.
#[test]
fn cdata_and_entities_reach_the_argument() {
    let body = br#"<o><q><![CDATA[1 UNION]]>&#32;SELECT &amp; x</q></o>"#;
    let rules = "SecParseXmlIntoArgs On\n\
                 SecRule ARGS:xml.o.q \"@streq 1 UNION SELECT & x\" \"id:1,phase:2,deny\"";
    assert!(blocked(rules, body));
}
