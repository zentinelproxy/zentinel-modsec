//! Request data for variable resolution.

use super::collection::{Collection, HashMapCollection};
use super::json::flatten_json_body;
use std::borrow::Cow;

/// Request data container.
#[derive(Debug, Clone, Default)]
pub struct RequestData {
    /// HTTP method.
    pub method: String,
    /// Request URI (with query string).
    pub uri: String,
    /// Raw URI.
    pub uri_raw: String,
    /// Request path (without query string).
    pub path: String,
    /// Query string.
    pub query_string: String,
    /// HTTP protocol version.
    pub protocol: String,
    /// Request headers.
    pub headers: HashMapCollection,
    /// GET arguments.
    pub args_get: HashMapCollection,
    /// POST arguments.
    pub args_post: HashMapCollection,
    /// Cookies.
    pub cookies: HashMapCollection,
    /// The XML body flattened for `XML:` targets: element text as
    /// `xml.<path>`, attributes as `@xml.<path>.@<name>`. Empty with
    /// `SecParseXmlIntoArgs OnlyArgs`, as v3 then builds no document.
    pub xml: HashMapCollection,
    /// Multipart part headers (key = part name, value = full header line),
    /// populated by the multipart body processor. Mirrors ModSecurity's
    /// `MULTIPART_PART_HEADERS` collection.
    pub multipart_part_headers: HashMapCollection,
    /// Uploaded files (key = part name, value = client-supplied filename),
    /// populated by the multipart body processor. Backs `FILES`/`FILES_NAMES`.
    pub files: HashMapCollection,
    /// Size in bytes of each uploaded file (key = part name), populated by
    /// the multipart body processor. Backs `FILES_SIZES`.
    pub files_sizes: HashMapCollection,
    /// Total size in bytes of all uploaded files. Backs `FILES_COMBINED_SIZE`.
    pub files_combined_size: u64,
    /// Name of every multipart part (key = value = part name). Backs
    /// `MULTIPART_NAME`.
    pub multipart_names: HashMapCollection,
    /// Filename of every multipart part that has one (key = part name).
    /// Backs `MULTIPART_FILENAME`.
    pub multipart_filenames: HashMapCollection,
    /// Charset of every part whose filename came from `filename*` (key =
    /// part name). Backs `MULTIPART_FILENAME_CHARSET`.
    pub multipart_filename_charsets: HashMapCollection,
    /// Language of every part whose filename came from `filename*` and
    /// gave one (key = part name). Backs `MULTIPART_FILENAME_LANGUAGE`.
    pub multipart_filename_languages: HashMapCollection,
    /// What the multipart processor's strict checks found, backing the
    /// `MULTIPART_*` flag variables; `None` when it did not run.
    pub multipart: Option<super::MultipartFlags>,
    /// Identifier unique to this transaction. Backs `UNIQUE_ID`.
    pub unique_id: String,
    /// When the transaction was created. `DURATION` counts from here, on
    /// the monotonic clock so that a wall-clock step cannot skew it.
    pub(crate) started: Option<std::time::Instant>,
    /// Name of the body processor for the request body (`MULTIPART`,
    /// `URLENCODED`, `JSON`, `XML`, or empty when none is selected). Before
    /// the body is processed, the one its Content-Type or
    /// `ctl:requestBodyProcessor` selects. Backs `REQBODY_PROCESSOR`.
    pub body_processor: String,
    /// Why the body processor could not process the body, if it failed.
    ///
    /// Backs `REQBODY_ERROR` (1 when set, 0 otherwise) and
    /// `REQBODY_ERROR_MSG`. CRS rule 200002 blocks on this, which only works
    /// if a failed parse is observable: a strict parser rejecting a payload
    /// that the origin application happily accepts is a bypass when it
    /// happens quietly.
    pub body_error: Option<String>,
    /// Request body.
    pub body: Vec<u8>,
    /// Whether acquisition exceeded the configured body limit.
    pub inbound_data_error: bool,
    /// Client IP address.
    pub client_ip: String,
    /// Client port.
    pub client_port: u16,
    /// Server name.
    pub server_name: String,
    /// Local address the connection was accepted on. Backs `SERVER_ADDR`.
    pub server_addr: String,
    /// Server port.
    pub server_port: u16,
}

impl RequestData {
    /// Create new request data.
    pub fn new() -> Self {
        Self::default()
    }

    /// Set the URI and parse path/query string.
    ///
    /// As libmodsecurity v3's `Transaction::processURI`: `REQUEST_URI_RAW`
    /// (and `REQUEST_LINE`) keep the URI as it arrived. A fragment is dropped
    /// from everything else. `REQUEST_FILENAME` (and `REQUEST_BASENAME`) is
    /// the path before the first `?`, and `REQUEST_URI` the whole URI, both
    /// `%XX`-decoded by `uri_decode` (a `+` and an invalid escape kept);
    /// `REQUEST_URI` of an absolute-form URI starts at its path.
    /// `QUERY_STRING` stays raw; its arguments are form-decoded.
    pub fn set_uri(&mut self, uri: &str) {
        self.uri_raw = uri.to_string();
        let uri = uri.split_once('#').map_or(uri, |(before, _)| before);
        self.uri = request_uri(&uri_decode(uri));

        if let Some((path, query)) = uri.split_once('?') {
            self.path = uri_decode(path);
            self.query_string = query.to_string();
            self.parse_query_string(&self.query_string.clone());
        } else {
            self.path = uri_decode(uri);
            self.query_string.clear();
        }
    }

    /// Set the HTTP method.
    pub fn set_method(&mut self, method: &str) {
        self.method = method.to_string();
    }

    /// Set the protocol.
    pub fn set_protocol(&mut self, protocol: &str) {
        self.protocol = protocol.to_string();
    }

    /// Add a request header.
    pub fn add_header(&mut self, name: &str, value: &str) {
        let lower = name.to_lowercase();
        if lower == "cookie" {
            self.parse_cookie_header(value);
        }
        self.headers.add(lower, value.to_string());
    }

    /// Parse a `Cookie` request header into the cookies collection.
    fn parse_cookie_header(&mut self, value: &str) {
        for pair in value.split(';') {
            let pair = pair.trim();
            if pair.is_empty() {
                continue;
            }
            match pair.split_once('=') {
                Some((k, v)) => self.cookies.add(k.trim().to_string(), v.trim().to_string()),
                None => self.cookies.add(pair.to_string(), String::new()),
            }
        }
    }

    /// Append to request body.
    pub fn append_body(&mut self, data: &[u8]) {
        self.body.extend_from_slice(data);
    }

    /// Get body as string.
    pub fn body_str(&self) -> String {
        // Bytes that are not UTF-8 kept as themselves (crate::bytes)
        crate::bytes::text(&self.body)
    }

    /// Get body length.
    pub fn body_length(&self) -> usize {
        self.body.len()
    }

    /// Parse query string into args_get.
    fn parse_query_string(&mut self, qs: &str) {
        for pair in qs.split('&') {
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                // URL decode
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_get.add(key, value);
            } else if !pair.is_empty() {
                let key = form_decode(pair);
                self.args_get.add(key, String::new());
            }
        }
    }

    /// Parse a `multipart/form-data` body with libmodsecurity v3's processor
    /// (`super::multipart`).
    ///
    /// Populates `args_post` from form fields, `files` and `files_sizes` from
    /// file parts, `multipart_part_headers` with every part header line keyed
    /// by the part name (ModSecurity `MULTIPART_PART_HEADERS` semantics),
    /// `multipart_names` and `multipart_filenames` with the name of every
    /// part and the filename of every file part (`MULTIPART_NAME`,
    /// `MULTIPART_FILENAME`), `multipart_filename_charsets` and
    /// `multipart_filename_languages` from a `filename*` filename
    /// (`MULTIPART_FILENAME_CHARSET`, `MULTIPART_FILENAME_LANGUAGE`), and
    /// `multipart` with what the strict checks found (the `MULTIPART_*`
    /// variables). An error is recorded in `body_error`, as v3 records it
    /// (`REQBODY_ERROR`); the arguments read before it are kept. Returns
    /// `false` when parsing stopped on an error.
    ///
    /// The body is split as bytes, not as text: an uploaded file is usually
    /// not valid UTF-8, and a lossy conversion would change its length,
    /// which `FILES_SIZES` and `FILES_COMBINED_SIZE` must report exactly.
    pub fn parse_multipart_body(&mut self, content_type: &str) -> bool {
        let mp = super::multipart::parse(content_type, &self.body);
        for (name, line) in mp.part_headers {
            self.multipart_part_headers.add(name, line);
        }
        for part in mp.parts {
            self.multipart_names
                .add(part.name.clone(), part.name.clone());
            if let Some(charset) = part.filename_charset {
                self.multipart_filename_charsets
                    .add(part.name.clone(), charset);
            }
            if let Some(language) = part.filename_language {
                self.multipart_filename_languages
                    .add(part.name.clone(), language);
            }
            match part.filename {
                Some(filename) => {
                    let size = part.value.len() as u64;
                    self.files_sizes.add(part.name.clone(), size.to_string());
                    self.files_combined_size += size;
                    self.multipart_filenames
                        .add(part.name.clone(), filename.clone());
                    self.files.add(part.name, filename);
                }
                None => self
                    .args_post
                    .add(part.name, crate::bytes::text_from_vec(part.value)),
            }
        }
        self.body_processor = "MULTIPART".to_string();
        if let Some(e) = mp.error {
            self.body_error
                .get_or_insert_with(|| format!("Multipart parsing error: {e}"));
        }
        let parsed = !mp.flags.fatal;
        self.multipart = Some(mp.flags);
        parsed
    }

    /// Parse form body into args_post.
    pub fn parse_form_body(&mut self) {
        let body_str = self.body_str();
        for pair in body_str.split('&') {
            if let Some(pos) = pair.find('=') {
                let key = &pair[..pos];
                let value = &pair[pos + 1..];
                let key = form_decode(key);
                let value = form_decode(value);
                self.args_post.add(key, value);
            } else if !pair.is_empty() {
                // A parameter with no `=` is a name with an empty value, which
                // is how application frameworks parse it. Dropping it here was
                // a bypass: percent-encoding the `=` leaves a body with no
                // literal separator, so the whole body became invisible to
                // ARGS and ARGS_NAMES while the origin still saw a parameter.
                // The query-string parser has always handled this shape.
                self.args_post.add(form_decode(pair), String::new());
            }
        }
    }

    /// Parse a JSON body into `args_post`, mirroring ModSecurity's JSON
    /// request body processor.
    ///
    /// Every scalar in the document becomes one argument named by its path,
    /// prefixed with `json.` and joined with `.`, with array indices as path
    /// segments — the naming libmodsecurity uses, so CRS exclusions written as
    /// `ARGS:json.user.name` keep working:
    ///
    /// ```text
    /// {"user": {"name": "bob"}, "tags": ["a", "b"]}
    ///   -> json.user.name = bob
    ///      json.tags.0    = a
    ///      json.tags.1    = b
    /// ```
    ///
    /// Returns `Ok(())` on success, or the reason the body could not be
    /// processed. The caller must surface that reason rather than treating it
    /// as an empty body: a strict parser rejecting a payload that the origin
    /// application accepts is a bypass if it happens quietly.
    pub fn parse_json_body(&mut self) -> Result<(), String> {
        self.body_processor = "JSON".to_string();

        // A body that is empty or only whitespace has nothing to inspect, and
        // is not a parse failure. Clients legitimately send an empty body with
        // `Content-Type: application/json` on POST and DELETE; reporting that
        // as an error would make CRS rule 200002 block them.
        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }

        // Arguments are added while the body is parsed, so a body that turns
        // out to be malformed, such as one cut short by `ProcessPartial`,
        // keeps what came before the error (see `super::json`).
        if let Err(msg) = flatten_json_body(&self.body, &mut self.args_post) {
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        Ok(())
    }

    /// Parse an XML body.
    ///
    /// ModSecurity exposes XML through an XPath-selected `XML:` variable. That
    /// needs an XPath engine, which this does not have, so each text node and
    /// attribute is kept in `xml`, named by its element path, prefixed `xml.`
    /// (`@xml.` for an attribute), and `XML:/*` and `XML://@*` are answered from it:
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> xml.order.item      = widget
    ///      @xml.order.item.@id = 7
    /// ```
    ///
    /// `mode` is `SecParseXmlIntoArgs`. With `On` or `OnlyArgs`, each leaf
    /// element (one with no child element) is also an argument in `ARGS`, as
    /// v3's SAX handler adds it (`MSCSAXHandler`, `request_body_processor/xml.cc`):
    /// named by the local names of its path under the pseudo root `xml`, its
    /// value the element's text as written, whitespace and an empty element
    /// included, attributes not at all. `OnlyArgs` leaves `xml` empty. With
    /// `Off`, v3's default, the document is not in `ARGS`.
    ///
    /// ```text
    /// <order><item id="7">widget</item></order>
    ///   -> ARGS:xml.order.item = widget
    /// ```
    ///
    /// The whole document's text is also available as `REQUEST_BODY`.
    pub fn parse_xml_body(&mut self, mode: crate::parser::XmlArgsMode) -> Result<(), String> {
        use quick_xml::events::Event;

        self.body_processor = "XML".to_string();

        if self.body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(());
        }

        let mut reader = quick_xml::Reader::from_reader(self.body.as_slice());
        reader.config_mut().check_end_names = true;
        // `<item/>` arrives as an opening and a closing tag, so that it is
        // closed like any other element.
        reader.config_mut().expand_empty_elements = true;

        let into_xml = mode != crate::parser::XmlArgsMode::OnlyArgs;
        let into_args = mode != crate::parser::XmlArgsMode::Off;

        let mut path: Vec<String> = Vec::new();
        // The local names of `path`, for the argument names.
        let mut local_path: Vec<String> = Vec::new();
        // Whether each open element has a child element so far.
        let mut has_child: Vec<bool> = Vec::new();
        // Text arrives in fragments, split around entity references. Buffering
        // per element and flushing on the closing tag keeps a value whole: a
        // payload written as `UNION&#32;SELECT` would otherwise be split into
        // pieces small enough for every rule to miss.
        let mut text: Vec<String> = Vec::new();
        let (mut xml_count, mut args_count) = (0usize, 0usize);
        let mut unresolved_entity: Option<String> = None;
        let mut invalid_name = false;
        // Whether the document declares an encoding other than UTF-8.
        let mut other_encoding = false;
        let mut buf = Vec::new();

        macro_rules! cap {
            ($into:ident, $count:ident, $name:expr, $value:expr) => {
                if push_xml_arg(&$name, $value, &mut self.$into, &mut $count) {
                    let msg = xml_limit_message();
                    self.body_error = Some(msg.clone());
                    return Err(msg);
                }
            };
        }

        // The body is not well-formed XML, which libxml2 would not read.
        macro_rules! parse_error {
            ($error:expr) => {{
                let msg = format!("XML parsing error: {}", $error);
                self.body_error = Some(msg.clone());
                return Err(msg);
            }};
        }

        loop {
            match reader.read_event_into(&mut buf) {
                Ok(Event::Start(e)) => {
                    if path.len() >= MAX_XML_DEPTH {
                        let msg = format!(
                            "XML body exceeded {MAX_XML_DEPTH} levels of nesting; \
                             only part of the body was inspected"
                        );
                        self.body_error = Some(msg.clone());
                        return Err(msg);
                    }
                    invalid_name |= !is_xml_name(e.name().as_ref(), other_encoding);
                    path.push(decode_name(e.name().as_ref()));
                    local_path.push(decode_name(e.local_name().as_ref()));
                    if let Some(parent) = has_child.last_mut() {
                        *parent = true;
                    }
                    has_child.push(false);
                    text.push(String::new());

                    // An attribute that is not well-formed (a value without
                    // quotes, no value, a repeated name) makes a document
                    // libxml2 does not read, so it is a body error rather
                    // than an attribute to skip.
                    for attr in e.attributes() {
                        let attr = match attr {
                            Ok(attr) => attr,
                            Err(error) => parse_error!(error),
                        };
                        let attr_name = decode_name(attr.key.as_ref());
                        invalid_name |= !is_xml_name(attr.key.as_ref(), other_encoding);
                        // A namespace declaration (`xmlns`, `xmlns:p`) is
                        // document structure, not data (Namespaces in XML
                        // 1.0, section 3). Flattening it put `xmlns` into
                        // ARGS_NAMES, which CRS 941130 reads as an XSS
                        // attribute vector, blocking any namespaced document.
                        // The declaration stays visible in REQUEST_BODY.
                        if is_namespace_declaration(&attr_name) {
                            continue;
                        }
                        let value = attr
                            .decoded_and_normalized_value(
                                quick_xml::XmlVersion::Implicit1_0,
                                reader.decoder(),
                            )
                            .map(|v| v.into_owned())
                            .unwrap_or_default();
                        if into_xml {
                            let name = format!("@xml.{}.@{}", path.join("."), attr_name);
                            cap!(xml, xml_count, name, value);
                        }
                    }
                }
                Ok(Event::End(_)) => {
                    if let Some(collected) = text.pop() {
                        let trimmed = collected.trim();
                        if into_xml && !trimmed.is_empty() && !path.is_empty() {
                            let name = format!("xml.{}", path.join("."));
                            cap!(xml, xml_count, name, trimmed.to_string());
                        }
                        if into_args && has_child.last() == Some(&false) {
                            let name = format!("xml.{}", local_path.join("."));
                            cap!(args_post, args_count, name, collected);
                        }
                    }
                    path.pop();
                    local_path.pop();
                    has_child.pop();
                }
                Ok(Event::Text(e)) => {
                    if let (Some(current), Ok(t)) = (text.last_mut(), e.decode()) {
                        current.push_str(t.as_ref());
                    }
                }
                Ok(Event::CData(e)) => {
                    // CDATA is text that is deliberately not markup, and a
                    // classic place to hide a payload.
                    if let Some(current) = text.last_mut() {
                        current.push_str(&crate::bytes::text_cow(e.as_ref()));
                    }
                }
                Ok(Event::GeneralRef(e)) => {
                    let name = e.decode().map(|n| n.into_owned()).unwrap_or_default();
                    match resolve_entity(&name) {
                        Some(resolved) => {
                            if let Some(current) = text.last_mut() {
                                current.push_str(&resolved);
                            }
                        }
                        None => {
                            // A custom entity. Expanding it is how XXE and
                            // billion-laughs work, so this deliberately does
                            // not. But the origin application may expand it,
                            // and content this engine cannot see is content it
                            // cannot inspect -- so say so rather than treat
                            // the document as fully examined.
                            unresolved_entity.get_or_insert(name);
                        }
                    }
                }
                Ok(Event::Decl(e)) => {
                    other_encoding = matches!(e.encoding(), Some(Ok(encoding))
                        if ![&b"UTF-8"[..], b"US-ASCII"]
                            .iter()
                            .any(|utf8| encoding.eq_ignore_ascii_case(utf8)));
                }
                Ok(Event::Eof) => break,
                Ok(_) => {}
                Err(e) => parse_error!(e),
            }
            buf.clear();
        }

        // Elements left open at end of input mean the document was cut short.
        // quick-xml reports EOF rather than an error for this, so a truncated
        // body would otherwise look like a complete one that simply had less
        // in it.
        if !path.is_empty() {
            let msg = format!(
                "XML body ended with {} element(s) still open; the document is truncated \
                 and was only partly inspected",
                path.len()
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        // Reported at the end, so that the rest of the document is inspected
        // even by rules that go on after a body error.
        if invalid_name {
            parse_error!("invalid element or attribute name");
        }

        if let Some(name) = unresolved_entity {
            let msg = format!(
                "XML body references the undeclared or custom entity '&{name};', which is \
                 not expanded (expanding it is how XXE and entity-expansion attacks work). \
                 Any content it carries was not inspected."
            );
            self.body_error = Some(msg.clone());
            return Err(msg);
        }

        Ok(())
    }

    /// Get all arguments (GET + POST combined).
    pub fn all_args(&self) -> Vec<(&str, &str)> {
        let mut all = self.args_get.all();
        all.extend(self.args_post.all());
        all
    }
}

/// Most arguments extracted from a single XML body.
const MAX_XML_ARGS: usize = 4096;

/// Deepest element nesting the XML processor will descend.
///
/// quick-xml is a pull parser and does not recurse, so this bounds work and
/// argument-name length rather than stack depth.
const MAX_XML_DEPTH: usize = 64;

fn xml_limit_message() -> String {
    format!(
        "XML body exceeded {MAX_XML_ARGS} extracted values; only part of the \
         body was inspected"
    )
}

/// Resolve an entity reference this engine is willing to expand.
///
/// The five predefined XML entities and numeric character references only.
/// Custom entities declared in an internal DTD subset are deliberately not
/// resolved: expanding those is precisely the mechanism behind XXE and
/// billion-laughs, and no amount of care makes expanding attacker-supplied
/// entity definitions safe.
fn resolve_entity(name: &str) -> Option<String> {
    if let Some(predefined) = quick_xml::escape::resolve_predefined_entity(name) {
        return Some(predefined.to_string());
    }
    // Numeric character references: &#65; and &#x41;.
    let digits = name.strip_prefix('#')?;
    let code = match digits.strip_prefix(['x', 'X']) {
        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
        None => digits.parse::<u32>().ok()?,
    };
    char::from_u32(code).map(|c| c.to_string())
}

/// Whether an element or attribute name is a `Name` (XML 1.0, section 2.3),
/// as libxml2 requires of a well-formed document. A second colon or a prefix
/// that is not bound only makes it warn.
///
/// Names are not converted from another encoding the document declares, so
/// there only a name in plain ASCII is judged. An escape character switches
/// character sets in encodings such as ISO-2022-JP.
fn is_xml_name(raw: &[u8], other_encoding: bool) -> bool {
    if other_encoding && raw.iter().any(|b| !b.is_ascii() || *b == 0x1b) {
        return true;
    }
    let start = |c: char| {
        matches!(c, ':' | '_' | 'A'..='Z' | 'a'..='z'
            | '\u{c0}'..='\u{d6}' | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}'
            | '\u{370}'..='\u{37d}' | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}'
            | '\u{2070}'..='\u{218f}' | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}'
            | '\u{f900}'..='\u{fdcf}' | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
    };
    let part = |c: char| {
        start(c)
            || matches!(c, '-' | '.' | '0'..='9' | '\u{b7}'
                | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
    };
    std::str::from_utf8(raw).is_ok_and(|name| name.starts_with(start) && name.chars().all(part))
}

/// A name as text, its bytes that are not UTF-8 as themselves (crate::bytes).
fn decode_name(raw: &[u8]) -> String {
    crate::bytes::text(raw)
}

/// Whether an attribute's qualified name declares a namespace: `xmlns` itself
/// or an `xmlns:<prefix>`.
fn is_namespace_declaration(name: &str) -> bool {
    name == "xmlns" || name.starts_with("xmlns:")
}

/// libmodsecurity v3's `utils::uri_decode`: each `%XX` decoded to its byte,
/// anything else (a `+`, an invalid or truncated escape) kept. Decoded bytes
/// that are not UTF-8 are kept as themselves (crate::bytes).
fn uri_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let hex = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                out.push(h * 16 + l);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    crate::bytes::text_from_vec(out)
}

/// `REQUEST_URI` from the decoded URI, as `processURI` derives it: an
/// absolute-form URI (`scheme://host/path`) starts at its path.
fn request_uri(decoded: &str) -> String {
    if decoded.is_empty() || decoded.starts_with('/') {
        return decoded.to_string();
    }
    let Some(colon) = decoded.find(':') else {
        return decoded.to_string();
    };
    let netloc = colon + 1;
    if !decoded[netloc..].starts_with("//") {
        return decoded.to_string();
    }
    match decoded[netloc + 2..].find('/') {
        Some(path) => decoded[netloc + 2 + path..].to_string(),
        None => decoded.to_string(),
    }
}

/// Decode one component of `application/x-www-form-urlencoded` input.
///
/// In that encoding `+` denotes a space -- it is what a browser emits for a
/// space in a submitted form -- so decoding only percent-escapes leaves the
/// argument holding a literal `+` where the origin application will see a
/// space. Any rule matching a payload that contains whitespace then misses,
/// which is a bypass rather than a coverage gap: the same request reaches the
/// application as spaces either way.
///
/// The `+` substitution happens *before* percent-decoding, so a plus that was
/// genuinely sent as `%2B` survives as a plus instead of becoming a space.
fn form_decode(component: &str) -> String {
    let plus_decoded: Cow<'_, str> = if component.as_bytes().contains(&b'+') {
        Cow::Owned(component.replace('+', " "))
    } else {
        Cow::Borrowed(component)
    };
    // Decoded on the request's bytes, and bytes that are not UTF-8 kept as
    // themselves (crate::bytes)
    let raw = crate::bytes::request_bytes(&plus_decoded);
    crate::bytes::text_from_vec(percent_encoding::percent_decode(&raw).collect())
}

/// Record one extracted XML value. Returns `true` once the cap is hit.
fn push_xml_arg(
    name: &str,
    value: String,
    args: &mut HashMapCollection,
    count: &mut usize,
) -> bool {
    if *count >= MAX_XML_ARGS {
        return true;
    }
    *count += 1;
    args.add(name.to_string(), value);
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_cookie_header() {
        let mut req = RequestData::new();
        req.add_header("Cookie", "session=abc123; theme=dark; bare");
        assert_eq!(req.cookies.get("session"), Some(vec!["abc123"]));
        assert_eq!(req.cookies.get("theme"), Some(vec!["dark"]));
        assert_eq!(req.cookies.get("bare"), Some(vec![""]));
    }

    #[test]
    fn test_parse_multipart_body_fields_and_headers() {
        let mut req = RequestData::new();
        let body = "--XyZ\r\n\
                    Content-Disposition: form-data; name=\"field1\"\r\n\
                    \r\n\
                    value1\r\n\
                    --XyZ\r\n\
                    Content-Disposition: form-data; name=\"upload\"; filename=\"a.txt\"\r\n\
                    Content-Type: text/plain\r\n\
                    \r\n\
                    file contents\r\n\
                    --XyZ--\r\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=XyZ"));

        // Form field lands in ARGS_POST.
        assert_eq!(req.args_post.get("field1"), Some(vec!["value1"]));
        // File part does NOT land in ARGS_POST but in FILES.
        assert_eq!(req.args_post.get("upload"), None);
        assert_eq!(req.files.get("upload"), Some(vec!["a.txt"]));

        // Every part header line is recorded under the part name.
        let field1_headers = req.multipart_part_headers.get("field1").unwrap();
        assert_eq!(
            field1_headers,
            vec!["Content-Disposition: form-data; name=\"field1\""]
        );
        let upload_headers = req.multipart_part_headers.get("upload").unwrap();
        assert!(upload_headers.contains(&"Content-Type: text/plain"));
        assert_eq!(req.body_processor, "MULTIPART");
    }

    #[test]
    fn test_parse_multipart_body_quoted_boundary_and_lf_only() {
        let mut req = RequestData::new();
        let body = "--b1\nContent-Disposition: form-data; name=\"k\"\n\nv\n--b1--\n";
        req.append_body(body.as_bytes());
        assert!(req.parse_multipart_body("multipart/form-data; boundary=\"b1\""));
        assert_eq!(req.args_post.get("k"), Some(vec!["v"]));
        let flags = req.multipart.as_ref().unwrap();
        assert!(flags.boundary_quoted && flags.lf_line && flags.strict_error());
    }

    #[test]
    fn test_parse_multipart_body_missing_boundary() {
        let mut req = RequestData::new();
        req.append_body(b"irrelevant");
        assert!(!req.parse_multipart_body("multipart/form-data"));
        assert_eq!(req.body_processor, "MULTIPART");
        assert_eq!(
            req.body_error.as_deref(),
            Some("Multipart parsing error: Multipart: Boundary not found in C-T.")
        );
        assert!(req.multipart.as_ref().is_some_and(|f| f.strict_error()));
    }
}
