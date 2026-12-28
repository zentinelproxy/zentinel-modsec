//! Decoding transformations.

use super::unicode_map::UnicodeMap;
use super::Transformation;
use std::borrow::Cow;
use std::sync::Arc;

/// The value of an ASCII hex digit.
pub(super) fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Non-strict URL decoding on the request's bytes, as ModSecurity decodes
/// (v3 `utils::urldecode_nonstrict_inplace`, `UrlDecodeUni::inplace`): `%XX`
/// is the byte it names, an invalid or truncated escape is kept as it is, `+`
/// is a space, and with `unicode`, `%uXXXX` is decoded too, to one byte: the
/// one `map` gives the code point if it gives one. Decoded bytes that do not
/// form UTF-8 are kept as themselves (crate::bytes), so neither the rest of
/// the value nor `@validateUtf8Encoding` loses them. `None` when nothing was
/// decoded.
fn url_decode(input: &str, unicode: bool, map: Option<&UnicodeMap>) -> Option<String> {
    let raw = crate::bytes::request_bytes(input);
    let b = &*raw;
    let mut out = Vec::with_capacity(b.len());
    let mut changed = false;
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'+' {
            out.push(b' ');
            changed = true;
            i += 1;
            continue;
        }
        if b[i] != b'%' {
            out.push(b[i]);
            i += 1;
            continue;
        }
        if unicode && matches!(b.get(i + 1), Some(b'u' | b'U')) {
            // `%uXXXX`: the byte the unicode map gives the code point
            // (`SecUnicodeMapFile`), else its low byte, or the ASCII
            // character of a fullwidth form (url_decode_uni.cc:56-98)
            match hex(b.get(i + 2..i + 6)).and_then(hex_u32) {
                Some(code) => {
                    out.push(map.and_then(|m| m.get(code)).unwrap_or(low_byte(code)));
                    changed = true;
                    i += 6;
                }
                None => {
                    // Invalid or truncated: v3 copies the `%u` and goes on
                    // decoding at the character after it
                    out.extend_from_slice(&b[i..i + 2]);
                    i += 2;
                }
            }
            continue;
        }
        match (
            b.get(i + 1).copied().and_then(hex_value),
            b.get(i + 2).copied().and_then(hex_value),
        ) {
            (Some(h), Some(l)) => {
                out.push(h * 16 + l);
                i += 3;
                changed = true;
            }
            _ => {
                out.push(b'%');
                i += 1;
            }
        }
    }
    changed.then(|| crate::bytes::text_from_vec(out))
}

/// URL decode transformation.
///
/// Decodes `%XX` escapes into bytes and `+` into a space. A result that is not UTF-8 is still
/// the decoded value, its other bytes kept as themselves (crate::bytes): it
/// used to be dropped, leaving the whole value encoded, so one `%ff` hid the
/// rest of the value from every rule that decodes it.
pub struct UrlDecode;

impl Transformation for UrlDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, false, None).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    // Only `%` and `+` are changed.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'%') && !input.as_bytes().contains(&b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecode"
    }
}

/// URL decode with Unicode support: `%XX` as bytes, as `t:urlDecode`, and
/// `%uXXXX` as the low byte of the code point, or the ASCII character of a
/// fullwidth form, as `t:jsDecode` writes `\uHHHH`.
pub struct UrlDecodeUni;

impl Transformation for UrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true, None).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    // Every character but `%` and `+` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'%') && !input.as_bytes().contains(&b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecodeUni"
    }
}

/// `t:urlDecodeUni` with the unicode map `SecUnicodeMapFile` loaded: a
/// `%uXXXX` the map has a byte for is that byte, any other is decoded as
/// [`UrlDecodeUni`] decodes it (v3 `url_decode_uni.cc`).
pub(crate) struct MappedUrlDecodeUni(pub(crate) Arc<UnicodeMap>);

impl Transformation for MappedUrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true, Some(&self.0)).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        UrlDecodeUni.leaves_unchanged(input)
    }

    fn name(&self) -> &'static str {
        UrlDecodeUni.name()
    }
}

/// Base64 decode transformation.
pub struct Base64Decode;

impl Transformation for Base64Decode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use base64::Engine;
        match base64::engine::general_purpose::STANDARD.decode(input) {
            Ok(bytes) => Cow::Owned(crate::bytes::text_from_vec(bytes)),
            Err(_) => Cow::Borrowed(input),
        }
    }

    fn name(&self) -> &'static str {
        "base64Decode"
    }
}

/// Forgiving base64 decode: `t:base64DecodeExt`.
pub struct Base64DecodeExt;

/// The value of a digit of either base64 alphabet.
fn base64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' | b'-' => Some(62),
        b'/' | b'_' => Some(63),
        _ => None,
    }
}

/// As `Base64::decode_forgiven_engine` (`utils/base64.cc`): the digits of
/// the standard and of the URL-safe alphabet are decoded and every other
/// byte is skipped, padding included, so neither a foreign character nor
/// missing padding keeps a value from being decoded. Digits that do not
/// fill a byte are dropped. Padding after the first digit of a group, where
/// no second padding character follows it, leaves nothing.
fn base64_decode_forgiving(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3 + 2);
    let mut bits = 0u32;
    let mut digits = 0usize;
    for (at, &byte) in input.iter().enumerate() {
        if byte == b'=' {
            if digits % 4 == 1 && input.get(at + 1) != Some(&b'=') {
                return Vec::new();
            }
            continue;
        }
        let Some(digit) = base64_digit(byte) else {
            continue;
        };
        bits = (bits << 6) | u32::from(digit);
        digits += 1;
        match digits % 4 {
            2 => out.push((bits >> 4) as u8),
            3 => out.push((bits >> 2) as u8),
            0 => out.push(bits as u8),
            _ => {}
        }
    }
    out
}

impl Transformation for Base64DecodeExt {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if input.is_empty() {
            return Cow::Borrowed(input);
        }
        // No part of a character that is not ASCII is a digit, so the
        // stand-in of a byte is skipped as the byte would be.
        let decoded = base64_decode_forgiving(input.as_bytes());
        Cow::Owned(crate::bytes::text_from_vec(decoded))
    }

    fn name(&self) -> &'static str {
        "base64DecodeExt"
    }
}

/// Hex decode transformation.
pub struct HexDecode;

impl Transformation for HexDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = Vec::new();
        let mut chars = input.chars().peekable();

        while let Some(c1) = chars.next() {
            if let Some(c2) = chars.next() {
                let hex = format!("{}{}", c1, c2);
                if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                    result.push(byte);
                } else {
                    // Invalid hex, keep original
                    return Cow::Borrowed(input);
                }
            } else {
                // Odd number of chars
                return Cow::Borrowed(input);
            }
        }

        Cow::Owned(crate::bytes::text_from_vec(result))
    }

    fn name(&self) -> &'static str {
        "hexDecode"
    }
}

/// HTML entity decode transformation.
pub struct HtmlEntityDecode;

/// Names that need no `;` even before a letter or digit, so `&ltimg` is
/// `<img` (`LEGACY_ENTITY` in `html_entity_decode.cc`).
const LEGACY_ENTITIES: &[(&[u8], u8)] = &[
    (b"amp", b'&'),
    (b"gt", b'>'),
    (b"lt", b'<'),
    (b"nbsp", 0xa0),
    (b"quot", b'"'),
    (b"shy", 0xad),
];

/// Look up the letters and digits after an `&` in v3's list of 44 names
/// (`named_entities` in `html_entity_decode.cc`), in any case. Returns the
/// decoded byte and the length of the name.
fn named_entity(token: &[u8]) -> Option<(u8, usize)> {
    // One byte more than the longest name, so that a longer token matches none.
    let mut buf = [0; 17];
    let lower = &mut buf[..token.len().min(17)];
    lower.copy_from_slice(&token[..lower.len()]);
    lower.make_ascii_lowercase();
    let byte = match &*lower {
        b"apos" => b'\'',
        b"ast" | b"midast" => b'*',
        b"bsol" => b'\\',
        b"colon" => b':',
        b"comma" => b',',
        b"commat" => b'@',
        b"diacriticalgrave" | b"grave" => b'`',
        b"dollar" => b'$',
        b"equals" => b'=',
        b"excl" => b'!',
        b"hat" => b'^',
        b"lbrace" | b"lcub" => b'{',
        b"lbrack" | b"lsqb" => b'[',
        b"lowbar" | b"underbar" => b'_',
        b"lpar" => b'(',
        b"newline" => b'\n',
        b"nonbreakingspace" => 0xa0,
        b"num" => b'#',
        b"percnt" => b'%',
        b"period" => b'.',
        b"plus" => b'+',
        b"quest" => b'?',
        b"rbrace" | b"rcub" => b'}',
        b"rbrack" | b"rsqb" => b']',
        b"rpar" => b')',
        b"semi" => b';',
        b"sol" => b'/',
        b"tab" => b'\t',
        b"verbar" | b"vert" | b"verticalline" => b'|',
        _ => {
            return LEGACY_ENTITIES
                .iter()
                .find(|(name, _)| lower.starts_with(name))
                .map(|&(name, byte)| (byte, name.len()));
        }
    };
    Some((byte, token.len()))
}

/// Decode one entity, given the input after its `&`. Returns the decoded byte
/// and the length of the entity without the `&` and the `;`.
fn html_entity(rest: &[u8]) -> Option<(u8, usize)> {
    if rest.first() != Some(&b'#') {
        let len = rest
            .iter()
            .take_while(|b| b.is_ascii_alphanumeric())
            .count();
        // The shortest names have two letters.
        if len < 2 {
            return None;
        }
        return named_entity(&rest[..len]);
    }
    let (start, radix) = match rest.get(1) {
        Some(b'x' | b'X') => (2, 16),
        _ => (1, 10),
    };
    let mut code = 0i64;
    let mut end = start;
    while let Some(digit) = rest.get(end).and_then(|&b| char::from(b).to_digit(radix)) {
        // v3 reads the number with `strtol`, which saturates too.
        code = code
            .saturating_mul(i64::from(radix))
            .saturating_add(i64::from(digit));
        end += 1;
    }
    (end > start).then_some((code as u8, end))
}

/// Decode HTML entities as v3 does (`html_entity_decode.cc`). The `;` is
/// optional, and a number is decoded to its low byte. Anything that is not a
/// known entity is kept. `None` when nothing was decoded.
fn html_entity_decode(input: &str) -> Option<String> {
    let input = crate::bytes::request_bytes(input);
    let mut out = Vec::new();
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'&', &input[i..]) {
        let at = i + offset;
        i = at + 1;
        if let Some((byte, len)) = html_entity(&input[i..]) {
            out.reserve(input.len() - run);
            out.extend_from_slice(&input[run..at]);
            out.push(byte);
            i += len;
            i += usize::from(input.get(i) == Some(&b';'));
            run = i;
        }
    }
    if run == 0 {
        return None;
    }
    out.extend_from_slice(&input[run..]);
    Some(crate::bytes::text_from_vec(out))
}

impl Transformation for HtmlEntityDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        html_entity_decode(input).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    // An entity starts with `&`.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'&')
    }

    fn name(&self) -> &'static str {
        "htmlEntityDecode"
    }
}

/// The digits of an escape, if every one of them is a hexadecimal digit.
fn hex(digits: Option<&[u8]>) -> Option<&[u8]> {
    digits.filter(|d| d.iter().all(u8::is_ascii_hexdigit))
}

/// The number the hexadecimal digits of an escape write.
fn hex_u32(digits: &[u8]) -> Option<u32> {
    u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok()
}

/// The byte v3 writes for an escaped code point: for a fullwidth form of
/// an ASCII character that character, for any other its low byte.
fn low_byte(code: u32) -> u8 {
    if (0xff01..=0xff5e).contains(&code) {
        (code - 0xfee0) as u8
    } else {
        code as u8
    }
}

/// Run an escape decoder over the bytes of `input`, which holds a
/// backslash. A decoded byte is that byte in the result: with its
/// neighbours it is the text they form, and where they form none it is kept
/// as itself (crate::bytes).
fn decode_escapes(input: &str, decode: fn(&[u8], &mut Vec<u8>)) -> String {
    let input = crate::bytes::request_bytes(input);
    let mut out = Vec::with_capacity(input.len());
    decode(&input, &mut out);
    crate::bytes::text_from_vec(out)
}

/// JavaScript decode transformation.
pub struct JsDecode;

/// Decode the escapes of `input`, which holds a backslash, as `js_decode.cc`
/// reads them: `\uHHHH`, `\xHH`, up to three octal digits (two when three
/// would exceed a byte), and the C escapes `\a \b \f \n \r \t \v`. `\uHHHH`
/// is the low byte of the code point, or the ASCII character of a fullwidth
/// form. A backslash before anything else is dropped and the character after
/// it kept, and one that ends the value stays.
fn js_decode(input: &[u8], out: &mut Vec<u8>) {
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'\\', &input[i..]) {
        let at = i + offset;
        let Some(&escaped) = input.get(at + 1) else {
            break;
        };
        out.extend_from_slice(&input[run..at]);
        // Unless an escape is decoded, only the backslash goes.
        run = at + 1;
        i = at + 2;
        match escaped {
            b'u' => {
                if let Some(code) = hex(input.get(at + 2..at + 6)).and_then(hex_u32) {
                    out.push(low_byte(code));
                    i = at + 6;
                    run = i;
                }
            }
            b'x' => {
                if let Some(byte) = hex(input.get(at + 2..at + 4)).and_then(hex_u32) {
                    out.push(byte as u8);
                    i = at + 4;
                    run = i;
                }
            }
            b'0'..=b'7' => {
                let digits = input[at + 1..]
                    .iter()
                    .take(3)
                    .take_while(|b| matches!(b, b'0'..=b'7'))
                    .count();
                let digits = if digits == 3 && escaped > b'3' {
                    2
                } else {
                    digits
                };
                i = at + 1 + digits;
                run = i;
                out.push(
                    input[at + 1..i]
                        .iter()
                        .fold(0, |value, digit| value * 8 + (digit - b'0')),
                );
            }
            b'a' | b'b' | b'f' | b'n' | b'r' | b't' | b'v' => {
                out.push(match escaped {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    _ => 0x0b,
                });
                run = i;
            }
            _ => {}
        }
    }
    out.extend_from_slice(&input[run..]);
}

impl Transformation for JsDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.as_bytes().contains(&b'\\') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(decode_escapes(input, js_decode))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
    }

    fn name(&self) -> &'static str {
        "jsDecode"
    }
}

/// CSS decode transformation.
pub struct CssDecode;

/// Decode the escapes of `input`, which holds a backslash, as
/// `css_decode_inplace` (`css_decode.cc`) reads them: a backslash and up to
/// six hexadecimal digits are the low byte of that number (or the ASCII
/// character of a fullwidth form), and one
/// whitespace character after the digits belongs to the escape. A backslash
/// before a line feed goes with the line feed, one before any other
/// character is dropped and the character kept, and one that ends the value
/// is dropped.
fn css_decode(input: &[u8], out: &mut Vec<u8>) {
    let mut run = 0;
    let mut i = 0;
    while let Some(offset) = memchr::memchr(b'\\', &input[i..]) {
        let at = i + offset;
        out.extend_from_slice(&input[run..at]);
        let start = at + 1;
        let end = start
            + input[start..]
                .iter()
                .take(6)
                .take_while(|b| b.is_ascii_hexdigit())
                .count();
        if end > start {
            let space = matches!(input.get(end), Some(b' ' | b'\t'..=b'\r'));
            i = end + usize::from(space);
            let code = hex_u32(&input[start..end]).expect("one to six hex digits");
            out.push(low_byte(code));
            run = i;
        } else {
            let line_feed = input.get(start) == Some(&b'\n');
            run = start + usize::from(line_feed);
            i = (start + 1).min(input.len());
        }
    }
    out.extend_from_slice(&input[run..]);
}

impl Transformation for CssDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        if !input.as_bytes().contains(&b'\\') {
            return Cow::Borrowed(input);
        }
        Cow::Owned(decode_escapes(input, css_decode))
    }

    // Every character but `\` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'\\')
    }

    fn name(&self) -> &'static str {
        "cssDecode"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_url_decode() {
        let t = UrlDecode;
        assert_eq!(t.transform("hello%20world"), "hello world");
        assert_eq!(t.transform("test%2Fpath"), "test/path");
    }

    /// A decoded byte that is not UTF-8 no longer stops decoding.
    #[test]
    fn url_decoding_keeps_bytes_that_are_not_utf8() {
        for t in [&UrlDecode as &dyn Transformation, &UrlDecodeUni] {
            let out = t.transform("%3Cscript%3E%ff");
            assert_eq!(&*crate::bytes::request_bytes(&out), b"<script>\xff");
            let out = t.transform("%c0%af..%c0%af");
            assert_eq!(&*crate::bytes::request_bytes(&out), b"\xc0\xaf..\xc0\xaf");
            assert_eq!(t.transform("%E2%82%AC"), "\u{20ac}");
            assert_eq!(t.transform("100%"), "100%");
            assert_eq!(t.transform("a%zzb%4"), "a%zzb%4");
            assert_eq!(t.transform("cat+/etc/passwd"), "cat /etc/passwd");
            assert!(matches!(t.transform("plain"), Cow::Borrowed(_)));
        }
        // `%XX` is a byte in t:urlDecodeUni too, not a Latin-1 character
        assert_eq!(UrlDecodeUni.transform("caf%c3%a9"), "caf\u{e9}");
        assert_eq!(UrlDecodeUni.transform("%u0041%u00"), "A%u00");
        assert_eq!(UrlDecode.transform("%u0041"), "%u0041");
    }

    #[test]
    fn url_decode_reads_a_plus_as_a_space() {
        let t = UrlDecode;
        assert_eq!(t.transform("a+b%2Bc"), "a b+c");
        assert_eq!(t.transform("%4+%+5%"), "%4 % 5%");
        assert!(matches!(t.transform("a%zzb"), Cow::Borrowed(_)));
        assert!(!t.leaves_unchanged("a+b"));
        // What does not decode to UTF-8 is kept as the byte it is.
        let out = t.transform("%FF+");
        assert_eq!(&*crate::bytes::request_bytes(&out), b"\xff ");
    }

    #[test]
    fn url_decode_uni_folds_fullwidth_ascii_escapes() {
        let t = UrlDecodeUni;
        for ascii in b'!'..=b'~' {
            let escaped = format!("%u{:04X}", u32::from(ascii) + 0xfee0);
            assert_eq!(t.transform(&escaped), char::from(ascii).to_string());
        }
        assert_eq!(t.transform("%UFF21"), "A");
        assert_eq!(t.transform("Ａ"), "Ａ");
    }

    /// Without a unicode map v3 keeps only the low byte of `%uXXXX`, or the
    /// ASCII character of a fullwidth form (url_decode_uni.cc:83-98), as
    /// t:jsDecode and t:cssDecode do.
    #[test]
    fn url_decode_uni_keeps_only_the_low_byte() {
        assert_eq!(
            decoded_bytes(&UrlDecodeUni, "%u4f60%ud800%uFF00%uff5f%u00e9%u0041"),
            b"`\0\0_\xe9A"
        );
    }

    #[test]
    fn test_base64_decode() {
        let t = Base64Decode;
        assert_eq!(t.transform("aGVsbG8="), "hello");
    }

    #[test]
    fn base64_decode_ext_skips_what_is_no_digit() {
        let t = Base64DecodeExt;
        for (input, decoded) in [
            (&b"YWJj??ZGVm"[..], &b"abcdef"[..]),
            (b"YWJj\r\nZGVm", b"abcdef"),
            (b"YQ", b"a"),
            (b"YQ==", b"a"),
            (b"YWI", b"ab"),
            (b"YWI=", b"ab"),
            (b"YWJjZ", b"abc"),
            (b"/w.\xffCA", b"\xff\0\x80"),
            (b"_wCA", b"\xff\0\x80"),
            (b"-_-_", b"\xfb\xff\xbf"),
            (b"Y=Q", b""),
            (b"YWJjZ=", b""),
            (b"Y==Q", b""),
            (b"??", b""),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform("aGVs bG8"), "hello");
        assert!(matches!(t.transform(""), Cow::Borrowed(_)));
    }

    #[test]
    fn test_html_entity_decode() {
        let t = HtmlEntityDecode;
        assert_eq!(t.transform("&lt;script&gt;"), "<script>");
        assert_eq!(t.transform("&#60;"), "<");
    }

    /// Expected values are those of `html_entity_decode.cc` in v3.0.19.
    #[test]
    fn html_entities_decode_as_in_v3() {
        for (input, decoded) in [
            // The `;` is optional
            (&b"&#60script&#62"[..], &b"<script>"[..]),
            (b"&#x3cb>&#X3E", b"\xcb>>"),
            (b"&lt &gt;&amp", b"< >&"),
            // A number is its low byte; one that overflows is `LONG_MAX`
            (b"&#x13c;&#316;&#0;", b"<<\0"),
            (b"&#xe9;", b"\xe9"),
            (b"&#x1000000000000003c;", b"\xff"),
            (b"&#9223372036854775868;", b"\xff"),
            (b"&#195;&#169;", "\u{e9}".as_bytes()),
            // Names in any case; legacy names end before a letter or digit
            (b"&LT;&Colon;&NewLine;&nbsp;", b"<:\n\xa0"),
            (b"&LTimg&ltest;&quotx", b"<img<est;\"x"),
            (b"&ampx&gtx&nbspx&shyx", b"&x>x\xa0x\xadx"),
            (
                b"&ltimes;&gtaaaaaaaaaaaaaaaaaaaa",
                b"<imes;>aaaaaaaaaaaaaaaaaaaa",
            ),
            (b"&nonbreakingspaces;", b"&nonbreakingspaces;"),
            (b"&colonx;&eacute;", b"&colonx;&eacute;"),
            // Not an entity
            (b"&&#;&#x;&#xg&;& &#", b"&&#;&#x;&#xg&;& &#"),
            (b"&#&#60&", b"&#<&"),
            (b"\xff&lt;\xfe", b"\xff<\xfe"),
            // The result is not decoded again
            (b"&amp;lt;", b"&lt;"),
        ] {
            let text = crate::bytes::text(input);
            assert_eq!(decoded_bytes(&HtmlEntityDecode, &text), decoded, "{text:?}");
        }
        for input in ["", "a;b", "a & b", "&eacute;", "&#"] {
            assert!(matches!(
                HtmlEntityDecode.transform(input),
                Cow::Borrowed(_)
            ));
        }
    }

    /// All 44 names in v3's list.
    #[test]
    fn html_entity_names_are_those_of_v3() {
        for (names, byte) in [
            ("amp", b'&'),
            ("apos", b'\''),
            ("ast midast", b'*'),
            ("bsol", b'\\'),
            ("colon", b':'),
            ("comma", b','),
            ("commat", b'@'),
            ("diacriticalgrave grave", b'`'),
            ("dollar", b'$'),
            ("equals", b'='),
            ("excl", b'!'),
            ("gt", b'>'),
            ("hat", b'^'),
            ("lbrace lcub", b'{'),
            ("lbrack lsqb", b'['),
            ("lowbar underbar", b'_'),
            ("lpar", b'('),
            ("lt", b'<'),
            ("nbsp nonbreakingspace", 0xa0),
            ("newline", b'\n'),
            ("num", b'#'),
            ("percnt", b'%'),
            ("period", b'.'),
            ("plus", b'+'),
            ("quest", b'?'),
            ("quot", b'"'),
            ("rbrace rcub", b'}'),
            ("rbrack rsqb", b']'),
            ("rpar", b')'),
            ("semi", b';'),
            ("shy", 0xad),
            ("sol", b'/'),
            ("tab", b'\t'),
            ("verbar vert verticalline", b'|'),
        ] {
            for name in names.split(' ') {
                for entity in [
                    format!("&{name};"),
                    format!("&{name}"),
                    format!("&{};", name.to_uppercase()),
                ] {
                    assert_eq!(
                        decoded_bytes(&HtmlEntityDecode, &entity),
                        [byte],
                        "{entity}"
                    );
                }
            }
        }
    }

    #[test]
    fn test_js_decode() {
        let t = JsDecode;
        assert_eq!(t.transform(r"\x3cscript\x3e"), "<script>");
        assert_eq!(t.transform(r"\u003c"), "<");
    }

    /// The bytes `t` makes of `input`, a stand-in read as its byte.
    fn decoded_bytes(t: &dyn Transformation, input: &str) -> Vec<u8> {
        crate::bytes::request_bytes(&t.transform(input)).into_owned()
    }

    /// An escape below 256 is the byte of that number, as v3 writes it, not
    /// the two bytes of the Latin-1 character; decoded bytes that form
    /// UTF-8 are that text.
    #[test]
    fn escape_decoders_write_the_byte_an_escape_names() {
        assert_eq!(decoded_bytes(&JsDecode, r"\xff\x00\u00e9"), b"\xff\0\xe9");
        assert_eq!(JsDecode.transform(r"\xc3\xa9"), "\u{e9}");
        assert_eq!(decoded_bytes(&CssDecode, r"\ff \0 \e9"), b"\xff\0\xe9");
        assert_eq!(CssDecode.transform(r"\c3\a9"), "\u{e9}");
        // A byte that was not UTF-8 in the input stays that byte
        let raw = crate::bytes::text(b"\xff\\x41");
        assert_eq!(decoded_bytes(&JsDecode, &raw), b"\xffA");
        assert_eq!(decoded_bytes(&CssDecode, &raw), b"\xffx41");
    }

    #[test]
    fn js_decode_reads_octal_and_c_escapes_and_drops_other_backslashes() {
        let t = JsDecode;
        for (input, decoded) in [
            (&br"\q\?\/"[..], &b"q?/"[..]),
            (br"\a\b\f\n\r\t\v", b"\x07\x08\x0c\n\r\t\x0b"),
            (br"\101\7\18\0", b"A\x07\x018\0"),
            (br"\377\400\777", b"\xff\x200?7"),
            (br"\x4\xzz\u00e\uzzzz", b"x4xzzu00euzzzz"),
            (br"\uff1c\uFF5E\uff5f", b"<~_"),
            (br"\\\'\x22", b"\\'\""),
            (b"\\\xc3\xa9\\", b"\xc3\xa9\\"),
            (b"a\\", b"a\\"),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform(r"\xc3\251"), "\u{e9}");
        assert_eq!(t.transform("caf\u{e9}\\\u{e9}\\"), "caf\u{e9}\u{e9}\\");
    }

    #[test]
    fn css_decode_drops_a_stray_backslash_and_folds_fullwidth_forms() {
        let t = CssDecode;
        for (input, decoded) in [
            (&br"\q\-\\"[..], &b"q-\\"[..]),
            (b"a\\\nb", b"ab"),
            (b"a\\", b"a"),
            (br"\ff1c\00ff1c\FF5E\ff5f", b"<<~_"),
            (b"\\41\rb\\42\x0bc\\43\x0c\\44  d", b"AbBcCD d"),
            (br"\ff\0 \41", b"\xff\0A"),
            (b"\\\xc3\xa9\\ x", b"\xc3\xa9 x"),
        ] {
            let input = crate::bytes::text(input);
            let out = t.transform(&input);
            assert_eq!(&*crate::bytes::request_bytes(&out), decoded, "{input:?}");
        }
        assert_eq!(t.transform("caf\u{e9}\\\u{e9}\\"), "caf\u{e9}\u{e9}");
    }

    /// v3 keeps only the low byte of a code point above 255 that is no
    /// fullwidth form of ASCII (js_decode.cc:41-48, css_decode.cc:58-112).
    #[test]
    fn escapes_above_255_keep_only_the_low_byte() {
        assert_eq!(
            decoded_bytes(&JsDecode, r"\u4f60\ud800\uff00\uff5f\uFF5C"),
            b"`\0\0_|"
        );
        assert_eq!(
            decoded_bytes(&CssDecode, r"\4f60\d800 \fff\1f37a\1ff1c\110000"),
            b"`\0\xffz\x1c\0"
        );
        assert_eq!(
            decoded_bytes(&CssDecode, r"\0ff1c\00ff1c\ff00\ff5f"),
            b"<<\0_"
        );
    }
}
