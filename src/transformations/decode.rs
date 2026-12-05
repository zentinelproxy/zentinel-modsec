//! Decoding transformations.

use super::Transformation;
use std::borrow::Cow;

/// The value of an ASCII hex digit.
fn hex_value(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Non-strict URL decoding on the request's bytes, as ModSecurity decodes
/// (v3 `utils::urldecode_nonstrict_inplace`, `UrlDecodeUni::inplace`): `%XX`
/// is the byte it names, an invalid or truncated escape is kept as it is, `+`
/// is a space, and with `unicode`, `%uXXXX` is decoded too. Decoded bytes that do not
/// form UTF-8 are kept as themselves (crate::bytes), so neither the rest of
/// the value nor `@validateUtf8Encoding` loses them. `None` when nothing was
/// decoded.
fn url_decode(input: &str, unicode: bool) -> Option<String> {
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
            // `%uXXXX`: the code point, with full-width ASCII (U+FF01..U+FF5E)
            // folded to the ASCII it imitates
            let digits = &b[i + 2..b.len().min(i + 6)];
            let code = (digits.len() == 4)
                .then(|| {
                    digits.iter().try_fold(0u32, |acc, &c| {
                        hex_value(c).map(|d| acc * 16 + u32::from(d))
                    })
                })
                .flatten();
            let code = code.map(|c| {
                if (0xff01..=0xff5e).contains(&c) {
                    c - 0xfee0
                } else {
                    c
                }
            });
            if let Some(c) = code.and_then(char::from_u32) {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                changed = true;
                i += 2 + digits.len();
            } else {
                // Invalid or truncated: v3 copies the `%u` and goes on
                // decoding at the character after it
                out.extend_from_slice(&b[i..i + 2]);
                i += 2;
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
        url_decode(input, false).map_or(Cow::Borrowed(input), Cow::Owned)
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
/// `%uXXXX` as the code point.
pub struct UrlDecodeUni;

impl Transformation for UrlDecodeUni {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        url_decode(input, true).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    // Every character but `%` and `+` is copied.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'%') && !input.as_bytes().contains(&b'+')
    }

    fn name(&self) -> &'static str {
        "urlDecodeUni"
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

impl Transformation for HtmlEntityDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let decoded = html_escape::decode_html_entities(input);
        if decoded == input {
            Cow::Borrowed(input)
        } else {
            Cow::Owned(decoded.into_owned())
        }
    }

    // An entity starts with `&`.
    fn leaves_unchanged(&self, input: &str) -> bool {
        !input.as_bytes().contains(&b'&')
    }

    fn name(&self) -> &'static str {
        "htmlEntityDecode"
    }
}

/// JavaScript decode transformation.
pub struct JsDecode;

impl Transformation for JsDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = Vec::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        let mut modified = false;

        while let Some(c) = chars.next() {
            if c == '\\' {
                modified = true;
                match chars.next() {
                    Some('n') => result.push(b'\n'),
                    Some('r') => result.push(b'\r'),
                    Some('t') => result.push(b'\t'),
                    Some('\\') => result.push(b'\\'),
                    Some('"') => result.push(b'"'),
                    Some('\'') => result.push(b'\''),
                    Some('x') => {
                        // \xHH
                        let mut hex = String::new();
                        for _ in 0..2 {
                            if let Some(h) = chars.next() {
                                hex.push(h);
                            }
                        }
                        if let Ok(byte) = u8::from_str_radix(&hex, 16) {
                            // The byte itself, not the character of its number
                            result.push(byte);
                        } else {
                            result.push(b'\\');
                            result.push(b'x');
                            result.extend_from_slice(hex.as_bytes());
                        }
                    }
                    Some('u') => {
                        // \uHHHH
                        let mut hex = String::new();
                        for _ in 0..4 {
                            if let Some(h) = chars.next() {
                                hex.push(h);
                            }
                        }
                        if let Ok(code) = u32::from_str_radix(&hex, 16) {
                            if let Some(decoded) = char::from_u32(code) {
                                crate::bytes::push_code_point(&mut result, decoded);
                            } else {
                                result.push(b'\\');
                                result.push(b'u');
                                result.extend_from_slice(hex.as_bytes());
                            }
                        } else {
                            result.push(b'\\');
                            result.push(b'u');
                            result.extend_from_slice(hex.as_bytes());
                        }
                    }
                    Some(other) => {
                        result.push(b'\\');
                        crate::bytes::push_char(&mut result, other);
                    }
                    None => result.push(b'\\'),
                }
            } else {
                crate::bytes::push_char(&mut result, c);
            }
        }

        if modified {
            Cow::Owned(crate::bytes::text_from_vec(result))
        } else {
            Cow::Borrowed(input)
        }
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

impl Transformation for CssDecode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let mut result = Vec::with_capacity(input.len());
        let mut chars = input.chars().peekable();
        let mut modified = false;

        while let Some(c) = chars.next() {
            if c == '\\' {
                modified = true;
                // CSS escape: \HH or \HHHHHH
                let mut hex = String::new();
                while hex.len() < 6 {
                    match chars.peek() {
                        Some(h) if h.is_ascii_hexdigit() => {
                            hex.push(chars.next().unwrap());
                        }
                        _ => break,
                    }
                }
                // Skip optional whitespace after hex
                if let Some(' ') | Some('\t') | Some('\n') = chars.peek() {
                    chars.next();
                }

                if !hex.is_empty() {
                    if let Ok(code) = u32::from_str_radix(&hex, 16) {
                        if let Some(decoded) = char::from_u32(code) {
                            crate::bytes::push_code_point(&mut result, decoded);
                            continue;
                        }
                    }
                }
                result.push(b'\\');
                result.extend_from_slice(hex.as_bytes());
            } else {
                crate::bytes::push_char(&mut result, c);
            }
        }

        if modified {
            Cow::Owned(crate::bytes::text_from_vec(result))
        } else {
            Cow::Borrowed(input)
        }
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
        assert_eq!(t.transform("%uFF00%uFF5F"), "＀｟");
        assert_eq!(t.transform("Ａ"), "Ａ");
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

    #[test]
    fn test_js_decode() {
        let t = JsDecode;
        assert_eq!(t.transform(r"\x3cscript\x3e"), "<script>");
        assert_eq!(t.transform(r"\u003c"), "<");
    }

    /// An escape below 256 is the byte of that number, as v3 writes it, not
    /// the two bytes of the Latin-1 character; decoded bytes that form
    /// UTF-8 are that text.
    #[test]
    fn escape_decoders_write_the_byte_an_escape_names() {
        let bytes = |t: &dyn Transformation, input: &str| {
            crate::bytes::request_bytes(&t.transform(input)).into_owned()
        };
        assert_eq!(bytes(&JsDecode, r"\xff\x00\u00e9"), b"\xff\0\xe9");
        assert_eq!(JsDecode.transform(r"\xc3\xa9\u4f60"), "\u{e9}\u{4f60}");
        assert_eq!(bytes(&CssDecode, r"\ff \0 \e9"), b"\xff\0\xe9");
        assert_eq!(CssDecode.transform(r"\c3\a9"), "\u{e9}");
        // A byte that was not UTF-8 in the input stays that byte
        let raw = crate::bytes::text(b"\xff\\x41");
        assert_eq!(bytes(&JsDecode, &raw), b"\xffA");
        assert_eq!(bytes(&CssDecode, &raw), b"\xff\\x41");
    }
}
