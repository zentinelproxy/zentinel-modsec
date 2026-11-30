//! Validation operators (@validateUrlEncoding, @validateUtf8Encoding).

use super::traits::{Operator, OperatorResult};

/// URL encoding validation operator (@validateUrlEncoding).
pub struct ValidateUrlEncodingOperator;

impl Operator for ValidateUrlEncodingOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if is_valid_url_encoding(value) {
            OperatorResult::no_match() // Valid encoding = no match (not an attack)
        } else {
            OperatorResult::matched("invalid URL encoding".to_string())
        }
    }

    fn name(&self) -> &'static str {
        "validateUrlEncoding"
    }
}

/// UTF-8 encoding validation operator (@validateUtf8Encoding).
pub struct ValidateUtf8EncodingOperator;

impl Operator for ValidateUtf8EncodingOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        if is_valid_utf8_sequence(value) {
            OperatorResult::no_match()
        } else {
            OperatorResult::matched("invalid UTF-8 encoding".to_string())
        }
    }

    fn name(&self) -> &'static str {
        "validateUtf8Encoding"
    }
}

/// Check if a string has valid URL encoding.
fn is_valid_url_encoding(s: &str) -> bool {
    let mut rest = s.as_bytes();
    while let Some(offset) = memchr::memchr(b'%', rest) {
        rest = &rest[offset..];
        while rest.first() == Some(&b'%') {
            let [_, high, low, tail @ ..] = rest else {
                return false;
            };
            if !high.is_ascii_hexdigit() || !low.is_ascii_hexdigit() {
                return false;
            }
            rest = tail;
        }
    }
    true
}

/// Whether `s` holds valid UTF-8, judged on the request's bytes as
/// libmodsecurity v3's `ValidateUtf8Encoding::detect_utf8_character` judges
/// them: a truncated sequence, a byte that cannot start or continue one, an
/// overlong form, a surrogate, or a lead byte from 0xF5 is invalid. A value is
/// a `String`, so its invalid bytes are the stand-ins the decoders kept
/// (`crate::bytes`); they are read back as those bytes here. A NUL is valid,
/// as there.
fn is_valid_utf8_sequence(s: &str) -> bool {
    let bytes = crate::bytes::request_bytes(s);
    let b = &*bytes;
    let mut i = 0;
    while i < b.len() {
        match utf8_character_len(&b[i..]) {
            Some(n) => i += n,
            None => return false,
        }
    }
    true
}

/// The length of the UTF-8 character starting `b`, or `None` if it is not a
/// valid one (v3's `detect_utf8_character`).
fn utf8_character_len(b: &[u8]) -> Option<usize> {
    let c = b[0];
    let continuation = |n: usize| b.len() >= n && b[1..n].iter().all(|&x| x & 0xC0 == 0x80);
    let (len, d) = if c & 0x80 == 0 {
        return Some(1);
    } else if c & 0xE0 == 0xC0 {
        if !continuation(2) {
            return None;
        }
        (2, (u32::from(c & 0x1F) << 6) | u32::from(b[1] & 0x3F))
    } else if c & 0xF0 == 0xE0 {
        if !continuation(3) {
            return None;
        }
        (
            3,
            (u32::from(c & 0x0F) << 12) | (u32::from(b[1] & 0x3F) << 6) | u32::from(b[2] & 0x3F),
        )
    } else if c & 0xF8 == 0xF0 {
        if c >= 0xF5 || !continuation(4) {
            return None;
        }
        (
            4,
            (u32::from(c & 0x07) << 18)
                | (u32::from(b[1] & 0x3F) << 12)
                | (u32::from(b[2] & 0x3F) << 6)
                | u32::from(b[3] & 0x3F),
        )
    } else {
        return None;
    };
    let overlong = match len {
        2 => d < 0x80,
        3 => d < 0x800,
        _ => d < 0x10000,
    };
    if (0xD800..=0xDFFF).contains(&d) || overlong {
        return None;
    }
    Some(len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_encoding_checks_each_escape_between_literal_runs() {
        for (text, valid) in [
            ("", true),
            ("café%20au%20lait", true),
            ("%41%42%43", true),
            ("%4", false),
            ("%%20", false),
            ("%20%2é", false),
            ("plain%", false),
        ] {
            assert_eq!(is_valid_url_encoding(text), valid, "{text:?}");
        }
    }

    #[test]
    fn test_valid_url_encoding() {
        assert!(is_valid_url_encoding("hello%20world"));
        assert!(is_valid_url_encoding("test%2Fpath"));
        assert!(!is_valid_url_encoding("hello%2"));
        assert!(!is_valid_url_encoding("hello%GG"));
    }

    #[test]
    fn test_validate_url_encoding_operator() {
        let op = ValidateUrlEncodingOperator;
        assert!(!op.execute("hello%20world").matched); // Valid = no match
        assert!(op.execute("hello%2").matched); // Invalid = match
    }

    #[test]
    fn utf8_validation_sees_the_bytes_decoders_kept() {
        let op = ValidateUtf8EncodingOperator;
        let invalid: [&[u8]; 6] = [
            b"/\xc0\xaf",        // overlong '/'
            b"\xe0\x80\xaf",     // overlong, three bytes
            b"a\xc3",            // truncated
            b"\x80",             // stray continuation byte
            b"\xed\xa0\x80",     // surrogate
            b"\xf5\x80\x80\x80", // lead byte past U+10FFFF
        ];
        for bytes in invalid {
            let value = crate::bytes::text(bytes);
            assert!(op.execute(&value).matched, "{bytes:?}");
        }
        for valid in ["plain", "caf\u{e9}", "\u{2019}\u{1f600}", "nul\0byte"] {
            assert!(!op.execute(valid).matched, "{valid:?}");
        }
    }
}
