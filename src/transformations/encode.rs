//! Encoding transformations.

use super::Transformation;
use std::borrow::Cow;

/// Base64 encode transformation.
pub struct Base64Encode;

impl Transformation for Base64Encode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use base64::Engine;
        Cow::Owned(base64::engine::general_purpose::STANDARD.encode(input))
    }

    fn name(&self) -> &'static str {
        "base64Encode"
    }
}

/// Hex encode transformation.
pub struct HexEncode;

impl Transformation for HexEncode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let encoded: String = input.bytes().map(|b| format!("{:02x}", b)).collect();
        Cow::Owned(encoded)
    }

    fn name(&self) -> &'static str {
        "hexEncode"
    }
}

/// URL encode transformation.
pub struct UrlEncode;

impl UrlEncode {
    /// The characters `url_enc` (`url_encode.cc`) copies.
    fn is_literal(byte: u8) -> bool {
        byte.is_ascii_alphanumeric() || byte == b'*'
    }

    /// As `url_enc`: a space is a `+`, and every other byte that is no
    /// ASCII letter, digit or `*` is `%` and its two lower-case hexadecimal
    /// digits. `None` for a value that holds nothing to encode.
    fn encode(input: &[u8]) -> Option<String> {
        if input.iter().copied().all(Self::is_literal) {
            return None;
        }
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut encoded = String::with_capacity(input.len() + 16);
        for &byte in input {
            match byte {
                b' ' => encoded.push('+'),
                byte if Self::is_literal(byte) => encoded.push(char::from(byte)),
                byte => {
                    encoded.push('%');
                    encoded.push(char::from(HEX[usize::from(byte >> 4)]));
                    encoded.push(char::from(HEX[usize::from(byte & 0x0f)]));
                }
            }
        }
        Some(encoded)
    }
}

impl Transformation for UrlEncode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        Self::encode(input.as_bytes()).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        input.bytes().all(Self::is_literal)
    }

    fn name(&self) -> &'static str {
        "urlEncode"
    }
}

/// MD5 hash transformation.
pub struct Md5;

impl Transformation for Md5 {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use md5::{Digest, Md5 as Md5Hasher};
        let mut hasher = Md5Hasher::new();
        hasher.update(input.as_bytes());
        let result = hasher.finalize();
        Cow::Owned(format!("{:x}", result))
    }

    fn name(&self) -> &'static str {
        "md5"
    }
}

/// SHA1 hash transformation.
pub struct Sha1;

impl Transformation for Sha1 {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use sha1::{Digest, Sha1 as Sha1Hasher};
        let mut hasher = Sha1Hasher::new();
        hasher.update(input.as_bytes());
        let result = hasher.finalize();
        Cow::Owned(format!("{:x}", result))
    }

    fn name(&self) -> &'static str {
        "sha1"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_encode() {
        let t = Base64Encode;
        assert_eq!(t.transform("hello"), "aGVsbG8=");
    }

    #[test]
    fn test_hex_encode() {
        let t = HexEncode;
        assert_eq!(t.transform("AB"), "4142");
    }

    #[test]
    fn url_encode_writes_a_plus_for_a_space_and_lower_case_digits() {
        let t = UrlEncode;
        assert_eq!(t.transform("A z+*.,_-"), "A+z%2b*%2e%2c%5f%2d");
        assert_eq!(t.transform("caf\u{e9}\0"), "caf%c3%a9%00");
        for unchanged in ["", "Az09*"] {
            assert!(t.leaves_unchanged(unchanged));
            assert!(matches!(t.transform(unchanged), Cow::Borrowed(_)));
        }
    }

    #[test]
    fn test_md5() {
        let t = Md5;
        // MD5 of "hello"
        assert_eq!(t.transform("hello"), "5d41402abc4b2a76b9719d911017c592");
    }

    #[test]
    fn test_sha1() {
        let t = Sha1;
        // SHA1 of "hello"
        assert_eq!(
            t.transform("hello"),
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
        );
    }
}
