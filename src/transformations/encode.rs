//! Encoding transformations.
//!
//! An encoder and a digest read the request's bytes: a byte that was not
//! UTF-8 as itself, not as its stand-in character (crate::bytes).

use super::Transformation;
use std::borrow::Cow;

/// Base64 encode transformation.
pub struct Base64Encode;

impl Transformation for Base64Encode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use base64::Engine;
        Cow::Owned(
            base64::engine::general_purpose::STANDARD.encode(crate::bytes::request_bytes(input)),
        )
    }

    fn name(&self) -> &'static str {
        "base64Encode"
    }
}

/// Hex encode transformation.
pub struct HexEncode;

impl Transformation for HexEncode {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        let encoded = hex::encode(crate::bytes::request_bytes(input));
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
        Self::encode(&crate::bytes::request_bytes(input)).map_or(Cow::Borrowed(input), Cow::Owned)
    }

    fn leaves_unchanged(&self, input: &str) -> bool {
        input.bytes().all(Self::is_literal)
    }

    fn name(&self) -> &'static str {
        "urlEncode"
    }
}

/// MD5 hash transformation: the raw 16-byte digest, as v3's `t:md5`
/// (md5.cc, utils/sha1.h `digestReplace`). Bytes that are not UTF-8 are kept
/// as themselves (crate::bytes); `t:hexEncode` after it gives the hex.
pub struct Md5;

impl Transformation for Md5 {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use md5::{Digest, Md5 as Md5Hasher};
        let mut hasher = Md5Hasher::new();
        hasher.update(crate::bytes::request_bytes(input));
        let result = hasher.finalize();
        Cow::Owned(crate::bytes::text(&result))
    }

    fn name(&self) -> &'static str {
        "md5"
    }
}

/// SHA1 hash transformation: the raw 20-byte digest, as v3's `t:sha1`
/// (sha1.cc, utils/sha1.h `digestReplace`), like `t:md5`.
pub struct Sha1;

impl Transformation for Sha1 {
    fn transform<'a>(&self, input: &'a str) -> Cow<'a, str> {
        use sha1::{Digest, Sha1 as Sha1Hasher};
        let mut hasher = Sha1Hasher::new();
        hasher.update(crate::bytes::request_bytes(input));
        let result = hasher.finalize();
        Cow::Owned(crate::bytes::text(&result))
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

    /// v3 replaces the value with the raw digest (md5.cc, sha1.cc,
    /// utils/sha1.h `digestReplace`); CRS chains `t:hexEncode` for the hex.
    #[test]
    fn digests_are_the_raw_bytes() {
        let md5 = Md5.transform("hello");
        assert_eq!(
            &*crate::bytes::request_bytes(&md5),
            hex::decode("5d41402abc4b2a76b9719d911017c592").unwrap()
        );
        assert_eq!(
            HexEncode.transform(&md5),
            "5d41402abc4b2a76b9719d911017c592"
        );
        let sha1 = Sha1.transform("hello");
        assert_eq!(crate::bytes::request_bytes(&sha1).len(), 20);
        assert_eq!(
            HexEncode.transform(&sha1),
            "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"
        );
    }

    /// A byte that was not UTF-8 is encoded and hashed as itself, not as
    /// the three bytes of its stand-in character (crate::bytes).
    #[test]
    fn encoders_and_digests_read_the_bytes() {
        let raw = crate::transformations::UrlDecode.transform("%ff%00%80");
        assert_eq!(
            Base64Encode.transform(&crate::transformations::UrlDecode.transform("%ff")),
            "/w=="
        );
        assert_eq!(Base64Encode.transform(&raw), "/wCA");
        assert_eq!(HexEncode.transform(&raw), "ff0080");
        assert_eq!(UrlEncode.transform(&raw), "%ff%00%80");
        assert_eq!(
            HexEncode.transform(&Md5.transform(&raw)),
            "60cdccd4000580a3c394b8ad6ea9b899"
        );
        assert_eq!(
            HexEncode.transform(&Sha1.transform(&raw)),
            "5b101b10a702a5f4c07341f584b73626276251ac"
        );
        assert_eq!(
            crate::transformations::Sha256.transform(&raw),
            "ef192b7af54e943f206ab27075ec1805384c972c9959fc5820f1fa7d5268fcef"
        );
    }
}
