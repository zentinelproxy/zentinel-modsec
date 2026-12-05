//! Request bytes carried in `String` values.
//!
//! ModSecurity works on bytes. This engine's values are `String`s, so a
//! decoder that produced bytes which are not UTF-8 (`%c0%af`, a Latin-1 form
//! field, a binary multipart part) had to change them, and replacing them
//! with U+FFFD lost exactly what `@validateUtf8Encoding` and
//! `@validateByteRange` look for.
//!
//! Instead each byte of an invalid sequence is kept as one stand-in
//! character, U+F700 plus the byte (U+F780..=U+F7FF, a private-use range;
//! only bytes from 0x80 up can be part of an invalid sequence). Valid UTF-8
//! stays as it is. The operators that judge bytes (`@rx`,
//! `@validateUtf8Encoding`, `@validateByteRange`) read a stand-in back as the
//! byte it stands for, so they see the request's bytes, as ModSecurity does.
//!
//! A request that itself sends the UTF-8 of a code point in that range is
//! read the same way, as the byte: it then looks like invalid UTF-8, which is
//! flagged, and it can only ever stand for a byte from 0x80 up, never for
//! ASCII.

use std::borrow::Cow;

/// The first code point of the stand-ins: U+F700 + byte.
const BASE: u32 = 0xF700;

/// The stand-in for `byte` (0x80 or above).
#[inline]
fn stand_in(byte: u8) -> char {
    char::from_u32(BASE + u32::from(byte)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// The byte `c` stands for, if it is a stand-in.
#[inline]
pub(crate) fn raw_byte(c: char) -> Option<u8> {
    let n = u32::from(c);
    (BASE + 0x80..=BASE + 0xFF)
        .contains(&n)
        .then(|| (n - BASE) as u8)
}

/// `bytes` as text: runs of valid UTF-8 as they are, each byte of an invalid
/// sequence as its stand-in.
pub(crate) fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(s) => s.to_owned(),
        Err(_) => {
            let mut out = String::with_capacity(bytes.len() + bytes.len() / 2);
            for chunk in bytes.utf8_chunks() {
                out.push_str(chunk.valid());
                out.extend(chunk.invalid().iter().map(|&b| stand_in(b)));
            }
            out
        }
    }
}

/// `bytes` as text, without copying when they are UTF-8.
pub(crate) fn text_cow(bytes: &[u8]) -> Cow<'_, str> {
    match std::str::from_utf8(bytes) {
        Ok(s) => Cow::Borrowed(s),
        Err(_) => Cow::Owned(text(bytes)),
    }
}

/// `bytes` as text, reusing the buffer when they are UTF-8.
pub(crate) fn text_from_vec(bytes: Vec<u8>) -> String {
    String::from_utf8(bytes).unwrap_or_else(|e| text(e.as_bytes()))
}

/// Whether `s` may hold a stand-in: their UTF-8 is `EF 9E xx` or `EF 9F xx`.
#[inline]
fn may_hold_stand_in(s: &str) -> bool {
    s.as_bytes()
        .windows(2)
        .any(|w| w[0] == 0xEF && (w[1] == 0x9E || w[1] == 0x9F))
}

/// The bytes `s` stands for: its own UTF-8, borrowed, unless it holds a
/// stand-in, which is then read back as its byte.
pub(crate) fn request_bytes(s: &str) -> Cow<'_, [u8]> {
    if !may_hold_stand_in(s) {
        return Cow::Borrowed(s.as_bytes());
    }
    let mut out = Vec::with_capacity(s.len());
    let mut buf = [0u8; 4];
    for c in s.chars() {
        match raw_byte(c) {
            Some(b) => out.push(b),
            None => out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes()),
        }
    }
    Cow::Owned(out)
}

/// Append `c` to bytes a decoder builds: its UTF-8, or for a stand-in the
/// byte it stands for.
#[inline]
pub(crate) fn push_char(out: &mut Vec<u8>, c: char) {
    match raw_byte(c) {
        Some(byte) => out.push(byte),
        None => out.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
    }
}

/// Append a code point a decoder decoded. One below 256 is the byte of that
/// value, as a `%XX` or `\xHH` escape is; any other is the character.
#[inline]
pub(crate) fn push_code_point(out: &mut Vec<u8>, decoded: char) {
    match u8::try_from(u32::from(decoded)) {
        Ok(byte) => out.push(byte),
        Err(_) => out.extend_from_slice(decoded.encode_utf8(&mut [0; 4]).as_bytes()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_bytes_round_trip() {
        let input = b"a\xc0\xafb\xe2\x82\xacc\xff\x00";
        let t = text(input);
        assert!(t.starts_with('a') && t.contains('\u{20ac}'));
        assert_eq!(&*request_bytes(&t), input);
        assert_eq!(text_from_vec(input.to_vec()), t);
        assert_eq!(&*text_cow(input), t);
    }

    #[test]
    fn utf8_is_left_alone() {
        let s = "caf\u{e9} \u{2019}";
        assert_eq!(text(s.as_bytes()), s);
        assert!(matches!(text_cow(s.as_bytes()), Cow::Borrowed(_)));
        assert!(matches!(request_bytes(s), Cow::Borrowed(_)));
    }

    #[test]
    fn stand_ins_cover_only_high_bytes() {
        assert_eq!(raw_byte('\u{f780}'), Some(0x80));
        assert_eq!(raw_byte('\u{f7ff}'), Some(0xff));
        assert_eq!(raw_byte('\u{f77f}'), None);
        assert_eq!(raw_byte('a'), None);
    }
}
