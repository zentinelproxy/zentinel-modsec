//! The unicode map `SecUnicodeMapFile` loads for `t:urlDecodeUni`.

use std::path::Path;

/// One byte for a code point, from a code page's section of a map file in
/// the format of ModSecurity's `unicode.mapping`, as v3's
/// `ConfigUnicodeMap::loadConfig` reads it (`src/rules_set_properties.cc`).
pub(crate) struct UnicodeMap {
    /// The byte each code point maps to, or `-1` for one the map leaves
    /// out, as v3's `UnicodeMapHolder`.
    bytes: Box<[i32]>,
}

/// The outcome of reading a map file for a code page.
pub(crate) struct LoadedMap {
    /// The map, `None` when v3 would not consult it: a code page that is no
    /// positive number (`url_decode_uni.cc`, `m_unicodeCodePage > 0`).
    pub(crate) map: Option<UnicodeMap>,
    /// Whether the file has a section for the code page. Without one only
    /// the full stops are mapped.
    pub(crate) code_page_found: bool,
}

impl UnicodeMap {
    /// The byte `code` maps to, if the map has one.
    pub(crate) fn get(&self, code: u32) -> Option<u8> {
        let byte = *self.bytes.get(usize::try_from(code).ok()?)?;
        // v3 stores the mapped value as an `int` and writes it as a `char`.
        (byte != -1).then_some(byte as u8)
    }

    /// Read the section of `path` for `code_page`. An empty or unreadable
    /// file is an error, as in v3.
    pub(crate) fn load(path: &Path, code_page: f64) -> std::io::Result<LoadedMap> {
        let contents = std::fs::read(path)?;
        if contents.is_empty() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the file is empty",
            ));
        }
        Ok(Self::parse(&contents, code_page))
    }

    /// The map v3 builds from `contents`: the full stops of RFC 3490
    /// section 3.1, then every `code:byte` pair after the first token whose
    /// leading number is `code_page`, up to the next token that is no pair.
    fn parse(contents: &[u8], code_page: f64) -> LoadedMap {
        let mut bytes = vec![-1; 0x10000].into_boxed_slice();
        for stop in [0x3002, 0xff61, 0xff0e, 0x002e] {
            bytes[stop] = 0x2e;
        }
        let mut found = false;
        let mut processing = false;
        // v3 splits on `CODEPAGE_SEPARATORS`, " \t\n\r".
        for token in contents
            .split(|b| matches!(b, b' ' | b'\t' | b'\n' | b'\r'))
            .filter(|token| !token.is_empty())
        {
            // `atol(p) == configCodePage`, for every token
            if leading_number(token, 10) as u32 as f64 == code_page {
                found = true;
            }
            let pair = token.iter().position(|&b| b == b':');
            if let (true, Some(colon)) = (found, pair) {
                processing = true;
                // `strtol` of the text before the first `:` and of the text
                // after it, each to an `int`.
                let code = leading_number(&token[..colon], 16) as i32;
                let byte = leading_number(&token[colon + 1..], 16) as i32;
                if let Ok(code @ 0..=0xffff) = usize::try_from(code) {
                    bytes[code] = byte;
                }
            }
            if processing && pair.is_none() {
                break;
            }
        }
        LoadedMap {
            map: (code_page > 0.0).then_some(Self { bytes }),
            code_page_found: found,
        }
    }
}

/// The number at the start of `text` in `radix`, as C's `strtol` reads it:
/// after leading whitespace, an optional sign and, in radix 16, an optional
/// `0x`; 0 when no digit follows. Saturates, as `strtol` does.
fn leading_number(text: &[u8], radix: u32) -> i64 {
    let text = text.trim_ascii_start();
    let (negative, text) = match text.split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        _ => (false, text),
    };
    let text = match text {
        [b'0', b'x' | b'X', rest @ ..]
            if radix == 16 && rest.first().is_some_and(u8::is_ascii_hexdigit) =>
        {
            rest
        }
        _ => text,
    };
    let magnitude = text
        .iter()
        .map_while(|&b| char::from(b).to_digit(radix))
        .fold(0i64, |n, d| {
            n.saturating_mul(i64::from(radix))
                .saturating_add(i64::from(d))
        });
    if negative {
        -magnitude
    } else {
        magnitude
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAP: &str = "(MAC - Roman)\n\n1250  (ANSI - Central Europe)\n\
                       00a1:21 2019:41\n\n20127 (US-ASCII)\n2019:27\t00c0:41\r\n\
                       \n20261 (T.61)\n2019:42\n";

    fn parse(code_page: f64) -> LoadedMap {
        UnicodeMap::parse(MAP.as_bytes(), code_page)
    }

    #[test]
    fn the_section_of_the_code_page_is_read_up_to_the_next_one() {
        let loaded = parse(20127.0);
        assert!(loaded.code_page_found);
        let map = loaded.map.unwrap();
        assert_eq!(map.get(0x2019), Some(b'\''));
        assert_eq!(map.get(0xc0), Some(b'A'));
        assert_eq!(map.get(0xa1), None);
        assert_eq!(parse(1250.0).map.unwrap().get(0x2019), Some(b'A'));
    }

    #[test]
    fn full_stops_are_mapped_whatever_the_code_page() {
        let loaded = parse(437.0);
        assert!(!loaded.code_page_found);
        let map = loaded.map.unwrap();
        for stop in [0x3002, 0xff61, 0xff0e, 0x2e] {
            assert_eq!(map.get(stop), Some(b'.'));
        }
        assert_eq!(map.get(0x2019), None);
        assert_eq!(map.get(0x10000), None);
    }

    /// v3 consults the map only for a positive code page.
    #[test]
    fn a_code_page_that_is_not_positive_gives_no_map() {
        assert!(parse(0.0).map.is_none());
    }

    #[test]
    fn numbers_are_read_as_strtol_reads_them() {
        assert_eq!(leading_number(b"20127", 10), 20127);
        assert_eq!(leading_number(b"(ANSI", 10), 0);
        assert_eq!(leading_number(b"00c0", 16), 0xc0);
        assert_eq!(leading_number(b"0x41z", 16), 0x41);
        assert_eq!(leading_number(b"-1", 16), -1);
        assert_eq!(leading_number(b"", 16), 0);
        assert_eq!(leading_number(b"ffffffffffffffffffff", 16), i64::MAX);
    }
}
