//! Data verification operators (@verifyCC, @verifySSN, @verifyCPF).
//!
//! Each takes a regular expression that finds candidates in the value, and
//! matches with the first candidate that passes its check, as ModSecurity v3
//! does. The candidate is the match, and with `capture` it is `TX:0`.

use super::pattern::{compile_multi_line, compile_multi_line_at_start};
use super::traits::{Operator, OperatorResult};
use crate::error::Result;
use crate::line_regex::{LineRegex, Program};
use regex::bytes::CaptureLocations;
use regex_syntax::hir::{Look, LookSet};

/// Credit card number operator (`@verifyCC`), after `VerifyCC` in v3's
/// operators/verify_cc.cc.
pub struct VerifyCcOperator {
    regex: LineRegex,
}

impl VerifyCcOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            regex: compile_multi_line(pattern)?.0,
        })
    }
}

impl Operator for VerifyCcOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        // v3 searches from each offset of the value in turn and checks the
        // match found from there (`VerifyCC::evaluate`). Every offset up to
        // a match's start finds that same match, so the search goes on from
        // the offset after its start: the candidates are the ones v3 checks,
        // overlapping ones included.
        let regex = self.regex.for_haystack(haystack);
        let mut offset = 0;
        while offset < haystack.len() {
            let Some(candidate) = regex.find_at(haystack, offset) else {
                break;
            };
            if luhn_verify(candidate.as_bytes()) {
                return OperatorResult::matched(crate::bytes::text(candidate.as_bytes()));
            }
            offset = candidate.start() + 1;
        }
        OperatorResult::no_match()
    }

    fn name(&self) -> &'static str {
        "verifyCC"
    }
}

/// US social security number operator (`@verifySSN`), after `VerifySSN` in
/// v3's operators/verify_ssn.cc.
pub struct VerifySsnOperator {
    candidates: SuffixCandidates,
}

impl VerifySsnOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            candidates: SuffixCandidates::new(pattern)?,
        })
    }
}

impl Operator for VerifySsnOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        self.candidates.first_passing(value, ssn_verify)
    }

    fn name(&self) -> &'static str {
        "verifySSN"
    }
}

/// Brazilian CPF number operator (`@verifyCPF`), after `VerifyCPF` in v3's
/// operators/verify_cpf.cc.
pub struct VerifyCpfOperator {
    candidates: SuffixCandidates,
}

impl VerifyCpfOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            candidates: SuffixCandidates::new(pattern)?,
        })
    }
}

impl Operator for VerifyCpfOperator {
    fn execute(&self, value: &str) -> OperatorResult {
        self.candidates.first_passing(value, cpf_verify)
    }

    fn name(&self) -> &'static str {
        "verifyCPF"
    }
}

/// The candidates `VerifySSN::evaluate` and `VerifyCPF::evaluate` check.
///
/// v3 searches each suffix of the value as a value of its own, from offset
/// 0 while at least two bytes remain, so `^` anchors at the start of every
/// suffix. In each suffix `Utils::Regex::searchAll` (utils/regex.cc:140-190)
/// lists every group of every match, last first, and the first candidate
/// that passes is the match.
struct SuffixCandidates {
    /// `None` for an empty pattern, which v3 never matches.
    regex: Option<LineRegex>,
    /// How the suffixes are searched.
    search: Search,
}

/// How [`SuffixCandidates`] finds the candidates of each suffix.
enum Search {
    /// Each suffix searched to its end, as v3 does (see
    /// [`first_passing_in_each_suffix`]).
    EachSuffix,
    /// Each offset of the value searched once at most (see
    /// [`first_passing_once`]), with the pattern anchored at the start for
    /// a pattern that reads the byte before a position.
    Once { at_start: Option<LineRegex> },
}

impl SuffixCandidates {
    fn new(pattern: &str) -> Result<Self> {
        if pattern.is_empty() {
            return Ok(Self {
                regex: None,
                search: Search::EachSuffix,
            });
        }
        let (regex, looks) = compile_multi_line(pattern)?;
        let search = match reach_back(looks) {
            Reach::Nothing => Search::Once { at_start: None },
            Reach::Byte => {
                compile_multi_line_at_start(pattern).map_or(Search::EachSuffix, |at_start| {
                    Search::Once {
                        at_start: Some(at_start),
                    }
                })
            }
            Reach::Character => Search::EachSuffix,
        };
        Ok(Self {
            regex: Some(regex),
            search,
        })
    }

    fn first_passing(&self, value: &str, passes: impl Fn(&[u8]) -> bool) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        self.first(&haystack, passes)
            .map_or_else(OperatorResult::no_match, |candidate| {
                OperatorResult::matched(crate::bytes::text(candidate))
            })
    }

    /// The first candidate in `haystack` that passes.
    fn first<'h>(&self, haystack: &'h [u8], passes: impl Fn(&[u8]) -> bool) -> Option<&'h [u8]> {
        // The programs for the value serve each suffix, which ends where it
        // ends and has a line feed only if it has
        let regex = self.regex.as_ref()?.for_haystack(haystack);
        match &self.search {
            Search::EachSuffix => first_passing_in_each_suffix(&regex, haystack, passes),
            Search::Once { at_start } => {
                let at_start = at_start
                    .as_ref()
                    .map(|at_start| at_start.for_haystack(haystack));
                first_passing_once(&regex, at_start.as_ref(), haystack, passes)
            }
        }
    }
}

/// How far before its position an assertion reads.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Reach {
    /// Only what follows: `$`, `\z`, `\b{end-half}`.
    Nothing,
    /// The byte before, or that there is none: `\A`, `^`, an ASCII word
    /// boundary, and `$` in CRLF mode, which does not match between `\r` and
    /// `\n`.
    Byte,
    /// The character before, up to four bytes: a Unicode word boundary.
    Character,
}

/// How far before its position the assertion in `looks` that reads furthest
/// reads. The match names every assertion the `regex` crate has, so a new
/// one has to be placed here.
fn reach_back(looks: LookSet) -> Reach {
    looks
        .iter()
        .map(|look| match look {
            Look::End | Look::EndLF | Look::WordEndHalfAscii | Look::WordEndHalfUnicode => {
                Reach::Nothing
            }
            Look::Start
            | Look::StartLF
            | Look::StartCRLF
            | Look::EndCRLF
            | Look::WordAscii
            | Look::WordAsciiNegate
            | Look::WordStartAscii
            | Look::WordEndAscii
            | Look::WordStartHalfAscii => Reach::Byte,
            Look::WordUnicode
            | Look::WordUnicodeNegate
            | Look::WordStartUnicode
            | Look::WordEndUnicode
            | Look::WordStartHalfUnicode => Reach::Character,
        })
        .max()
        .unwrap_or(Reach::Nothing)
}

/// The first candidate that passes, found as v3 finds it: `search_all`
/// over each suffix of `haystack` in turn.
///
/// Each suffix is listed to its end, so a value of `n` bytes takes `n`
/// searches of up to `n` bytes each. [`first_passing_once`] finds the same
/// candidate in less; a pattern with a Unicode word boundary is searched
/// this way, as v3 searches every pattern.
fn first_passing_in_each_suffix<'h>(
    regex: &Program<'_>,
    haystack: &'h [u8],
    passes: impl Fn(&[u8]) -> bool,
) -> Option<&'h [u8]> {
    let mut locations = regex.capture_locations();
    let mut found = Vec::new();
    for start in 0..haystack.len().saturating_sub(1) {
        search_all(regex, &haystack[start..], &mut locations, &mut found);
        if let Some(candidate) = found.iter().rev().find(|c| passes(c)) {
            return Some(candidate);
        }
    }
    None
}

/// The candidate [`first_passing_in_each_suffix`] finds, searching from
/// each offset of `haystack` at most once, with `at_start`, the pattern
/// anchored at the start, for a pattern that reads the byte before a
/// position.
///
/// A suffix holds the value's bytes from its start on. A search of it from
/// any offset but its start reads what a search of the value from there
/// reads, back to the byte before (the regex crate reads the bytes before
/// where a search starts), so for a pattern that reads no further back than
/// one byte it finds the same match. The first search of a suffix finds the
/// match at the start of the suffix if there is one, since the leftmost
/// match is found, and otherwise what a search of the value from the next
/// offset finds. `at_start` finds the match at the start, with no byte
/// before it, as in the suffix; without an assertion that reads back, that
/// match is the one a search of the value from there finds, and `at_start`
/// is `None`. Every later search of a suffix starts past its start, since a
/// listed group that is empty ends the listing.
///
/// What a search of the value from an offset finds depends only on that
/// offset. So:
///
/// - A search from offset `o` that finds a match at `p` finds what a
///   search from any offset in `o..=p` finds, since no match starts
///   before `p`, and the listing `search_all` goes on with from there is
///   the same as well, since it depends only on where each search starts.
/// - When a search from `o` finds nothing, no match starts at `o` or
///   later. Without an assertion that reads back, no suffix from `o` on
///   has a candidate either.
///
/// Each suffix is therefore listed only until a search of the value would
/// start from an offset whose listing an earlier suffix had: every
/// candidate from there on was checked and failed, and v3 checks those
/// first (the listing is checked last first), so the first to pass is the
/// last of the new ones that passes. The value is searched once at each
/// offset at most, and with `at_start` each suffix once more where the
/// anchored pattern can match from its start.
///
/// What remains is a pattern whose match grows with the value, as `\d+`
/// on a value of digits: each suffix holds a longer candidate, so each
/// search reads to the end, as in v3. A Unicode word boundary reads the
/// character before its position, up to four bytes, which from near the
/// start of a suffix reaches before it; such a pattern is searched in each
/// suffix, as in v3.
fn first_passing_once<'h>(
    regex: &Program<'_>,
    at_start: Option<&Program<'_>>,
    haystack: &'h [u8],
    passes: impl Fn(&[u8]) -> bool,
) -> Option<&'h [u8]> {
    let mut locations = regex.capture_locations();
    let mut start_locations = at_start.map(Program::capture_locations);
    let mut found = Vec::new();
    // Offsets whose listing an earlier suffix had, and the first from which
    // no search finds a match
    let mut listed = vec![false; haystack.len() + 1];
    let mut no_match_from = listed.len();
    for start in 0..haystack.len().saturating_sub(1) {
        found.clear();
        // Where the search of the value goes on for this suffix
        let mut offset = match (at_start, &mut start_locations) {
            (Some(at_start), Some(start_locations)) => {
                let suffix = &haystack[start..];
                match list_match(at_start, suffix, 0, start_locations, &mut found) {
                    Some((_, next)) => next.map(|next| start + next),
                    None => Some(start + 1),
                }
            }
            _ if start >= no_match_from => break,
            _ => Some(start),
        };
        while let Some(from) = offset {
            if from >= no_match_from || listed[from] {
                break;
            }
            let Some((match_start, next)) =
                list_match(regex, haystack, from, &mut locations, &mut found)
            else {
                no_match_from = from;
                break;
            };
            listed[from..=match_start].fill(true);
            offset = next;
        }
        if let Some(candidate) = found.iter().rev().find(|c| passes(c)) {
            return Some(candidate);
        }
    }
    None
}

/// What `Utils::Regex::searchAll` lists for `subject`, in the order it finds
/// them (it lists them last first).
///
/// Each match gives group 0 and every group up to the highest that took
/// part, and the next search starts where the last of them ends. A group
/// below that one that took no part ends the search, as does an empty group
/// once listed.
fn search_all<'s>(
    regex: &Program<'_>,
    subject: &'s [u8],
    locations: &mut CaptureLocations,
    found: &mut Vec<&'s [u8]>,
) {
    found.clear();
    let mut offset = Some(0);
    while let Some(from) = offset {
        let Some((_, next)) = list_match(regex, subject, from, locations, found) else {
            return;
        };
        offset = next;
    }
}

/// One search of [`search_all`], from `offset`: the groups of the match it
/// finds added to `found`, and where the match starts and the next search
/// does, if one does. `None` when it finds no match.
fn list_match<'s>(
    regex: &Program<'_>,
    subject: &'s [u8],
    offset: usize,
    locations: &mut CaptureLocations,
    found: &mut Vec<&'s [u8]>,
) -> Option<(usize, Option<usize>)> {
    let matched = regex.captures_read_at(locations, subject, offset)?;
    // PCRE's return code: one more than the highest group that took part
    let groups = (0..locations.len())
        .rev()
        .find(|&group| locations.get(group).is_some())
        .map_or(0, |group| group + 1);
    let mut next = None;
    for group in 0..groups {
        let Some((start, end)) = locations.get(group) else {
            return Some((matched.start(), None));
        };
        found.push(&subject[start..end]);
        if start == end {
            return Some((matched.start(), None));
        }
        next = Some(end);
    }
    Some((matched.start(), next))
}

/// Whether `number` holds a social security number (`VerifySSN::verify`):
/// exactly nine digits, any other byte skipped, not all one digit and not
/// one ascending run, with an area (the first three) other than 000, 666
/// and 740 to 999, a group (the next two) other than 00 and a serial (the
/// last four) other than 0000.
fn ssn_verify(number: &[u8]) -> bool {
    let mut digits = number
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0');
    let mut num = [0u8; 9];
    for slot in &mut num {
        match digits.next() {
            Some(digit) => *slot = digit,
            None => return false,
        }
    }
    if digits.next().is_some() {
        return false;
    }
    let pairs = || num.windows(2);
    if pairs().all(|pair| pair[0] + 1 == pair[1]) || pairs().all(|pair| pair[0] == pair[1]) {
        return false;
    }
    let value = |digits: &[u8]| {
        digits
            .iter()
            .fold(0u32, |value, &digit| value * 10 + u32::from(digit))
    };
    let (area, group, serial) = (value(&num[..3]), value(&num[3..5]), value(&num[5..]));
    area != 0 && group != 0 && serial != 0 && area < 740 && area != 666
}

/// Numbers `VerifyCPF` rejects although their check digits hold
/// (`bad_cpf` in v3's operators/verify_cpf.h).
const PLACEHOLDER_CPFS: [&[u8; 11]; 11] = [
    b"00000000000",
    b"01234567890",
    b"11111111111",
    b"22222222222",
    b"33333333333",
    b"44444444444",
    b"55555555555",
    b"66666666666",
    b"77777777777",
    b"88888888888",
    b"99999999999",
];

/// Whether `number` holds a CPF (`VerifyCPF::verify`): its first eleven
/// digits, any other byte skipped and any later digit ignored, are no
/// placeholder and end in the two check digits of the ones before. v3
/// reads the candidate as a C string, so a NUL byte ends it.
fn cpf_verify(number: &[u8]) -> bool {
    let mut cpf = [0u8; 11];
    let mut count = 0;
    let digits = number
        .iter()
        .take_while(|&&b| b != 0)
        .filter(|b| b.is_ascii_digit());
    for (slot, &digit) in cpf.iter_mut().zip(digits) {
        *slot = digit;
        count += 1;
    }
    if count != cpf.len() || PLACEHOLDER_CPFS.contains(&&cpf) {
        return false;
    }
    let cpf = cpf.map(|digit| digit - b'0');
    // Each digit weighted by its distance from the end, plus two: modulo 11,
    // a remainder below 2 gives check digit 0 and any other 11 less it
    let check_digit = |digits: &[u8]| {
        let sum: usize = digits
            .iter()
            .enumerate()
            .map(|(i, &digit)| usize::from(digit) * (digits.len() + 1 - i))
            .sum();
        match sum % 11 {
            0 | 1 => 0,
            remainder => (11 - remainder) as u8,
        }
    };
    cpf[9] == check_digit(&cpf[..9]) && cpf[10] == check_digit(&cpf[..10])
}

/// The Luhn check over the digits of `number`, any other byte skipped
/// (`VerifyCC::luhnVerify`). No digit at all fails.
fn luhn_verify(number: &[u8]) -> bool {
    // Each digit doubled, less 9 above 9
    const DOUBLED: [u8; 10] = [0, 2, 4, 6, 8, 1, 3, 5, 7, 9];
    // The sum with the even positions from the left doubled, and with the
    // odd ones; which one doubles every second digit from the right depends
    // on the count of digits. Kept modulo 10, so no value can overflow it.
    let mut sums = [0u8; 2];
    let mut odd = 0;
    let mut digits = 0usize;
    for digit in number
        .iter()
        .filter(|b| b.is_ascii_digit())
        .map(|b| b - b'0')
    {
        sums[odd] = (sums[odd] + DOUBLED[usize::from(digit)]) % 10;
        sums[1 - odd] = (sums[1 - odd] + digit) % 10;
        odd = 1 - odd;
        digits += 1;
    }
    digits != 0 && sums[odd] == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn luhn_reads_only_digits() {
        assert!(luhn_verify(b"4111111111111111"));
        assert!(luhn_verify(b"4111-1111 1111.1111"));
        assert!(!luhn_verify(b"4111111111111112"));
        assert!(luhn_verify(b"0"));
        assert!(!luhn_verify(b""));
        assert!(!luhn_verify(b"----"));
    }

    #[test]
    fn ssn_rules() {
        assert!(ssn_verify(b"536-22-8726"));
        assert!(ssn_verify(b"a5b3c6d2e2f8g7h2i6"));
        assert!(!ssn_verify(b"53622872"));
        assert!(!ssn_verify(b"5362287260"));
        assert!(!ssn_verify(b"012345678"));
        assert!(ssn_verify(b"012345679"));
        assert!(!ssn_verify(b"555555555"));
        assert!(!ssn_verify(b"666123456"));
        assert!(!ssn_verify(b"740123456"));
        assert!(ssn_verify(b"739123456"));
    }

    #[test]
    fn cpf_rules() {
        assert!(cpf_verify(b"529.982.247-25"));
        assert!(cpf_verify(b"52998224725"));
        assert!(cpf_verify(b"5299822472599"));
        assert!(!cpf_verify(b"52998224726"));
        assert!(!cpf_verify(b"5299822472"));
        assert!(!cpf_verify(b"11111111111"));
        assert!(!cpf_verify(b"01234567890"));
        // A NUL ends the candidate
        assert!(!cpf_verify(b"529982247\x0025"));
        assert!(cpf_verify(b"52998224725\x00"));
    }

    #[test]
    fn assertions_are_told_apart_by_how_far_back_they_read() {
        let reach = |pattern: &str| reach_back(compile_multi_line(pattern).unwrap().1);
        for pattern in [
            r"\d{9}",
            r"(?i)x\d{9}",
            r"\d{9}$",
            r"\d{9}\z",
            r"\d{9}\b{end-half}",
        ] {
            assert_eq!(reach(pattern), Reach::Nothing, "{pattern}");
        }
        for pattern in [
            r"^\d{9}",
            r"(?m)^\d{9}",
            r"\A\d{9}",
            r"\b\d{9}",
            r"\B\d{9}",
            r"\d{9}\b",
            r"\b{start}\d{9}",
            r"\d{9}\b{end}",
            r"\b{start-half}\d{9}",
            r"(?R)\d{9}$",
            r"\d{9}|x^",
        ] {
            assert_eq!(reach(pattern), Reach::Byte, "{pattern}");
        }
        for pattern in [r"(?u)\b\d{9}", r"(?u:\B)\d{9}\b", r"\p{L}\b"] {
            assert_eq!(reach(pattern), Reach::Character, "{pattern}");
            let candidates = SuffixCandidates::new(pattern).unwrap();
            assert!(matches!(candidates.search, Search::EachSuffix), "{pattern}");
        }
    }

    #[test]
    fn the_pattern_is_anchored_only_when_the_anchored_text_reads_as_it() {
        for pattern in [
            r"\b\d{9}\b",
            r"(?i)^x|\by",
            "(a)(?x) b # a comment\n c",
            r"\x{e2}\b",
        ] {
            let at_start = compile_multi_line_at_start(pattern).unwrap();
            let (regex, _) = compile_multi_line(pattern).unwrap();
            assert_eq!(
                at_start.for_haystack(b"").captures_len(),
                regex.for_haystack(b"").captures_len(),
                "{pattern}"
            );
        }
        // The comment would take the closing parenthesis
        assert!(compile_multi_line_at_start(r"\b\d{9}(?x) # an SSN").is_none());
        let candidates = SuffixCandidates::new(r"\b\d{9}(?x) # an SSN").unwrap();
        assert!(matches!(candidates.search, Search::EachSuffix));
    }

    /// Values of a few bytes from `alphabet`, pseudo-random and reproducible
    fn values(alphabet: &[u8], count: usize) -> Vec<Vec<u8>> {
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        (0..count)
            .map(|_| {
                let len = (next() % 40) as usize;
                (0..len)
                    .map(|_| alphabet[(next() % alphabet.len() as u64) as usize])
                    .collect()
            })
            .collect()
    }

    /// [`first_passing_in_each_suffix`] with each suffix searched with its
    /// own program, as v3 searches it as a subject of its own.
    fn each_suffix_by_itself<'h>(
        regex: &LineRegex,
        haystack: &'h [u8],
        passes: impl Fn(&[u8]) -> bool,
    ) -> Option<&'h [u8]> {
        for start in 0..haystack.len().saturating_sub(1) {
            let suffix = &haystack[start..];
            let program = regex.for_haystack(suffix);
            let mut locations = program.capture_locations();
            let mut found = Vec::new();
            search_all(&program, suffix, &mut locations, &mut found);
            if let Some(candidate) = found.iter().rev().find(|c| passes(c)) {
                return Some(candidate);
            }
        }
        None
    }

    #[test]
    fn searching_each_offset_once_finds_what_each_suffix_finds() {
        let checks = [
            ("ssn", ssn_verify as fn(&[u8]) -> bool),
            ("cpf", cpf_verify),
            ("ends in 7", |c| c.last() == Some(&b'7')),
            ("odd length", |c| c.len() % 2 == 1),
        ];
        let values = values(b"0123456789-- x\r\n", 1000);
        let mut found = 0;
        let patterns = [
            r"\d{3}-?\d{2}-?\d{4}",
            r"(\d{3})-?(\d{2})-?(\d{4})",
            r"\d{3}\.?\d{3}\.?\d{3}-?\d{2}",
            r"\d+",
            r"\d{2,5}",
            r"(\d)?\d{2}",
            r"(x)?(\d)",
            r"(\d)(x)?",
            r"\d*",
            r"x|",
            r"[\d-]{3,11}$",
            r"\d.\d",
            r"(?s)\d.{0,3}\d(?:x|\n)?",
            // Assertions that read the byte before
            r"\b\d{3}-?\d{2}-?\d{4}\b",
            r"\b(\d{3})-?(\d{2})-?(\d{4})\b",
            r"^\d{2,4}",
            r"^\d+$",
            r"\A\d{2,4}",
            r"\A|\d\d",
            r"\B\d{2}",
            r"x\B",
            r"(\b\d)(\d)?",
            r"(x)?\b(\d{2})",
            r"\d\b",
            r"\b",
            r"^|\d",
            r"(?R)\d$",
            r"(?R)^\d+",
            r"\b{start}\d{2}",
            r"\d{2}\b{end}",
            r"\b{start-half}\d",
            // A `^` that can match after a line feed ending the value
            r"^\d*",
            r"(?:^|-)\d{0,3}$",
        ];
        for pattern in patterns {
            let candidates = SuffixCandidates::new(pattern).unwrap();
            assert!(
                matches!(candidates.search, Search::Once { .. }),
                "{pattern}"
            );
            let regex = candidates.regex.as_ref().unwrap();
            // With a check that passes none, every candidate is checked: the
            // same ones, by where they lie in the value, though v3 checks
            // some of them more than once
            for value in &values {
                let spans = std::cell::RefCell::new(std::collections::BTreeSet::new());
                let record = |candidate: &[u8]| {
                    let start = candidate.as_ptr() as usize - value.as_ptr() as usize;
                    spans.borrow_mut().insert((start, candidate.len()));
                    false
                };
                candidates.first(value, record);
                let checked = spans.take();
                each_suffix_by_itself(regex, value, record);
                assert_eq!(
                    checked,
                    spans.take(),
                    "{pattern} {:?}",
                    String::from_utf8_lossy(value)
                );
            }
            for (name, check) in checks {
                for value in &values {
                    let candidate = each_suffix_by_itself(regex, value, check);
                    assert_eq!(
                        candidates.first(value, check),
                        candidate,
                        "{pattern} {name} {:?}",
                        String::from_utf8_lossy(value)
                    );
                    found += usize::from(candidate.is_some());
                }
            }
        }
        // Both outcomes are compared, many times over
        let compared = patterns.len() * checks.len() * values.len();
        assert!(
            (compared / 10..compared * 9 / 10).contains(&found),
            "{found}"
        );
    }

    #[test]
    fn search_all_lists_groups_and_stops_as_v3_does() {
        let listed = |pattern: &str, subject: &str| {
            let (regex, _) = compile_multi_line(pattern).unwrap();
            let program = regex.for_haystack(subject.as_bytes());
            let mut locations = program.capture_locations();
            let mut found = Vec::new();
            search_all(&program, subject.as_bytes(), &mut locations, &mut found);
            found
                .iter()
                .map(|f| String::from_utf8_lossy(f).into_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(listed(r"\d+", "a1b22c"), ["1", "22"]);
        // The next search starts where the last group ends, inside the match
        assert_eq!(listed(r"(\d)\d", "1234"), ["12", "1", "23", "2", "34", "3"]);
        // A group that took no part below one that did ends the search
        // there, so `x2` is never found
        assert_eq!(listed(r"(x)?(\d)", "1x2"), ["1"]);
        // A group that took no part above the last that did is left out
        assert_eq!(listed(r"(\d)(x)?", "12"), ["1", "1", "2", "2"]);
        // An empty match ends the search once listed
        assert_eq!(listed(r"\d*", "a1"), [""]);
    }
}
