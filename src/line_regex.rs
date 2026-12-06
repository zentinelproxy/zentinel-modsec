//! Patterns compiled with PCRE's MULTILINE flag, as ModSecurity v3 compiles
//! `@rx` and regex key selections (`Utils::Regex` in `src/utils/regex.cc`).

use regex::bytes::{CaptureLocations, Captures, Match, Regex, RegexBuilder};
use regex_syntax::hir::{Hir, HirKind, Look};

/// The flags a pattern is parsed and compiled with, besides the DOTALL and
/// MULTILINE that `Utils::Regex` always sets. One value configures both the
/// parse that [`LineAnchors`] reads and the programs, so they cannot disagree.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Syntax {
    pub(crate) unicode: bool,
    pub(crate) case_insensitive: bool,
}

impl Syntax {
    /// `pattern` parsed as it is compiled, in multi-line mode. The error is
    /// the one compiling it would give.
    pub(crate) fn parse(self, pattern: &str) -> Result<Hir, regex::Error> {
        regex_syntax::ParserBuilder::new()
            .unicode(self.unicode)
            .case_insensitive(self.case_insensitive)
            .utf8(false)
            .dot_matches_new_line(true)
            .multi_line(true)
            .build()
            .parse(pattern)
            .map_err(|error| regex::Error::Syntax(error.to_string()))
    }

    /// A builder for `pattern`, compiled as it is parsed, but for multi-line,
    /// which [`LineRegex::build`] sets per program.
    fn builder(self, pattern: &str) -> RegexBuilder {
        let mut builder = RegexBuilder::new(pattern);
        builder
            .unicode(self.unicode)
            .case_insensitive(self.case_insensitive)
            .dot_matches_new_line(true);
        builder
    }
}

/// What a pattern's line anchors need from [`LineRegex`], read from its parse.
#[derive(Clone, Copy, Debug)]
pub(crate) struct LineAnchors {
    /// Whether the pattern has a `^` or `$` that multi-line mode made a line
    /// anchor.
    anchors_lines: bool,
    final_caret: FinalCaret,
}

/// Whether a match can end at a `^`, which PCRE and the `regex` crate place
/// differently at the end of a haystack.
///
/// PCRE's multi-line `^` matches after a newline, except a newline that ends
/// the subject (pcre2test: `/^$/m` finds no match in `a\n`); the `regex`
/// crate's matches there too. A match can only use a `^` at the end of the
/// haystack if nothing after the `^` has to consume a byte.
#[derive(Clone, Copy, Debug)]
enum FinalCaret {
    /// Every `^` is followed by something that consumes: no match differs.
    Never,
    /// A `^` can end a match. An empty match at the end of a haystack ending
    /// in a line feed is PCRE's only when `matches_empty`: when the pattern
    /// matches empty there with `^` failing.
    Possible { matches_empty: bool },
}

impl LineAnchors {
    /// The line anchors of `hir`, parsed with [`Syntax::parse`].
    pub(crate) fn of(hir: &Hir) -> Self {
        Self {
            anchors_lines: hir.properties().look_set().contains_anchor_line(),
            final_caret: if caret_can_end_a_match(hir, true) {
                FinalCaret::Possible {
                    matches_empty: matches_empty_after_final_newline(hir),
                }
            } else {
                FinalCaret::Never
            },
        }
    }
}

/// Whether `hir` has a `^` after which the rest of the pattern can match
/// empty, `rest_can_be_empty` saying whether what follows `hir` can. It errs
/// towards `true`: then a match is only checked that needs no check.
fn caret_can_end_a_match(hir: &Hir, rest_can_be_empty: bool) -> bool {
    match hir.kind() {
        HirKind::Look(Look::StartLF) => rest_can_be_empty,
        HirKind::Repetition(repetition) => {
            caret_can_end_a_match(&repetition.sub, rest_can_be_empty)
        }
        HirKind::Capture(capture) => caret_can_end_a_match(&capture.sub, rest_can_be_empty),
        HirKind::Alternation(alternatives) => alternatives
            .iter()
            .any(|alternative| caret_can_end_a_match(alternative, rest_can_be_empty)),
        HirKind::Concat(parts) => parts.iter().enumerate().any(|(i, part)| {
            caret_can_end_a_match(
                part,
                rest_can_be_empty
                    && parts[i + 1..]
                        .iter()
                        .all(|rest| rest.properties().minimum_len() == Some(0)),
            )
        }),
        _ => false,
    }
}

/// Whether `hir` matches empty at the end of a haystack that ends in a line
/// feed, as PCRE matches there: the previous byte is a newline, none follows,
/// and `^` fails.
fn matches_empty_after_final_newline(hir: &Hir) -> bool {
    match hir.kind() {
        HirKind::Empty => true,
        HirKind::Literal(_) | HirKind::Class(_) => false,
        HirKind::Look(look) => match look {
            // `$`, `\z`, and a word boundary's half that only needs a
            // non-word byte (the newline before, or nothing after)
            Look::End
            | Look::EndLF
            | Look::EndCRLF
            | Look::WordAsciiNegate
            | Look::WordUnicodeNegate
            | Look::WordStartHalfAscii
            | Look::WordEndHalfAscii
            | Look::WordStartHalfUnicode
            | Look::WordEndHalfUnicode => true,
            // `\A` past the start, `^` after the final newline, and a word
            // boundary between two non-word positions
            Look::Start
            | Look::StartLF
            | Look::StartCRLF
            | Look::WordAscii
            | Look::WordUnicode
            | Look::WordStartAscii
            | Look::WordEndAscii
            | Look::WordStartUnicode
            | Look::WordEndUnicode => false,
        },
        HirKind::Repetition(repetition) => {
            repetition.min == 0 || matches_empty_after_final_newline(&repetition.sub)
        }
        HirKind::Capture(capture) => matches_empty_after_final_newline(&capture.sub),
        HirKind::Concat(parts) => parts.iter().all(matches_empty_after_final_newline),
        HirKind::Alternation(alternatives) => {
            alternatives.iter().any(matches_empty_after_final_newline)
        }
    }
}

/// A multi-line pattern, with a second program for values that have no line
/// to anchor at.
///
/// Without a line feed in the haystack, the start and end of a line are the
/// start and end of the haystack, so the pattern compiled without multi-line
/// finds the same matches. It is the faster program for a pattern that starts
/// with `^`: the `regex` crate runs it as one anchored attempt, where the
/// multi-line program has to look for a line start at every byte. Most values
/// a rule inspects have no line feed.
#[derive(Debug)]
pub(crate) struct LineRegex {
    /// The pattern without multi-line, for a haystack without a line feed.
    whole: Regex,
    /// The pattern with multi-line, for a pattern with a line anchor.
    lines: Option<Regex>,
    final_caret: FinalCaret,
}

impl LineRegex {
    /// `pattern` parsed and compiled with `syntax`.
    pub(crate) fn new(pattern: &str, syntax: Syntax) -> Result<Self, regex::Error> {
        let hir = syntax.parse(pattern)?;
        Self::build(pattern, syntax, LineAnchors::of(&hir))
    }

    /// `pattern` compiled with `syntax`, its `anchors` read from its parse
    /// with the same `syntax`: with multi-line for a haystack with a line
    /// feed when it has line anchors, and without for any other.
    pub(crate) fn build(
        pattern: &str,
        syntax: Syntax,
        anchors: LineAnchors,
    ) -> Result<Self, regex::Error> {
        let mut builder = syntax.builder(pattern);
        let lines = if anchors.anchors_lines {
            Some(builder.multi_line(true).build()?)
        } else {
            None
        };
        let whole = builder.multi_line(false).build()?;
        Ok(Self {
            whole,
            lines,
            final_caret: anchors.final_caret,
        })
    }

    /// The program that matches `haystack` as PCRE's multi-line pattern does.
    #[inline]
    pub(crate) fn for_haystack(&self, haystack: &[u8]) -> Program<'_> {
        match &self.lines {
            Some(lines) if memchr::memchr(b'\n', haystack).is_some() => Program {
                regex: lines,
                empty_final_line_not_pcre: matches!(
                    self.final_caret,
                    FinalCaret::Possible {
                        matches_empty: false
                    }
                ),
            },
            _ => Program {
                regex: &self.whole,
                empty_final_line_not_pcre: false,
            },
        }
    }
}

/// A [`LineRegex`]'s program for one haystack, or for a suffix of it: a
/// suffix has a line feed only if the haystack has, and ends where it ends.
pub(crate) struct Program<'r> {
    regex: &'r Regex,
    /// Whether a match the `regex` crate finds empty at the end of a haystack
    /// ending in a line feed is not PCRE's: there only a `^` lets the pattern
    /// match empty (see [`Program::find`]).
    empty_final_line_not_pcre: bool,
}

impl Program<'_> {
    /// The number of groups, the whole match included.
    #[inline]
    pub(crate) fn captures_len(&self) -> usize {
        self.regex.captures_len()
    }

    /// Whether the pattern matches `haystack`.
    #[inline]
    pub(crate) fn is_match(&self, haystack: &[u8]) -> bool {
        if self.empty_final_line_not_pcre {
            self.find(haystack).is_some()
        } else {
            self.regex.is_match(haystack)
        }
    }

    /// Whether a match the `regex` crate finds at `start` in `haystack` is
    /// PCRE's.
    #[inline]
    fn is_pcre(&self, haystack: &[u8], start: usize) -> bool {
        !(self.empty_final_line_not_pcre
            && start == haystack.len()
            && haystack.last() == Some(&b'\n'))
    }

    /// The leftmost match in `haystack`.
    ///
    /// PCRE's and the `regex` crate's differ only on a match through a `^`
    /// at the end of a haystack ending in a line feed. Where every such `^`
    /// comes first in the pattern (`^...$`, `(?:^|;)\s*$`), that match is
    /// empty and starts at the end: no match starts earlier, even with that
    /// `^`, so PCRE's is the empty one there, if the pattern matches empty
    /// there without `^`, or none. Any other match uses no such `^` and is
    /// PCRE's too, with the same groups: PCRE prefers the paths the `regex`
    /// crate does. A pattern where that `^` follows a consumed byte (`\n^`)
    /// can still match where PCRE does not.
    #[inline]
    pub(crate) fn find<'h>(&self, haystack: &'h [u8]) -> Option<Match<'h>> {
        self.find_at(haystack, 0)
    }

    /// The leftmost match in `haystack` from `start` on, as [`Program::find`]
    /// finds it; the bytes before `start` are there for assertions to read.
    #[inline]
    pub(crate) fn find_at<'h>(&self, haystack: &'h [u8], start: usize) -> Option<Match<'h>> {
        self.regex
            .find_at(haystack, start)
            .filter(|found| self.is_pcre(haystack, found.start()))
    }

    /// Room for the groups of a match, for [`Program::captures_read_at`].
    #[inline]
    pub(crate) fn capture_locations(&self) -> CaptureLocations {
        self.regex.capture_locations()
    }

    /// The leftmost match in `haystack` from `start` on, as
    /// [`Program::find_at`] finds it, with its groups written to `locations`.
    #[inline]
    pub(crate) fn captures_read_at<'h>(
        &self,
        locations: &mut CaptureLocations,
        haystack: &'h [u8],
        start: usize,
    ) -> Option<Match<'h>> {
        self.regex
            .captures_read_at(locations, haystack, start)
            .filter(|found| self.is_pcre(haystack, found.start()))
    }

    /// The leftmost match in `haystack`, with its groups, as [`Program::find`]
    /// finds it.
    #[inline]
    pub(crate) fn captures<'h>(&self, haystack: &'h [u8]) -> Option<Captures<'h>> {
        self.regex
            .captures(haystack)
            .filter(|captures| self.is_pcre(haystack, captures.get_match().start()))
    }
}

#[cfg(test)]
mod tests {
    use super::{FinalCaret, LineAnchors, LineRegex, Syntax};

    const BYTES: Syntax = Syntax {
        unicode: false,
        case_insensitive: false,
    };

    fn build(pattern: &str) -> LineRegex {
        LineRegex::build(
            pattern,
            BYTES,
            LineAnchors::of(&BYTES.parse(pattern).unwrap()),
        )
        .unwrap()
    }

    fn is_match(pattern: &str, haystack: &[u8]) -> bool {
        build(pattern).for_haystack(haystack).is_match(haystack)
    }

    #[test]
    fn a_line_anchor_matches_at_each_line() {
        assert!(is_match("^foo$", b"foo"));
        assert!(is_match("^foo$", b"bar\nfoo\nbaz"));
        assert!(!is_match("^foo$", b"barfoo"));
    }

    #[test]
    fn a_pattern_without_line_anchors_has_one_program() {
        assert!(build("foo").lines.is_none());
        assert!(build(r"\Afoo\z").lines.is_none());
        assert!(build("^foo").lines.is_some());
    }

    /// Each case checked with pcre2test 10.49, `/.../ms`.
    #[test]
    fn a_caret_does_not_match_after_a_final_newline() {
        for (pattern, haystack, pcre) in [
            ("^[a-z0-9]*$", &b"1 or 1=1\n"[..], false),
            ("^[a-z0-9]*$", b"abc\n", true),
            ("^$", b"a\n", false),
            ("^$", b"a\n\nb", true),
            ("^$", b"\n", true),
            (r"(?:^|;)\s*$", b"a\n", false),
            (r"(?:^|;)\s*$", b"a;\n", true),
            ("(x|^)$", b"ab\n", false),
            ("(\n|^)$", b"ab\n", true),
            (r"^$|\z", b"ab\n", true),
            ("(^)|($)", b"ab\n", true),
            (r"^\b|^\B", b"ab\n", true),
        ] {
            let re = build(pattern);
            let program = re.for_haystack(haystack);
            assert_eq!(
                program.is_match(haystack),
                pcre,
                "/{pattern}/ on {haystack:?}"
            );
            assert_eq!(
                program.find(haystack).is_some(),
                pcre,
                "/{pattern}/ on {haystack:?}"
            );
            assert_eq!(
                program.captures(haystack).is_some(),
                pcre,
                "/{pattern}/ on {haystack:?}"
            );
        }
    }

    /// The divergence docs/v3-compatibility.md lists: pcre2test finds no
    /// match for `/\n^/m` or `/.*^$/ms` in `a\n`, and matches `a\n` of
    /// `a\n\n` with `/.*^$/ms`.
    #[test]
    fn a_caret_after_a_consumed_final_newline_still_matches() {
        assert!(is_match("\n^", b"a\n"));
        assert!(!is_match("\n^", b"a"));
        let rx = build("(?s).*^$");
        let found = |haystack: &'static [u8]| {
            rx.for_haystack(haystack)
                .find(haystack)
                .map(|m| m.as_bytes())
        };
        assert_eq!(found(b"a\n"), Some(&b"a\n"[..]));
        assert_eq!(found(b"a\n\n"), Some(&b"a\n\n"[..]));
    }

    #[test]
    fn only_a_caret_the_rest_can_follow_empty_is_checked() {
        let final_caret = |pattern| build(pattern).final_caret;
        assert!(matches!(final_caret("^foo"), FinalCaret::Never));
        assert!(matches!(final_caret("(?:^|;)cmd"), FinalCaret::Never));
        assert!(matches!(final_caret("foo$"), FinalCaret::Never));
        assert!(matches!(
            final_caret("^[a-z]*$"),
            FinalCaret::Possible {
                matches_empty: false
            }
        ));
        assert!(matches!(
            final_caret(r"^|\z"),
            FinalCaret::Possible {
                matches_empty: true
            }
        ));
    }
}
