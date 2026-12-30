//! Pattern matching operators (@rx, @pm).
//!
//! Optimized with lazy regex compilation for fast rule parsing.

use super::requirements::MatchRequirements;
use super::traits::{Operator, OperatorResult};
use crate::error::{Error, Result};
use crate::line_regex::{LineAnchors, LineRegex, Syntax};
use aho_corasick::AhoCorasick;
use once_cell::sync::OnceCell;
use regex_syntax::hir::{Hir, Look, LookSet};
use std::collections::HashMap;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, Once, PoisonError, Weak};

/// Regex operator (@rx) with lazy compilation.
///
/// Matched as ModSecurity matches: PCRE without its UTF flag and with DOTALL
/// and MULTILINE (`Regex::Regex` in libmodsecurity v3, which `Rx::init` asks
/// for MULTILINE unless built with `MODSEC_REGEX_DOLLAR_ENDONLY`). `^` and `$`
/// match at the start and end of each line, a line ending at a line feed as
/// PCRE's default newline has it; `\A` and `\z` anchor to the whole value.
/// As in PCRE, `^` does not match after a newline that ends the value (see
/// `LineRegex` in src/line_regex.rs). The pattern runs over the value's
/// bytes, so `\xe2\x80\x99` in a CRS pattern is the three bytes of `’`
/// rather than U+00E2 and two control characters; `\w`, `\d`, `\s`, `\b` and
/// `(?i)` are ASCII; and `.` is any byte, a newline included. A byte the
/// decoders kept because it was not UTF-8 is matched as that byte
/// (crate::bytes). A pattern that only Unicode mode can express (`\p{L}`, a
/// class of non-ASCII characters) is compiled in Unicode mode, still over the
/// value's bytes and with DOTALL and MULTILINE.
///
/// The pattern's *syntax* is validated when the rule is loaded, but the
/// automaton is only built on first use — CRS defines hundreds of regex rules
/// and most requests exercise few of them.
///
/// The distinction matters: an invalid pattern must be a load error. If it
/// were discovered at match time there would be nothing useful to do about it,
/// and the rule would silently never match — a dead rule that looks alive.
pub struct RxOperator {
    regex: Arc<SharedRegex>,
    /// Whether this rule has reported that its pattern cannot be built.
    reported: Once,
    /// The mode [`parse`] chose for the pattern.
    syntax: Syntax,
    /// What the pattern's `^` and `$` need, from the same parse.
    anchors: LineAnchors,
    /// What the pattern says every match needs, checked before the regex
    /// runs. A value it rules out never reaches the regex, so a pattern that
    /// cannot be built is reported at the first value that does.
    requirements: MatchRequirements,
}

impl RxOperator {
    /// Create a new regex operator, validating the pattern's syntax.
    ///
    /// Parsing with `regex-syntax` catches every syntax error the full
    /// compiler would, without building the automaton, so loading stays fast
    /// while a malformed pattern fails loudly at load instead of turning into
    /// a rule that can never match.
    #[inline]
    pub fn new(pattern: &str) -> Result<Self> {
        if pattern.is_empty() {
            return Err(Error::RegexCompile {
                pattern: pattern.to_string(),
                source: regex::Error::Syntax("empty pattern".to_string()),
            });
        }

        let (hir, syntax) = parse(pattern).map_err(|e| Error::RegexCompile {
            pattern: pattern.to_string(),
            source: regex::Error::Syntax(e),
        })?;

        Ok(Self {
            regex: SharedRegex::of(pattern),
            reported: Once::new(),
            syntax,
            anchors: LineAnchors::of(&hir),
            requirements: MatchRequirements::of(&hir),
        })
    }

    /// Get or compile the regex pattern.
    ///
    /// Returns `None` if compilation failed. Syntax was already validated in
    /// [`RxOperator::new`], so reaching this is rare — a program too large to
    /// build, for instance. Each rule reports it once, because a rule that
    /// cannot match must not do so silently.
    #[inline]
    fn get_regex(&self) -> Option<&LineRegex> {
        let SharedRegex { pattern, compiled } = &*self.regex;
        match compiled.get_or_init(|| compile(pattern, self.syntax, self.anchors)) {
            Ok(regex) => Some(regex),
            Err(e) => {
                self.reported.call_once(|| {
                    tracing::error!(
                        pattern = %pattern,
                        error = %e,
                        "regex could not be compiled at first use; this rule can never match"
                    );
                });
                None
            }
        }
    }
}

/// The regex of all rules with the same pattern, in any rule set. The text is
/// the whole key, as [`parse`] derives the mode and the anchors from it.
struct SharedRegex {
    pattern: Arc<str>,
    /// Set at first use. An error stays, so a pattern that passes syntax
    /// validation but cannot be built (an oversized program, say) is not
    /// retried per request.
    compiled: OnceCell<std::result::Result<LineRegex, regex::Error>>,
}

/// The patterns in use. Entries go with the last rule that has the pattern: a
/// process can keep loading changed rules, and an operand with a macro is
/// compiled per request, from text a client may choose.
static SHARED: LazyLock<Mutex<HashMap<Arc<str>, Weak<SharedRegex>>>> =
    LazyLock::new(Default::default);

impl SharedRegex {
    fn map() -> MutexGuard<'static, HashMap<Arc<str>, Weak<Self>>> {
        SHARED.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn of(pattern: &str) -> Arc<Self> {
        let mut map = Self::map();
        if let Some(shared) = map.get(pattern).and_then(Weak::upgrade) {
            return shared;
        }
        let pattern: Arc<str> = pattern.into();
        let shared = Arc::new(Self {
            pattern: pattern.clone(),
            compiled: OnceCell::new(),
        });
        map.insert(pattern, Arc::downgrade(&shared));
        shared
    }
}

impl Drop for SharedRegex {
    fn drop(&mut self) {
        let mut map = Self::map();
        // A rule loaded since the last one went has replaced the entry
        if map
            .get(&self.pattern)
            .is_some_and(|entry| std::ptr::eq(entry.as_ptr(), self))
        {
            map.remove(&self.pattern);
        }
    }
}

/// The pattern parsed as PCRE reads it for ModSecurity (bytes, DOTALL,
/// MULTILINE), and that mode; or, for a pattern only Unicode mode can express,
/// parsed in that mode, and it. The error is Unicode mode's, as text, when
/// neither parses.
fn parse(pattern: &str) -> std::result::Result<(regex_syntax::hir::Hir, Syntax), String> {
    let syntax = |unicode: bool| Syntax {
        unicode,
        case_insensitive: false,
    };
    match syntax(false).parse(&byte_escapes(pattern)) {
        Ok(hir) => Ok((hir, syntax(false))),
        Err(_) => syntax(true)
            .parse(pattern)
            .map(|hir| (hir, syntax(true)))
            .map_err(|e| e.to_string()),
    }
}

/// The pattern compiled in the mode [`parse`] chose, with what its parse
/// found of its line anchors.
fn compile(
    pattern: &str,
    syntax: Syntax,
    anchors: LineAnchors,
) -> std::result::Result<LineRegex, regex::Error> {
    let pattern = if syntax.unicode {
        std::borrow::Cow::Borrowed(pattern)
    } else {
        byte_escapes(pattern)
    };
    LineRegex::build(&pattern, syntax, anchors)
}

/// The pattern compiled at once as `@rx` compiles it, with PCRE's
/// `PCRE2_DOTALL` and `PCRE2_MULTILINE`, as `@verifyCC` compiles its argument
/// (`VerifyCC::init` in v3's operators/verify_cc.cc) and `Utils::Regex`
/// compiles one by default (utils/regex.cc).
///
/// With it the assertions the pattern holds, read from the multi-line parse
/// the regex is built from.
pub(super) fn compile_multi_line(pattern: &str) -> Result<(LineRegex, LookSet)> {
    let error = |source: regex::Error| Error::RegexCompile {
        pattern: pattern.to_string(),
        source,
    };
    let (hir, syntax) = parse(pattern).map_err(|e| error(regex::Error::Syntax(e)))?;
    let regex = compile(pattern, syntax, LineAnchors::of(&hir)).map_err(error)?;
    Ok((regex, hir.properties().look_set()))
}

/// The pattern as [`compile_multi_line`] compiles it, anchored at the start
/// of the haystack: `\A(?:pattern)`. `None` unless that text parses to `\A`
/// followed by the pattern, in the same mode, which a comment in `(?x)` mode
/// running to the end of the pattern would prevent by taking the closing
/// parenthesis.
pub(super) fn compile_multi_line_at_start(pattern: &str) -> Option<LineRegex> {
    let anchored = format!(r"\A(?:{pattern})");
    let (hir, syntax) = parse(pattern).ok()?;
    let (anchored_hir, anchored_syntax) = parse(&anchored).ok()?;
    if anchored_syntax.unicode != syntax.unicode
        || anchored_hir != Hir::concat(vec![Hir::look(Look::Start), hir])
    {
        return None;
    }
    compile(&anchored, syntax, LineAnchors::of(&anchored_hir)).ok()
}

/// The pattern with each `\x{HH}` of at most a byte's value written `\xHH`.
///
/// Without UTF, PCRE reads `\x{e2}` as the byte 0xE2, as it reads `\xe2`
/// (CRS 942430 and its siblings spell the UTF-8 of `’` as
/// `\x{e2}\x80[\x98\x99]`). The `regex` crate reads the braced form as the
/// code point U+00E2 even with Unicode mode off, which is two bytes of UTF-8.
fn byte_escapes(pattern: &str) -> std::borrow::Cow<'_, str> {
    if !pattern.contains("\\x{") {
        return std::borrow::Cow::Borrowed(pattern);
    }
    let b = pattern.as_bytes();
    let mut out = String::with_capacity(pattern.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'\\' || i + 1 >= b.len() {
            let c = pattern[i..].chars().next().expect("on a char boundary");
            out.push(c);
            i += c.len_utf8();
            continue;
        }
        if b[i + 1] == b'x' && b.get(i + 2) == Some(&b'{') {
            if let Some(close) = b[i + 3..].iter().position(|&c| c == b'}') {
                let digits = &pattern[i + 3..i + 3 + close];
                if let Ok(byte) = u8::from_str_radix(digits, 16) {
                    if !digits.is_empty() && digits.bytes().all(|c| c.is_ascii_hexdigit()) {
                        out.push_str(&format!("\\x{byte:02x}"));
                        i += 4 + close;
                        continue;
                    }
                }
            }
        }
        // Any other escape: both characters as they are, so an escaped
        // backslash does not start one
        out.push('\\');
        let c = pattern[i + 1..].chars().next().expect("on a char boundary");
        out.push(c);
        i += 1 + c.len_utf8();
    }
    std::borrow::Cow::Owned(out)
}

impl Operator for RxOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        Some(self.requirements.widths())
    }

    fn execute(&self, value: &str) -> OperatorResult {
        // The request's bytes: a byte that was not UTF-8 as itself
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        if self.requirements.rule_out(haystack) {
            return OperatorResult::no_match();
        }

        let Some(regex) = self.get_regex() else {
            return OperatorResult::no_match();
        };
        let regex = regex.for_haystack(haystack);

        if regex.captures_len() == 1 {
            // The matched bytes back as text, as below
            return regex
                .find(haystack)
                .map_or_else(OperatorResult::no_match, |hit| {
                    OperatorResult::matched(crate::bytes::text(hit.as_bytes()))
                });
        }

        // Most values do not match. `is_match` answers that without building
        // capture slots, which `captures` allocates before it searches.
        if !regex.is_match(haystack) {
            return OperatorResult::no_match();
        }

        if let Some(captures) = regex.captures(haystack) {
            // Matched bytes back as text: a part of a character, or a byte
            // that is not UTF-8, as its stand-in (crate::bytes)
            let text = |m: regex::bytes::Match<'_>| crate::bytes::text(m.as_bytes());
            let matched_value = captures.get(0).map(text);
            let capture_groups: Vec<String> = captures
                .iter()
                .skip(1) // Skip the full match
                // A group that did not take part stays in its slot (empty), so
                // TX:2 is always the second group.
                .map(|c| c.map(text).unwrap_or_default())
                .collect();

            OperatorResult {
                matched: true,
                captures: capture_groups,
                matched_value,
            }
        } else {
            OperatorResult::no_match()
        }
    }

    fn execute_for_rule(&self, value: &str, negated: bool) -> OperatorResult {
        if !negated {
            return self.execute(value);
        }
        let haystack = crate::bytes::request_bytes(value);
        let haystack = &*haystack;
        OperatorResult {
            matched: !self.requirements.rule_out(haystack)
                && self
                    .get_regex()
                    .is_some_and(|regex| regex.for_haystack(haystack).is_match(haystack)),
            ..OperatorResult::default()
        }
    }

    fn name(&self) -> &'static str {
        "rx"
    }

    fn supports_capture(&self) -> bool {
        true
    }
}

/// Phrase match operator (@pm).
pub struct PmOperator {
    automaton: AhoCorasick,
    patterns: Vec<String>,
}

impl PmOperator {
    /// Create a new phrase match operator from space-separated patterns.
    pub fn new(patterns_str: &str) -> Result<Self> {
        let patterns: Vec<String> = patterns_str
            .split_whitespace()
            .map(|s| s.to_string())
            .collect();

        if patterns.is_empty() {
            return Err(Error::PatternSet {
                message: "empty pattern list".to_string(),
            });
        }

        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .map_err(|e| Error::PatternSet {
                message: e.to_string(),
            })?;

        Ok(Self {
            automaton,
            patterns,
        })
    }

    /// Create a phrase match operator from a file.
    pub fn from_file(path: &str) -> Result<Self> {
        // Try the path as-is first, then common CRS locations
        let possible_paths = [
            path.to_string(),
            format!("test-rules/crs/rules/{}", path),
            format!("rules/{}", path),
        ];

        let mut content = None;
        let mut last_error = None;

        for p in &possible_paths {
            match std::fs::read_to_string(p) {
                Ok(c) => {
                    content = Some(c);
                    break;
                }
                Err(e) => {
                    last_error = Some(e);
                }
            }
        }

        let content = content.ok_or_else(|| Error::RuleFileLoad {
            path: path.into(),
            source: last_error.unwrap(),
        })?;

        let patterns: Vec<String> = content
            .lines()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .map(|s| s.to_string())
            .collect();

        // A file without a phrase loads, as in ModSecurity v3
        // (operators/pm_from_file.cc), and its list matches nothing.
        let automaton = AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build(&patterns)
            .map_err(|e| Error::PatternSet {
                message: e.to_string(),
            })?;

        Ok(Self {
            automaton,
            patterns,
        })
    }

    /// Whether the operator holds no phrase, as a phrase file may.
    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }
}

impl Operator for PmOperator {
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        // Matching folds ASCII case. It preserves length and membership in
        // both alphabets, including for phrases read from a file.
        let mut token = usize::MAX;
        let mut dotted = usize::MAX;
        let mut alphanumeric = usize::MAX;
        for phrase in &self.patterns {
            if phrase.bytes().all(super::is_token) {
                token = token.min(phrase.len());
                if phrase.bytes().all(super::is_dotted) {
                    dotted = dotted.min(phrase.len());
                }
                if phrase.bytes().all(|b| b.is_ascii_alphanumeric()) {
                    alphanumeric = alphanumeric.min(phrase.len());
                }
            }
        }
        Some((token, dotted, alphanumeric))
    }

    fn execute(&self, value: &str) -> OperatorResult {
        if let Some(mat) = self.automaton.find(value) {
            let matched = &self.patterns[mat.pattern().as_usize()];
            OperatorResult::matched(matched.clone())
        } else {
            OperatorResult::no_match()
        }
    }

    fn name(&self) -> &'static str {
        "pm"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rx_simple() {
        let op = RxOperator::new("^admin").unwrap();
        assert!(op.execute("admin").matched);
        assert!(!op.execute("user").matched);
    }

    #[test]
    fn test_rx_captures() {
        let op = RxOperator::new(r"user=(\w+)").unwrap();
        let result = op.execute("user=john");
        assert!(result.matched);
        assert_eq!(result.captures, vec!["john"]);
    }

    #[test]
    fn rules_with_the_same_pattern_share_one_regex() {
        let start = std::sync::Barrier::new(8);
        let load = || {
            let op = RxOperator::new(r"^shared_(\d+)$").unwrap();
            start.wait();
            assert_eq!(op.execute("shared_42").captures, ["42"]);
            op
        };
        let operators: Vec<_> = std::thread::scope(|scope| {
            let threads: Vec<_> = (0..8).map(|_| scope.spawn(load)).collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let regex = operators[0].get_regex().unwrap();
        for op in &operators {
            assert!(std::ptr::eq(op.get_regex().unwrap(), regex));
        }
    }

    #[test]
    fn a_regex_goes_with_the_last_rule_that_has_it() {
        let known = || SharedRegex::map().contains_key("^short_lived$");
        let first = RxOperator::new("^short_lived$").unwrap();
        let regex = Arc::downgrade(&first.regex);
        let second = RxOperator::new("^short_lived$").unwrap();
        drop(first);
        assert!(known() && regex.upgrade().is_some());
        drop(second);
        assert!(!known() && regex.upgrade().is_none());
    }

    #[test]
    fn each_rule_reports_a_pattern_that_cannot_be_built_once() {
        use tracing_subscriber::layer::{Context, Layer, SubscriberExt};
        struct Errors(Arc<Mutex<usize>>);
        impl<S: tracing::Subscriber> Layer<S> for Errors {
            fn on_event(&self, _: &tracing::Event<'_>, _: Context<'_, S>) {
                *self.0.lock().unwrap() += 1;
            }
        }
        let errors = Arc::new(Mutex::new(0));
        let subscriber = tracing_subscriber::registry().with(Errors(errors.clone()));
        tracing::subscriber::with_default(subscriber, || {
            // Valid, but larger than the `regex` crate builds
            let rules = [(); 2].map(|()| RxOperator::new(r"\w{0,100000}").unwrap());
            for op in rules.iter().chain(&rules) {
                assert!(!op.execute("value").matched);
            }
        });
        assert_eq!(*errors.lock().unwrap(), 2);
    }

    #[test]
    fn phrase_file_widths_use_only_entries_in_each_alphabet() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "x y\nab.cd\nlongword\nÉ\n").unwrap();
        let op = PmOperator::from_file(file.path().to_str().unwrap()).unwrap();
        assert_eq!(op.minimum_match_widths(), Some((5, 5, 8)));
        assert!(op.execute("AB.CD").matched);
        assert!(op.execute("x y").matched);
        assert!(op.execute("É").matched);
    }

    #[test]
    fn a_phrase_file_without_phrases_matches_nothing() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "# no phrase yet\n\n").unwrap();
        let op = PmOperator::from_file(file.path().to_str().unwrap()).unwrap();
        assert!(!op.execute("").matched);
        assert!(!op.execute("# no phrase yet").matched);
        assert_eq!(
            op.minimum_match_widths(),
            Some((usize::MAX, usize::MAX, usize::MAX))
        );
    }

    #[test]
    fn test_pm_simple() {
        let op = PmOperator::new("admin root user").unwrap();
        assert!(op.execute("the admin user").matched);
        assert!(!op.execute("guest").matched);
    }

    #[test]
    fn test_pm_case_insensitive() {
        let op = PmOperator::new("ADMIN").unwrap();
        assert!(op.execute("admin").matched);
        assert!(op.execute("Admin").matched);
    }

    fn rx(pattern: &str, value: &str) -> bool {
        RxOperator::new(pattern).unwrap().execute(value).matched
    }

    /// PCRE without UTF and with DOTALL, as ModSecurity compiles `@rx`.
    #[test]
    fn patterns_match_bytes_as_pcre_does() {
        // CRS 942430's alternatives spell the UTF-8 of ´ and ’
        let p = r"(?:\x{c2}\x{b4}|\x{e2}\x80[\x98\x99])";
        assert!(rx(p, "it\u{2019}s"));
        assert!(rx(p, "\u{b4}"));
        assert!(
            !rx(p, "\u{e2}\u{80}\u{99}"),
            "a braced escape is a byte, not U+00E2"
        );
        assert!(rx(r"^\xe2\x80\x99$", "\u{2019}"));
        assert!(rx("a.b", "a\nb"), "DOTALL");
        assert!(!rx(r"^\w+$", "caf\u{e9}"), "\\w is ASCII");
        assert!(!rx("(?i)^k$", "\u{212a}"), "case folding is ASCII");
        assert!(rx("(?i)^select$", "SeLeCt"));
        assert!(rx("^.{3}$", "\u{2019}"), ". is one byte");
        // A byte the decoders kept as a stand-in is matched as itself
        assert!(rx(r"\xc0\xaf", &crate::bytes::text(b"..\xc0\xaf..")));
        // Patterns only Unicode mode can write still work
        assert!(rx(r"\p{Greek}", "\u{3b1}"));
        assert!(rx("[\u{e9}]", "caf\u{e9}"));
    }

    #[test]
    fn braced_byte_escapes_are_rewritten_outside_escaped_backslashes() {
        assert_eq!(byte_escapes(r"\x{e2}\x{9}"), r"\xe2\x09");
        assert_eq!(byte_escapes(r"\\x{e2}"), r"\\x{e2}");
        assert_eq!(byte_escapes(r"\x{2019}"), r"\x{2019}");
        assert_eq!(byte_escapes("caf\u{e9}\\x{41}"), "caf\u{e9}\\x41");
    }

    #[test]
    fn captures_come_back_as_text() {
        let r = RxOperator::new(r"(\xe2\x80\x99)(x)?")
            .unwrap()
            .execute("a\u{2019}");
        assert_eq!(r.captures, ["\u{2019}", ""]);
        assert_eq!(r.matched_value.as_deref(), Some("\u{2019}"));
    }

    #[test]
    fn a_pattern_without_groups_and_a_negated_rule_match_the_same_bytes() {
        let value = crate::bytes::text(b"a\xff\nb");
        let matched = Some(crate::bytes::text(b"\xff\n"));
        let op = RxOperator::new(r"\xff.").unwrap();
        let r = op.execute(&value);
        assert!(r.captures.is_empty());
        assert_eq!(r.matched_value, matched);
        assert_eq!(op.execute_for_rule(&value, false).matched_value, matched);
        let r = op.execute_for_rule(&value, true);
        assert!(r.matched && r.matched_value.is_none() && r.captures.is_empty());
        assert!(!op.execute_for_rule("a\u{ff}b", true).matched);
    }
}
