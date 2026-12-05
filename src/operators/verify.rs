//! Data verification operators (@verifyCC).
//!
//! Each takes a regular expression that finds candidates in the value, and
//! matches with the first candidate that passes its check, as ModSecurity v3
//! does. The candidate is the match, and with `capture` it is `TX:0`.

use super::pattern::compile_multi_line;
use super::traits::{Operator, OperatorResult};
use crate::error::Result;
use crate::line_regex::LineRegex;

/// Credit card number operator (`@verifyCC`), after `VerifyCC` in v3's
/// operators/verify_cc.cc.
pub struct VerifyCcOperator {
    regex: LineRegex,
}

impl VerifyCcOperator {
    /// Create the operator, compiling the pattern that finds candidates.
    pub fn new(pattern: &str) -> Result<Self> {
        Ok(Self {
            regex: compile_multi_line(pattern)?,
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
}
