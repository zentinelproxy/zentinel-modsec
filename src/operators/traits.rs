//! Operator trait definition.

use crate::error::Result;

/// Result of operator execution.
#[derive(Debug, Clone, Default)]
pub struct OperatorResult {
    /// Whether the operator matched.
    pub matched: bool,
    /// Captured groups from regex.
    pub captures: Vec<String>,
    /// The matched value.
    pub matched_value: Option<String>,
}

impl OperatorResult {
    /// Create a result indicating no match.
    pub fn no_match() -> Self {
        Self {
            matched: false,
            captures: Vec::new(),
            matched_value: None,
        }
    }

    /// Create a result indicating a match.
    pub fn matched(value: String) -> Self {
        Self {
            matched: true,
            captures: Vec::new(),
            matched_value: Some(value),
        }
    }

    /// Create a result with captures.
    pub fn matched_with_captures(value: String, captures: Vec<String>) -> Self {
        Self {
            matched: true,
            captures,
            matched_value: Some(value),
        }
    }
}

/// Trait for all operators.
pub trait Operator: Send + Sync {
    /// Execute the operator against a value.
    fn execute(&self, value: &str) -> OperatorResult;

    /// Execute within a rule. A positive result in a negated rule is
    /// discarded, so operators can omit its match text and capture groups.
    fn execute_for_rule(&self, value: &str, _negated: bool) -> OperatorResult {
        self.execute(value)
    }

    /// Do now what the operator otherwise does at the first value it runs on:
    /// `@rx` compiles its pattern. The error is the one that keeps the
    /// operator from ever matching.
    fn compile(&self) -> Result<()> {
        Ok(())
    }

    /// Lower bounds on match length for three ASCII alphabets. The first allows
    /// letters, digits and `-./:_`, the second adds only dots to letters and digits,
    /// and the third allows only letters and digits.
    /// `usize::MAX` denotes an impossible match within that alphabet.
    fn minimum_match_widths(&self) -> Option<(usize, usize, usize)> {
        None
    }

    /// Get the operator name.
    fn name(&self) -> &'static str;

    /// Whether this operator supports capture groups.
    fn supports_capture(&self) -> bool {
        false
    }
}
