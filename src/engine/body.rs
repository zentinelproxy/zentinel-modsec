//! Body policy and bounded acquisition. Matches libmodsecurity's
//! `Transaction::appendRequestBody` and `appendResponseBody` in
//! `src/transaction.cc`: the boundary is strictly greater than the limit,
//! zero means unbounded, and Reject discards the overflowing chunk.

pub use crate::parser::{BodyLimitAction, XmlArgsMode};

/// The configured request and response inspection policy.
#[derive(Debug, Clone)]
pub struct BodyConfig {
    /// Whether request bodies are inspected (unless overridden by ctl).
    pub request_access: bool,
    /// Maximum request body bytes, or zero for no configured limit.
    pub request_limit: usize,
    /// Action on overflow. When unspecified, discard the overflowing chunk
    /// without a limit-generated intervention, as libmodsecurity does.
    pub request_limit_action: Option<BodyLimitAction>,
    /// Whether response bodies are inspected.
    pub response_access: bool,
    /// Maximum response body bytes, or zero for no configured limit.
    pub response_limit: usize,
    /// Response action on overflow; None has the same meaning as for requests.
    pub response_limit_action: Option<BodyLimitAction>,
    /// Media types to inspect. An empty list imposes no media-type filter.
    pub response_mime_types: Vec<String>,
    /// `SecParseXmlIntoArgs`, unless overridden by ctl.
    pub xml_args: XmlArgsMode,
}

impl Default for BodyConfig {
    fn default() -> Self {
        Self {
            request_access: true,
            request_limit: 0,
            request_limit_action: None,
            response_access: true,
            response_limit: 0,
            response_limit_action: None,
            response_mime_types: Vec::new(),
            xml_args: XmlArgsMode::Off,
        }
    }
}
