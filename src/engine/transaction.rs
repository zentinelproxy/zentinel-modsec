//! Transaction processing for ModSecurity.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Instant;

mod initial;
mod record;

pub(super) use initial::InitialState;
use record::{MatchDataLog, MessageRecord, Records, RuleAt};

use super::chain::ChainState;
use super::control::{CtlDirective, TransactionControls};
use super::intervention::{Intervention, RuleMessage};
use super::operand_macro::{self, OperandMacro};
use super::phase::Phase;
use super::plan::{RulePlan, TargetPlan, Widths};
use super::ruleset::{CompiledRule, CompiledRuleset, RuleEngineMode};
use super::scoring::ANOMALY_SCORE;
use crate::actions::{
    named_status, DisruptiveOutcome, FlowOutcome, SetVarOp as RuleSetVar, SetVarOperation,
};
use crate::error::Result;
use crate::operators::{compile_operator, Operator};
use crate::parser::{
    Action, ControlAction, DataAction, DisruptiveAction, OperatorSpec, VariableSpec,
};
use crate::variables::{
    since_epoch, Collection, MutableCollection, RequestData, ResolvedName, ResponseData,
    TxCollection, VariableResolver, CAPTURE_KEYS,
};

/// Whether a lowercased Content-Type denotes a JSON body.
///
/// Covers the `+json` structured suffix (RFC 6839) as well as `application/json`,
/// so `application/vnd.api+json`, `application/problem+json` and friends are
/// inspected rather than silently falling through to the urlencoded parser.
fn is_json_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/json" || media_type == "text/json" || media_type.ends_with("+json")
}

/// Whether a lowercased Content-Type denotes an XML body.
///
/// Covers the `+xml` structured suffix (RFC 6839), so SOAP
/// (`application/soap+xml`), Atom and friends are inspected rather than
/// falling through to a parser that finds nothing in them.
fn is_xml_content_type(ct_lower: &str) -> bool {
    let media_type = ct_lower.split(';').next().unwrap_or("").trim();
    media_type == "application/xml" || media_type == "text/xml" || media_type.ends_with("+xml")
}

/// The body processor a lowercased Content-Type announces before the body is
/// read, which is what `REQBODY_PROCESSOR` holds in phase 1.
///
/// Only the two v3 sets when the header is added (`Transaction::addRequestHeader`,
/// `src/transaction.cc`). JSON and XML are left out as they are there: v3
/// selects them by `ctl:requestBodyProcessor`, and CRS 901340 and the rules
/// after it read an empty variable as "none selected yet".
fn announced_body_processor(ct_lower: &str) -> Option<&'static str> {
    if ct_lower.starts_with("multipart/form-data") {
        Some("MULTIPART")
    } else if ct_lower.starts_with("application/x-www-form-urlencoded") {
        Some("URLENCODED")
    } else {
        None
    }
}

/// A ModSecurity transaction for processing a single request.
pub struct Transaction {
    /// Compiled ruleset reference.
    ruleset: Arc<CompiledRuleset>,
    /// Request data.
    request: RequestData,
    /// Response data.
    response: ResponseData,
    /// TX collection (mutable variables).
    tx: TxCollection,
    /// Current phase.
    phase: Phase,
    /// Intervention (if any).
    intervention: Option<Intervention>,
    /// Default block status.
    default_status: u16,
    /// The rules that matched, published as their ids.
    matched_rules: Records<RuleAt>,
    /// What an `allow` that matched leaves unevaluated, until a phase it
    /// does not cover begins.
    allow: Option<AllowType>,
    /// Matched variables for current rule evaluation.
    matched_vars: Vec<(String, String)>,
    /// The messages of the rules that matched (`RuleMessage`).
    messages: Records<MessageRecord>,
    /// Regex captures from last match.
    captures: Vec<String>,
    /// Per-transaction `ctl:` overrides.
    controls: TransactionControls,
    /// Every variable that caused a rule to match, in order.
    ///
    /// Separate from `matched_vars`, which ModSecurity scopes to the current
    /// rule so that `MATCHED_VARS` reads correctly. This accumulates for the
    /// whole transaction, because audit logging wants to answer "what did
    /// rule 942100 actually see" after the fact.
    matched_data: MatchDataLog,
    /// What each `setvar` that ran did, in order. See [`SetVarEffect`].
    setvar_effects: Vec<SetVarEffect>,
    /// Whether `setvar_effects` is filled. Off by default.
    record_setvar_effects: bool,
    /// Whether no phase has run yet and the embedding application has not
    /// asked for `TX` to write to. Only then is the transaction in the state
    /// the ruleset's [`InitialState`] was prepared from.
    untouched: bool,
    /// The widths of the request's collections as the current phase found them.
    widths: Widths,
}

/// The variable a rule matched on.
#[derive(Debug, Clone)]
struct MatchedVariable {
    name: String,
    value: String,
    portion: Option<String>,
}

/// The name of a value a rule tests, rendered only when the value matches.
enum TargetName<'a> {
    /// A resolved variable value.
    Value(ResolvedName<'a>),
    /// The count of a `&VARIABLE` target.
    Count(&'a VariableSpec),
}

impl TargetName<'_> {
    fn rendered(&self) -> String {
        match self {
            Self::Value(name) => name.rendered(),
            Self::Count(spec) => spec.counted_name(),
        }
    }
}

/// One variable value a rule's operator matched.
struct RuleMatch {
    captures: Vec<String>,
    matched_variable: Option<MatchedVariable>,
}

/// Where the record of the rule that matched last is while its variable and
/// value are still only in `matched_vars`: the last entry of the transaction's
/// records, or of those held for a chain that has not completed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OpenRecord {
    Recorded,
    Held,
}

/// The scope of an `allow`, as ModSecurity v3 names it
/// (`actions::disruptive::AllowType`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AllowType {
    /// `allow`: every phase but logging.
    FromNowOn,
    /// `allow:request`: the request phases.
    Request,
    /// `allow:phase`: the rest of the phase it matched in.
    Phase,
}

impl AllowType {
    /// The scope of the allow among a rule's actions: its last disruptive
    /// action, which is the one that runs.
    fn of(actions: &[Action]) -> Self {
        let last = actions.iter().rev().find_map(|action| match action {
            Action::Disruptive(disruptive) => Some(disruptive),
            _ => None,
        });
        match last {
            Some(DisruptiveAction::AllowRequest) => Self::Request,
            Some(DisruptiveAction::AllowPhase) => Self::Phase,
            _ => Self::FromNowOn,
        }
    }

    /// Whether the allow leaves `phase` unevaluated when the phase begins.
    fn covers(self, phase: Phase) -> bool {
        match self {
            Self::FromNowOn => phase != Phase::Logging,
            Self::Request => phase <= Phase::RequestBody,
            Self::Phase => false,
        }
    }
}

/// What a rule matched on.
///
/// `matched_rules()` gives rule IDs, which says a rule fired but not why.
/// Without the variable and value there is no way to tell a true positive
/// from a false one, or to write a useful audit log entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MatchedData {
    /// ID of the rule that matched, if it has one.
    pub rule_id: Option<String>,
    /// Name of the variable that matched, e.g. `ARGS:json.q`.
    pub variable: String,
    /// The variable's value, after transformations were applied.
    ///
    /// This is what `MATCHED_VAR` resolves to -- the whole value, not the
    /// portion the operator hit.
    pub value: String,
    /// The portion of the value the operator matched, when it reports one.
    ///
    /// `@contains evil` against `something-evil-here` gives `evil` here and
    /// the full string in `value`. Operators that match the whole value, or
    /// do not report a portion, leave this `None`.
    pub matched_portion: Option<String>,
}

/// What a `setvar` did to a collection.
///
/// The values are the ones that were applied: any `%{...}` macro in the rule
/// has been expanded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetVarChange {
    /// `setvar:tx.name=value`
    Set(String),
    /// `setvar:tx.name=+n`
    Increment(i64),
    /// `setvar:tx.name=-n`
    Decrement(i64),
    /// `setvar:!tx.name`
    Delete,
}

/// One `setvar` that ran, with the rule it belongs to.
///
/// The engine records these without interpreting them: it does not know which
/// variables a ruleset uses for scoring. A caller that wants "the rules that
/// raised the anomaly score" filters on `key` and `op` itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetVarEffect {
    /// ID of the rule, or for a chain link without an id of its own, of the
    /// chain's starter.
    pub rule_id: String,
    /// Collection named by the rule, lowercased: `"tx"`.
    pub collection: String,
    /// Variable name as written in the rule, e.g. `inbound_anomaly_score_pl1`.
    pub key: String,
    /// The operation, with macros already expanded.
    pub op: SetVarChange,
}

impl Transaction {
    /// The audit mode selected by the last `ctl:auditEngine` action, if any.
    /// The embedding application is responsible for writing the audit log.
    pub fn audit_engine_override(&self) -> Option<super::control::AuditEngineMode> {
        self.controls.audit_engine()
    }

    /// Apply this transaction's `ctl:auditLogParts` actions to the writer's
    /// configured parts. No files are opened and no log is emitted by the engine.
    pub fn audit_log_parts(&self, base: &str) -> String {
        self.controls.audit_log_parts(base)
    }

    /// Create a new transaction.
    pub fn new(ruleset: Arc<CompiledRuleset>, default_status: u16) -> Self {
        let mut request = RequestData::new();
        request.started = Some(Instant::now());
        request.unique_id = generate_unique_id(since_epoch());
        Self {
            ruleset,
            request,
            response: ResponseData::new(),
            tx: TxCollection::new(),
            phase: Phase::RequestHeaders,
            intervention: None,
            default_status,
            matched_rules: Records::default(),
            allow: None,
            matched_vars: Vec::new(),
            messages: Records::default(),
            captures: Vec::new(),
            controls: TransactionControls::default(),
            matched_data: MatchDataLog::default(),
            setvar_effects: Vec::new(),
            record_setvar_effects: false,
            untouched: true,
            widths: Widths::default(),
        }
    }

    /// The identifier of this transaction, backing `UNIQUE_ID`.
    ///
    /// Generated when the transaction is created; see
    /// [`set_unique_id`](Self::set_unique_id) to use the embedding
    /// application's own request ID instead.
    pub fn unique_id(&self) -> &str {
        &self.request.unique_id
    }

    /// Replace the generated `UNIQUE_ID` with the caller's own request ID,
    /// so that rule logs and the application's logs share one identifier.
    ///
    /// Call it before processing the request: rules already evaluated have
    /// seen the previous value. An empty `id` is ignored.
    ///
    /// # Security
    ///
    /// The ID must not be under the client's control: do not pass a request
    /// header such as `X-Request-ID` taken as received. CRS derives its
    /// sampling decision from `UNIQUE_ID` (rule 901410), so with
    /// `tx.sampling_percentage` below 100 a client that chooses the ID can
    /// pick values that fall outside the sample and skip the CRS entirely.
    /// Use an ID the application or proxy generated itself, and that differs
    /// between requests.
    pub fn set_unique_id(&mut self, id: &str) {
        if !id.is_empty() {
            self.request.unique_id = id.to_string();
        }
    }

    /// Set the client address, backing `REMOTE_ADDR` and `REMOTE_PORT`.
    ///
    /// Without this there is no way for a caller to populate them, so every
    /// IP-based rule -- `@ipMatch`, CRS IP reputation, allow and deny lists --
    /// evaluated against an empty string and never matched.
    pub fn set_client_addr(&mut self, ip: &str, port: u16) {
        self.request.client_ip = ip.to_string();
        self.request.client_port = port;
    }

    /// Set the local address, backing `SERVER_ADDR` and `SERVER_PORT`.
    pub fn set_server_addr(&mut self, ip: &str, port: u16) {
        self.request.server_addr = ip.to_string();
        self.request.server_port = port;
    }

    /// Set the server name, backing `SERVER_NAME`.
    pub fn set_server_name(&mut self, name: &str) {
        self.request.server_name = name.to_string();
    }

    /// Every variable that caused a rule to match, in order.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules): that says which
    /// rules fired, this says what they saw.
    pub fn matched_data(&self) -> &[MatchedData] {
        self.matched_data.as_slice(&self.ruleset)
    }

    /// Record what every `setvar` does, for [`setvar_effects`](Self::setvar_effects).
    ///
    /// Off by default: a rule that matches many values runs its `setvar` for
    /// each, so a request with hundreds of arguments records thousands of
    /// entries (about 250 KB with stock CRS at paranoia 1 for 200 arguments
    /// that each trip several rules). Call this before processing the request.
    pub fn set_record_setvar_effects(&mut self, enabled: bool) {
        self.record_setvar_effects = enabled;
    }

    /// Every `setvar` that ran in this transaction, in order of execution.
    ///
    /// Empty unless [`set_record_setvar_effects`](Self::set_record_setvar_effects)
    /// was enabled first. A rule over several values (`ARGS`, request headers)
    /// runs its `setvar` once per matching value, as libmodsecurity does, and
    /// each run is an entry.
    ///
    /// A `setvar` on a chain link runs when that link matches, so a chain that
    /// fails later still leaves the effects of its earlier links here; they are
    /// attributed to the chain's starter. A `setvar` of a rule with no id is
    /// not listed.
    ///
    /// Pairs with [`matched_rules`](Self::matched_rules) and
    /// [`matched_data`](Self::matched_data): those say which rules fired and
    /// what they saw, this says what they did to TX.
    pub fn setvar_effects(&self) -> &[SetVarEffect] {
        &self.setvar_effects
    }

    /// Process the request URI.
    ///
    /// `protocol` is recorded as `REQUEST_PROTOCOL` as given, so pass it as
    /// v3 records it, `HTTP/1.1`. v3's `processURI` takes the bare version a
    /// connector reads (`1.1`) and prefixes `HTTP/` itself
    /// (`Transaction::processURI`, `src/transaction.cc`); CRS 920430 checks
    /// the result against `tx.allowed_http_versions`.
    pub fn process_uri(&mut self, uri: &str, method: &str, protocol: &str) -> Result<()> {
        self.request.set_uri(uri);
        self.request.set_method(method);
        self.request.set_protocol(protocol);
        Ok(())
    }

    /// Process the request line supplied as HTTP bytes, as v3's
    /// `processURI(const char *uri, const char *method, const char *http_version)`,
    /// except that `protocol` already carries `HTTP/`, as for
    /// [`process_uri`](Self::process_uri).
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters, as
    /// with [`add_request_header_bytes`](Self::add_request_header_bytes).
    pub fn process_uri_bytes(&mut self, uri: &[u8], method: &[u8], protocol: &[u8]) -> Result<()> {
        self.process_uri(
            &crate::bytes::text_cow(uri),
            &crate::bytes::text_cow(method),
            &crate::bytes::text_cow(protocol),
        )
    }

    /// Add a request header.
    pub fn add_request_header(&mut self, name: &str, value: &str) -> Result<()> {
        self.request.add_header(name, value);
        Ok(())
    }

    /// Add a request header supplied as HTTP bytes.
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters. This
    /// has the same matching semantics and limitations as body byte input; it
    /// does not change the engine's internal string-based collections.
    pub fn add_request_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        self.add_request_header(
            &crate::bytes::text_cow(name),
            &crate::bytes::text_cow(value),
        )
    }

    /// Process request headers (Phase 1).
    pub fn process_request_headers(&mut self) -> Result<()> {
        self.phase = Phase::RequestHeaders;
        // From the Content-Type `process_request_body` goes by, so that phase 1
        // rules see the processor the body will get.
        let (_, ct_lower) = self.content_type();
        if let Some(processor) = announced_body_processor(&ct_lower) {
            self.request.body_processor = processor.to_string();
        }
        self.run_phase(Phase::RequestHeaders)?;
        Ok(())
    }

    /// The Content-Type that selects the body processor: the first one sent, as
    /// sent, and lowercased without leading whitespace (empty when absent).
    fn content_type(&self) -> (Option<String>, String) {
        let content_type = self
            .request
            .headers
            .get("content-type")
            .and_then(|v| v.first().map(|s| s.to_string()));
        let ct_lower = content_type
            .as_deref()
            .map(|ct| ct.trim_start().to_ascii_lowercase())
            .unwrap_or_default();
        (content_type, ct_lower)
    }

    /// Append data to request body.
    pub fn append_request_body(&mut self, data: &[u8]) -> Result<()> {
        self.append_limited_body(data, true);
        Ok(())
    }

    /// Process request body (Phase 2).
    pub fn process_request_body(&mut self) -> Result<()> {
        self.phase = Phase::RequestBody;

        let (content_type, ct_lower) = self.content_type();

        // ctl:requestBodyAccess=Off, typically set in phase 1, suppresses body
        // parsing entirely. Phase 2 rules still run; they just find no ARGS_POST
        // or FILES, which is what disabling body access means.
        if !self
            .controls
            .request_body_access_with_default(self.ruleset.body_config().request_access)
        {
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        // ctl:requestBodyProcessor overrides Content-Type sniffing. CRS relies
        // on this to force a processor when the header is absent or lying.
        if let Some(forced) = self.controls.request_body_processor() {
            match forced {
                "MULTIPART" => self.process_multipart_body(content_type.as_deref()),
                "URLENCODED" => {
                    self.request.parse_form_body();
                    self.request.body_processor = "URLENCODED".to_string();
                }
                "JSON" => self.process_json_body(),
                "XML" => self.process_xml_body(),
                // CtlDirective::parse admits no other value.
                other => debug_assert!(false, "unsupported forced body processor: {other}"),
            }
            self.run_phase(Phase::RequestBody)?;
            return Ok(());
        }

        if ct_lower.starts_with("multipart/form-data") {
            // Multipart body processor: populates ARGS_POST, FILES,
            // MULTIPART_PART_HEADERS and the MULTIPART_* flags. Never fall
            // back to the urlencoded parser for multipart payloads — that
            // would produce bogus ARGS.
            self.process_multipart_body(content_type.as_deref());
        } else if is_xml_content_type(&ct_lower) {
            self.process_xml_body();
        } else if is_json_content_type(&ct_lower) {
            // JSON bodies previously fell through to the urlencoded parser,
            // which extracts nothing usable from them -- so ARGS was empty and
            // rules like CRS 942100 (`SecRule ARGS "@detectSQLi"`) had nothing
            // to inspect. An injection payload was blocked in a form body and
            // passed unexamined in a JSON body.
            self.process_json_body();
        } else {
            self.request.parse_form_body();
            if ct_lower.starts_with("application/x-www-form-urlencoded") {
                self.request.body_processor = "URLENCODED".to_string();
            }
        }

        self.run_phase(Phase::RequestBody)?;
        Ok(())
    }

    /// Run the multipart body processor, recording any failure.
    ///
    /// As with JSON and XML, a failure is not fatal: phase 2 still runs so
    /// rules testing `REQBODY_ERROR` or `MULTIPART_STRICT_ERROR` can act on
    /// it. Not a warning: the client chooses the body, per request.
    fn process_multipart_body(&mut self, content_type: Option<&str>) {
        if !self
            .request
            .parse_multipart_body(content_type.unwrap_or_default())
        {
            tracing::debug!(
                error = ?self.request.body_error,
                "multipart body could not be processed; REQBODY_ERROR is set"
            );
        }
    }

    /// Run the XML body processor, recording any failure.
    ///
    /// As with JSON, a failure is not fatal: phase 2 still runs so a rule
    /// testing `REQBODY_ERROR` can act on it.
    fn process_xml_body(&mut self) {
        let mode = self
            .controls
            .xml_args_with_default(self.ruleset.body_config().xml_args);
        if let Err(e) = self.request.parse_xml_body(mode) {
            tracing::debug!(
                error = %e,
                "request body could not be processed as XML; REQBODY_ERROR is set"
            );
        }
    }

    /// Run the JSON body processor, recording any failure.
    ///
    /// A failure is deliberately not fatal: the request still goes through
    /// phase 2 so that rules testing `REQBODY_ERROR` can act on it, which is
    /// how CRS rule 200002 blocks bodies it could not parse. Dropping the
    /// request here instead would take that decision away from the ruleset.
    fn process_json_body(&mut self) {
        if let Err(e) = self.request.parse_json_body() {
            tracing::debug!(
                error = %e,
                "request body could not be processed as JSON; REQBODY_ERROR is set"
            );
        }
    }

    /// Set the response's status code and protocol (`RESPONSE_STATUS`,
    /// `RESPONSE_PROTOCOL`), before `process_response_headers`.
    pub fn set_response_status(&mut self, status: u16, protocol: &str) {
        self.response.set_status(status);
        self.response.set_protocol(protocol);
    }

    /// Add a response header.
    pub fn add_response_header(&mut self, name: &str, value: &str) -> Result<()> {
        self.response.add_header(name, value);
        Ok(())
    }

    /// Add a response header supplied as HTTP bytes.
    ///
    /// Invalid UTF-8 is retained with the engine's existing byte representation,
    /// so byte-aware operators inspect it without replacement characters. This
    /// has the same matching semantics and limitations as body byte input; it
    /// does not change the engine's internal string-based collections.
    pub fn add_response_header_bytes(&mut self, name: &[u8], value: &[u8]) -> Result<()> {
        self.add_response_header(
            &crate::bytes::text_cow(name),
            &crate::bytes::text_cow(value),
        )
    }

    /// Process response headers (Phase 3).
    pub fn process_response_headers(&mut self) -> Result<()> {
        self.phase = Phase::ResponseHeaders;
        self.run_phase(Phase::ResponseHeaders)?;
        Ok(())
    }

    /// Append data to response body.
    pub fn append_response_body(&mut self, data: &[u8]) -> Result<()> {
        self.append_limited_body(data, false);
        Ok(())
    }

    fn append_limited_body(&mut self, data: &[u8], request: bool) {
        use super::body::BodyLimitAction;
        let config = self.ruleset.body_config();
        let (body, flag, limit, action, phase) = if request {
            if !self
                .controls
                .request_body_access_with_default(config.request_access)
            {
                return;
            }
            (
                &mut self.request.body,
                &mut self.request.inbound_data_error,
                config.request_limit,
                config.request_limit_action,
                Phase::RequestBody,
            )
        } else {
            let media = self
                .response
                .content_type
                .split(';')
                .next()
                .unwrap_or("")
                .trim();
            if !config.response_access
                || (!config.response_mime_types.is_empty()
                    && !config
                        .response_mime_types
                        .iter()
                        .any(|t| t.eq_ignore_ascii_case(media)))
            {
                return;
            }
            (
                &mut self.response.body,
                &mut self.response.outbound_data_error,
                config.response_limit,
                config.response_limit_action,
                Phase::ResponseBody,
            )
        };
        let remaining = if limit == 0 {
            usize::MAX
        } else {
            limit.saturating_sub(body.len())
        };
        if data.len() > remaining {
            *flag = true;
            if action == Some(BodyLimitAction::ProcessPartial) {
                body.extend_from_slice(&data[..remaining]);
            } else if action == Some(BodyLimitAction::Reject)
                && self.engine_mode() == RuleEngineMode::On
                && self.intervention.is_none()
            {
                let mut intervention = Intervention::new(403, phase);
                intervention.log = Some(
                    if request {
                        "Request body limit exceeded"
                    } else {
                        "Response body limit exceeded"
                    }
                    .into(),
                );
                self.intervention = Some(intervention);
            }
        } else {
            body.extend_from_slice(data);
        }
    }

    /// Process response body (Phase 4).
    pub fn process_response_body(&mut self) -> Result<()> {
        self.phase = Phase::ResponseBody;
        self.run_phase(Phase::ResponseBody)?;
        Ok(())
    }

    /// Process logging phase (Phase 5).
    pub fn process_logging(&mut self) -> Result<()> {
        self.phase = Phase::Logging;
        self.run_phase(Phase::Logging)?;
        Ok(())
    }

    /// Get current intervention (if any).
    pub fn intervention(&self) -> Option<&Intervention> {
        self.intervention.as_ref()
    }

    /// Check if there's an intervention.
    pub fn has_intervention(&self) -> bool {
        self.intervention.is_some()
    }

    /// The messages of the rules that matched, in order, as ModSecurity logs
    /// them (`RuleMessage::log_line`).
    pub fn messages(&self) -> &[RuleMessage] {
        self.messages.as_slice(&self.ruleset)
    }

    /// Why the request body processor could not process the body
    /// (`REQBODY_ERROR_MSG`), if it could not.
    pub fn request_body_error(&self) -> Option<&str> {
        self.request.body_error.as_deref()
    }

    /// Get matched rule IDs.
    pub fn matched_rules(&self) -> &[String] {
        self.matched_rules.as_slice(&self.ruleset)
    }

    /// Get the anomaly score: the value of `TX:anomaly_score`, or 0 when no
    /// rule has set it.
    pub fn anomaly_score(&self) -> i32 {
        self.tx
            .get(ANOMALY_SCORE)
            .and_then(|values| values.first()?.parse().ok())
            .unwrap_or(0)
    }

    /// Get the TX collection.
    pub fn tx(&self) -> &TxCollection {
        &self.tx
    }

    /// Apply a `ctl:` directive to this transaction, as a matching rule that
    /// carries it does (`ctl:ruleRemoveById`, `ctl:ruleRemoveTargetById`,
    /// `ctl:ruleEngine`, ...; [`CtlDirective::parse`] reads one).
    ///
    /// For an embedding application that keeps the exceptions of a site or a
    /// path in its own configuration: it shares one compiled rule set and
    /// applies them here, instead of compiling a rule set with `ctl:` rules
    /// for each combination. Like a rule's `ctl:`, the directive holds from
    /// the call on, for the phases that have not run yet, and ends with the
    /// transaction. Call it before `process_request_headers` to cover the
    /// whole request.
    pub fn apply_control(&mut self, directive: CtlDirective) {
        self.untouched = false;
        self.apply_directive(directive);
    }

    /// One `ctl:` directive, from a rule or from the application.
    fn apply_directive(&mut self, directive: CtlDirective) {
        // v3 sets the variable with the action, so that later rules of the
        // phase see it (`src/actions/ctl/`).
        if let CtlDirective::RequestBodyProcessor(processor) = &directive {
            self.request.body_processor.clone_from(processor);
        }
        self.controls.apply(directive);
    }

    /// Get mutable TX collection.
    pub fn tx_mut(&mut self) -> &mut TxCollection {
        self.untouched = false;
        &mut self.tx
    }

    /// The engine mode in force for this transaction, as v3's
    /// `Transaction::getRuleEngineState` (`src/transaction.cc`) gives it to an
    /// audit log writer.
    ///
    /// `ctl:ruleEngine` overrides the ruleset's configured mode for the
    /// remainder of the transaction; with no override this is the ruleset's
    /// own mode.
    pub fn engine_mode(&self) -> RuleEngineMode {
        self.controls.engine_mode(self.ruleset.engine_mode())
    }

    /// Run rules for a specific phase.
    fn run_phase(&mut self, phase: Phase) -> Result<()> {
        let mut open_record = None;
        let result = self.run_rules(phase, &mut open_record);
        // The phase is over and its last match stays `MATCHED_VAR` for the
        // next one, so this one record gets a copy.
        if open_record == Some(OpenRecord::Recorded) {
            if let (Some(record), Some((name, value))) = (
                self.matched_data.records_mut().last_mut(),
                self.matched_vars.first(),
            ) {
                record.variable.clone_from(name);
                record.value.clone_from(value);
            }
        }
        result
    }

    /// Run the rules of a phase. `open_record` is set while the last record
    /// still waits for its variable and value (see [`OpenRecord`]).
    fn run_rules(&mut self, phase: Phase, open_record: &mut Option<OpenRecord>) -> Result<()> {
        let untouched = std::mem::take(&mut self.untouched);
        // As in ModSecurity v3 (src/rules_set.cc:131-144): an allow leaves
        // the phases it covers unevaluated, and is over once a phase it does
        // not cover begins.
        if self.allow.is_some_and(|allow| allow.covers(phase)) {
            return Ok(());
        }
        self.allow = None;
        // The logging phase runs for a transaction a rule intervened in: v3
        // clears the intervention when the connector reads it
        // (src/transaction.cc:1386) and evaluates the logging phase
        // regardless (src/transaction.cc:1312). A rule that intervenes there
        // ends the phase and leaves the transaction's answer as it is.
        if self.intervention.is_some() && phase != Phase::Logging {
            return Ok(());
        }

        // ctl:ruleEngine overrides the ruleset's mode for this transaction, so
        // the effective mode has to be re-read rather than captured once: a
        // rule in an earlier phase may have switched it off.
        if self.engine_mode() == RuleEngineMode::Off {
            return Ok(());
        }

        // Keep the immutable ruleset alive independently of mutable transaction state.
        let ruleset = Arc::clone(&self.ruleset);
        let rules = ruleset.rules_for_phase(phase);
        let plans = ruleset.plans_for_phase(phase);
        self.widths = Widths::of(&self.request);

        // The leading rules of phase 1 that read only TX leave the same state
        // behind in every transaction that starts them with nothing in it, so
        // that state was prepared when the ruleset loaded. A caller that wants
        // the `setvar` effects gets them from the rules themselves.
        let start = match ruleset.initial_state() {
            Some(initial)
                if phase == Phase::RequestHeaders && untouched && !self.record_setvar_effects =>
            {
                initial.restore(self, open_record)
            }
            _ => 0,
        };
        self.run_rules_from(rules, plans, start, phase, open_record)
    }

    /// Run `rules`, the rules of `phase`, from the one at `start`. `plans`
    /// holds their plans by position; a rule past its end runs without one.
    fn run_rules_from(
        &mut self,
        rules: &[CompiledRule],
        plans: &[RulePlan],
        start: usize,
        phase: Phase,
        open_record: &mut Option<OpenRecord>,
    ) -> Result<()> {
        let mut chain_state = ChainState::new();
        // A chain is one logical rule: the starter's actions fire only when
        // every link matches, so they are held here until the chain completes.
        // Held as the starter itself, whose disruptive action, flow and
        // metadata the chain takes, with the `ctl:` of every link so far.
        let mut pending_chain_actions: Option<(usize, Vec<&ControlAction>)> = None;
        // What each link matched, held with the starter's id: a chain that
        // fails part-way did not match, so it leaves nothing in matched_data.
        let mut pending_chain_data: Vec<MatchedData> = Vec::new();
        let mut skip_count: u32 = 0;
        // Set by a matched `skipAfter`: where to resume, which is `None` when
        // the marker does not exist. Resolved at load time
        // (`CompiledRule::skip_after_index`).
        let mut skip_after: Option<Option<usize>> = None;

        // Every match is consumed before advancing the rule cursor. Reuse
        // the allocation for later rules that match several values.
        let mut matches = Vec::new();
        let mut idx = start;
        while idx < rules.len() {
            // Handle skip. A chain is one rule, as in ModSecurity v3, whose
            // links are children of their starter: its links are passed over
            // with it.
            if skip_count > 0 {
                skip_count -= 1;
                idx += 1;
                while idx < rules.len() && rules[idx - 1].is_chain {
                    idx += 1;
                }
                continue;
            }

            // Handle skipAfter
            if let Some(target) = skip_after {
                if let Some(marker_idx) = target {
                    // `idx` is already the rule after the one that jumped, so
                    // a marker directly behind that rule sits exactly here.
                    if marker_idx >= idx {
                        idx = marker_idx;
                        skip_after = None;
                        continue;
                    }
                }
                // The marker is unknown, or sits behind the rule that jumped:
                // ModSecurity does not jump backwards, so the rest of the
                // phase is skipped.
                idx += 1;
                continue;
            }

            // A ctl:ruleEngine=Off from an earlier rule stops this phase where
            // it stands, rather than only taking effect from the next phase.
            if self.engine_mode() == RuleEngineMode::Off {
                return Ok(());
            }

            let rule = &rules[idx];

            // ctl:ruleRemoveById or ctl:ruleRemoveByTag excluded this rule for
            // this transaction. Skip it as though it were not in the ruleset --
            // including its chain links, which cannot fire without their
            // starter. A removal selects a chain by its starter: the id or a
            // tag of a link takes nothing out of a chain that is running.
            if !chain_state.in_chain
                && (self.controls.is_rule_removed(rule.id.as_deref())
                    || self.controls.is_rule_removed_by_tag(rule.tags()))
            {
                if rule.is_chain {
                    chain_state.reset();
                    pending_chain_actions = None;
                    pending_chain_data.clear();
                    open_record.take_if(|open| *open == OpenRecord::Held);
                    idx += 1;
                    while idx < rules.len() && rules[idx - 1].is_chain {
                        idx += 1;
                    }
                    continue;
                }
                idx += 1;
                continue;
            }

            // Handle chain continuation
            if chain_state.in_chain && !rule.is_chain && rule.chain_next.is_none() {
                // End of chain, check if previous rules in chain matched
                if !chain_state.chain_matched {
                    chain_state.reset();
                    idx += 1;
                    continue;
                }
            }

            // Evaluate rule
            let plan = plans.get(idx);
            let comparison = plan
                .and_then(|plan| plan.shared_comparison.as_deref())
                .filter(|comparison| {
                    !chain_state.in_chain
                        && self.ruleset.initial_state().is_some_and(|initial| {
                            self.tx.uses_default(initial.tx(), comparison.position)
                        })
                        && !self.controls.has_target_removals(rule.id.as_deref())
                        && !self.controls.has_tag_target_removals(rule.tags())
                });
            if comparison.is_none() && !plan.is_some_and(|plan| plan.rules_out_rule(&self.widths)) {
                self.evaluate_rule(rule, plan, &mut matches)?;
            }
            let prepared = comparison.and_then(|comparison| comparison.record.as_ref());
            let matched = prepared.is_some() || !matches.is_empty();
            // What the rule left behind for the chain: the last match's captures.
            let mut captures = Vec::new();

            if matched {
                // MATCHED_VARS is scoped to the current rule in ModSecurity,
                // so this replaces rather than appends -- otherwise a later
                // rule would read the previous rule's matches. The record of
                // the rule before takes its variable and value from there
                // now that no rule reads them any more.
                if let Some(open) = open_record.take() {
                    let record = match open {
                        OpenRecord::Recorded => self.matched_data.records_mut().last_mut(),
                        OpenRecord::Held => pending_chain_data.last_mut(),
                    };
                    if let (Some(record), Some((name, value))) =
                        (record, self.matched_vars.first_mut())
                    {
                        record.variable = std::mem::take(name);
                        record.value = std::mem::take(value);
                    }
                }
                if let Some(record) = prepared {
                    self.matched_data
                        .push_prepared(RuleAt { phase, index: idx }, &self.ruleset);
                    self.matched_vars.truncate(1);
                    if let Some((name, value)) = self.matched_vars.first_mut() {
                        name.clone_from(&record.variable);
                        value.clone_from(&record.value);
                    } else {
                        self.matched_vars
                            .push((record.variable.clone(), record.value.clone()));
                    }
                } else {
                    self.matched_vars.clear();
                }

                // What a match does was worked out when the rules loaded.
                let on_match = &rule.on_match;
                let capture = rule
                    .actions
                    .iter()
                    .any(|a| matches!(a, Action::Data(DataAction::Capture)));
                let link_rule_id = rule.id.as_deref().or_else(|| {
                    pending_chain_actions
                        .as_ref()
                        .and_then(|(start, _)| rules[*start].id.as_deref())
                });

                // `capture` and `setvar` run once for each variable the
                // operator matched, in order, as libmodsecurity does
                // (`rule_with_operator.cc:255-317`; the TX:N stores are in
                // `operators/rx.cc:104-113`): CRS 920450 sets
                // `tx.header_name_920450_<name>` for every request header so
                // that its chained `@within` can look the restricted ones up.
                // `setvar` runs as soon as its own link matches, whether or
                // not the rest of the chain does (`executeActionsIndependent
                // OfChainedRuleResult`), and CRS relies on it (a starter's
                // `setvar:tx.x=%{MATCHED_VAR}` is read by the links after it).
                // Every other action waits for the whole chain. A continuation
                // link has no id; its effects belong to the chain's starter.
                for (n, m) in matches.drain(..).enumerate() {
                    let mut whole = None;
                    if let Some(var) = m.matched_variable {
                        whole = var.portion;
                        // The audit record keeps the first match only: one
                        // entry per rule, however many values it hit. Its
                        // variable and value stay in `matched_vars` until the
                        // next match replaces them (`OpenRecord`).
                        // A chain link's entry waits for the chain to complete.
                        if n == 0 {
                            let entry = MatchedData {
                                rule_id: link_rule_id.map(str::to_string),
                                variable: String::new(),
                                value: String::new(),
                                matched_portion: if capture { whole.clone() } else { whole.take() },
                            };
                            if rule.is_chain || chain_state.in_chain {
                                pending_chain_data.push(entry);
                                *open_record = Some(OpenRecord::Held);
                            } else {
                                self.matched_data.records_mut().push(entry);
                                *open_record = Some(OpenRecord::Recorded);
                            }
                        }
                        self.matched_vars.push((var.name, var.value));
                    }
                    // TX:0 (the whole match) and TX:1..TX:9, before any setvar
                    // reads `%{tx.N}`.
                    if capture {
                        self.store_captures(whole, &m.captures);
                    }
                    for op in &on_match.setvar_ops {
                        self.apply_setvar(op, link_rule_id);
                    }
                    captures = m.captures;
                }

                if rule.is_chain {
                    // A link that expects more links after it. Hold the
                    // starter's remaining actions: nothing else may fire until
                    // the whole chain has matched. The starter's id is held
                    // back too, so a chain that later fails does not count as
                    // a match.
                    if !chain_state.in_chain {
                        chain_state.start_chain(idx);
                        pending_chain_actions = Some((idx, on_match.control_ops.iter().collect()));
                    } else if let Some((_, held_controls)) = pending_chain_actions.as_mut() {
                        // A middle link: its ctl runs with the chain.
                        held_controls.extend(&on_match.control_ops);
                    }
                    chain_state.continue_chain(true, &captures);
                    idx += 1;
                    continue;
                }

                // Either a standalone rule, or the final link of a chain that
                // has now matched in full. A completed chain keeps the
                // starter's disruptive action, flow and metadata, and runs the
                // ctl of every link.
                let record_id = !chain_state.in_chain || pending_chain_actions.is_some();
                let (acting_index, held_controls) = if chain_state.in_chain {
                    chain_state.reset();
                    self.matched_data
                        .records_mut()
                        .append(&mut pending_chain_data);
                    if *open_record == Some(OpenRecord::Held) {
                        *open_record = Some(OpenRecord::Recorded);
                    }
                    pending_chain_actions.take().unwrap_or((idx, Vec::new()))
                } else {
                    (idx, Vec::new())
                };
                let acting_rule = &rules[acting_index];
                let acting_at = RuleAt {
                    phase,
                    index: acting_index,
                };
                if record_id && acting_rule.id.is_some() {
                    self.matched_rules.push(acting_at, &self.ruleset);
                }
                // An update's setvar runs once the rule has matched, before
                // its message is expanded (`executeActionsAfterFullMatch`,
                // `src/rule_with_actions.cc`).
                for op in &acting_rule.full_match_setvars {
                    self.apply_setvar(op, acting_rule.id.as_deref());
                }

                // The acting rule's metadata, prepared at load, with its
                // message's macros expanded now, while MATCHED_VAR and TX:0 are
                // this match's: for a match that logs (every rule but a nolog
                // one, as v3's m_saveMessage) or intervenes, and the
                // intervention below carries the same text
                let prepared = &acting_rule.metadata;
                let logs = !prepared.nolog;
                let disruptive = acting_rule.on_match.disruptive.is_some();
                // A text without a macro is the rule's own and is not copied.
                let expand = |text: &Option<String>| {
                    text.as_ref()
                        .filter(|text| text.contains("%{"))
                        .map(|text| self.expand_operator_macros(text).into_owned())
                };
                let mut texts = (logs || disruptive)
                    .then(|| (expand(&prepared.msg), expand(&prepared.logdata)));
                if logs {
                    // The texts are copied only when an intervention may
                    // carry them too.
                    let (msg, data) = if disruptive {
                        texts.clone()
                    } else {
                        texts.take()
                    }
                    .unwrap_or_default();
                    let record = MessageRecord {
                        rule: acting_at,
                        msg,
                        data,
                    };
                    self.messages.push(record, &self.ruleset);
                }
                // What an intervention carries, made only if there is one.
                let metadata = move || {
                    let mut meta = prepared.clone();
                    if let Some((msg, logdata)) = texts {
                        meta.msg = msg.or(meta.msg);
                        meta.logdata = logdata.or(meta.logdata);
                    }
                    meta
                };

                // Apply ctl: overrides before the disruptive action below, so
                // that ctl:ruleEngine=DetectionOnly on the same rule governs
                // whether that rule blocks. The links' ctl held so far, then
                // this rule's own.
                for ctl in held_controls.into_iter().chain(&on_match.control_ops) {
                    self.apply_directive(CtlDirective::parse(ctl));
                }

                // Handle flow control
                match &acting_rule.on_match.flow {
                    FlowOutcome::Chain => {
                        if !chain_state.in_chain {
                            chain_state.start_chain(idx);
                        }
                        chain_state.continue_chain(true, &captures);
                    }
                    FlowOutcome::Skip(n) => {
                        skip_count = *n;
                    }
                    FlowOutcome::SkipAfter(_) => {
                        // The flow outcome is the last flow action of the
                        // rule it came from, which is the one resolved.
                        skip_after = Some(acting_rule.skip_after_index);
                    }
                    FlowOutcome::Continue => {}
                }

                // Handle disruptive action
                if let Some(outcome) = &acting_rule.on_match.disruptive {
                    // Only apply if not in detection-only mode
                    let should_block = self.engine_mode() == RuleEngineMode::On;

                    match outcome {
                        DisruptiveOutcome::Deny(status) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(*status, phase, rule.id.clone());
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Block => {
                            if should_block {
                                let mut intervention =
                                    Intervention::deny(self.default_status, phase, rule.id.clone());
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        // An allow is disruptive, so it runs only while the
                        // engine is On (src/rule_with_actions.cc:315-323),
                        // and ends the phase whatever its scope
                        // (src/rules_set.cc:162).
                        DisruptiveOutcome::Allow => {
                            if should_block {
                                self.allow = Some(AllowType::of(&acting_rule.actions));
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Redirect(url) => {
                            if should_block {
                                let mut intervention =
                                    Intervention::redirect(url.clone(), phase, rule.id.clone());
                                // ModSecurity v3 keeps a redirect status the
                                // rule names (actions/disruptive/redirect.cc).
                                if let Some(status) = named_status(&acting_rule.actions)
                                    .filter(|status| (301..=307).contains(status))
                                {
                                    intervention.status = status;
                                }
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Drop => {
                            if should_block {
                                let mut intervention = Intervention::drop(phase, rule.id.clone());
                                // ModSecurity v3 keeps any status the rule
                                // names but 200 (actions/disruptive/drop.cc).
                                if let Some(status) = named_status(&acting_rule.actions)
                                    .filter(|&status| status != 200)
                                {
                                    intervention.status = status;
                                }
                                intervention.add_metadata(metadata());
                                self.intervention.get_or_insert(intervention);
                                return Ok(());
                            }
                        }
                        DisruptiveOutcome::Pass => {
                            // Continue processing
                        }
                    }
                }
            } else {
                // Rule didn't match. If it belongs to a chain, the chain as a
                // whole cannot match: drop the starter's held actions and skip
                // past the remaining links so they are never evaluated on
                // their own.
                if chain_state.in_chain || rule.is_chain {
                    chain_state.reset();
                    pending_chain_actions = None;
                    pending_chain_data.clear();
                    open_record.take_if(|open| *open == OpenRecord::Held);
                    while idx < rules.len() && rules[idx].is_chain {
                        idx += 1;
                    }
                    idx += 1;
                    continue;
                }
            }

            // End chain if this is the last rule in chain
            if chain_state.in_chain && !rule.is_chain {
                chain_state.end_chain();
            }

            idx += 1;
        }

        Ok(())
    }

    /// Evaluate a single rule.
    ///
    /// Inlined into the loop over a phase's rules: preparing the initial
    /// state at load calls it too, and a second caller would otherwise make
    /// it a function of its own on the request path.
    #[inline]
    fn evaluate_rule(
        &self,
        rule: &CompiledRule,
        plan: Option<&RulePlan>,
        matches: &mut Vec<RuleMatch>,
    ) -> Result<()> {
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            // MATCHED_VAR is the value the previous rule matched on. This was
            // a literal `None`, so a rule reading MATCHED_VAR could never
            // fire, however many rules had matched before it.
            self.matched_vars.last().map(|(_, value)| value.as_str()),
            &self.matched_vars,
            &self.captures,
        );

        // A rule with no variable specs at all (i.e. SecAction) runs its
        // operator unconditionally — this is how CRS sets up TX thresholds.
        if rule.variables.is_empty() {
            let result = rule.operator.execute("");
            let matched = if rule.operator_negated {
                !result.matched
            } else {
                result.matched
            };
            // A SecAction has no variable, so there is nothing to report
            // as the match target.
            if matched {
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: None,
                });
            }
            return Ok(());
        }

        // If the operator argument references runtime macros (e.g.
        // `@ge %{tx.inbound_anomaly_score_threshold}`), expand them against the
        // current TX state and recompile the operator so the comparison runs
        // against the resolved value. Otherwise use the precompiled operator,
        // which for an operand the engine cannot resolve is one that never
        // matches. The expansion waits for the first value: a rule whose
        // targets resolve to nothing never runs its operator.
        let expands_operand = !rule.operand_unresolvable && rule.operand_has_macro;
        let mut within_list = None;
        let mut dynamic_operator: Option<Option<Arc<dyn Operator>>> = None;

        // Apply transformations and match every value, as the resolver
        // produces it: no target's values are gathered first.
        //
        // Variables that resolve to nothing (e.g. an absent header) leave
        // nothing to test. ModSecurity does not run the operator when there
        // is no value to run it against, so the rule does not match --
        // including when the operator is negated. Reporting a negated
        // operator as a match there inverts "this variable is absent" into
        // "every request matches", which is how an unimplemented variable
        // turned CRS 920100 (`REQUEST_LINE "!@rx ..."`) into a rule that
        // denied all traffic. Absence is tested with `&VAR "@eq 0"`, which
        // always has a value, the count. The same holds for a rule whose
        // targets `ctl:` exclusions removed entirely.
        let too_short = plan.and_then(|plan| plan.too_short.as_ref());
        let mut test = |name: TargetName<'_>, value: Cow<'_, str>| {
            let operator: &dyn Operator = if !expands_operand {
                rule.operator.as_ref()
            } else if let Some(key) = plan.and_then(|p| p.within_tx_key.as_deref()) {
                within_list.get_or_insert_with(|| {
                    let list = self.tx.values(key).first().map_or("", String::as_str);
                    crate::operators::WithinList::new(list)
                })
            } else {
                let compiled = dynamic_operator.get_or_insert_with(|| {
                    let expanded = self.expand_operator_macros(&rule.operator_spec.argument);
                    compile_operator(&OperatorSpec {
                        negated: rule.operator_spec.negated,
                        name: rule.operator_spec.name,
                        argument: expanded.into_owned(),
                    })
                    // An expanded argument can come from the request
                    // (`@rx %{request_headers.x}`), so it may not compile.
                    // ModSecurity v3 treats that as neither a match nor a
                    // mismatch: the rule does not fire, negated or not, and
                    // evaluation goes on (operators/rx.cc,
                    // owasp-modsecurity/ModSecurity#3123). Returning the
                    // error instead would end the phase, and the rules after
                    // this one, the blocking evaluation among them, would
                    // never run.
                    .map_err(|err| {
                        tracing::debug!(
                            rule_id = rule.id.as_deref().unwrap_or("-"),
                            error = %err,
                            "expanded operator argument does not compile; the rule does not match"
                        );
                    })
                    .ok()
                });
                match compiled.as_deref() {
                    Some(operator) => operator,
                    None => return,
                }
            };

            // A value the rule's regex cannot match whatever the
            // transformations make of it is not transformed.
            if too_short.is_some_and(|bounds| bounds.rules_out(value.as_bytes())) {
                return;
            }

            // multiMatch: the operator at every stage of the pipeline, the
            // first stage that matches being the match (CRS 930110 finds
            // `..\` before t:cmdLine deletes the backslash)
            let (transformed, result) = if rule.multi_match {
                let Some(hit) = rule.transformations.find_stage(&value, |stage| {
                    let result = operator.execute_for_rule(stage, rule.operator_negated);
                    (result.matched != rule.operator_negated).then_some(result)
                }) else {
                    return;
                };
                hit
            } else {
                let transformed = rule.transformations.apply(&value);
                let result = operator.execute_for_rule(&transformed, rule.operator_negated);
                (transformed, result)
            };

            let final_match = if rule.operator_negated {
                !result.matched
            } else {
                result.matched
            };

            if final_match {
                let matched = MatchedVariable {
                    name: name.rendered(),
                    // ModSecurity's MATCHED_VAR is the *variable's* value, not
                    // the portion the operator hit. The portion is reported
                    // separately, since an audit log wants both: the value to
                    // judge the match, the portion to see what triggered it.
                    value: transformed.into_owned(),
                    portion: result.matched_value,
                };
                matches.push(RuleMatch {
                    captures: result.captures,
                    matched_variable: Some(matched),
                });
            }
        };

        // A spec in count mode (`&VAR`) contributes the *number* of matching
        // values as a single value — 0 when the variable is absent — rather
        // than the values themselves. This matches ModSecurity's `&VARIABLE`
        // semantics and is what CRS's `SecRule &TX:x "@eq 0"` initialization
        // relies on.
        //
        // ctl:ruleRemoveTargetById and ctl:ruleRemoveTargetByTag drop
        // individual targets from this rule for this transaction. Both checks
        // are hoisted so rules with no exclusion -- effectively all of them --
        // pay one comparison rather than a scan per variable.
        let filter_by_id = self.controls.has_target_removals(rule.id.as_deref());
        let filter_by_tag = self.controls.has_tag_target_removals(rule.tags());
        let rule_has_removals = filter_by_id || filter_by_tag;

        for (position, spec) in rule.variables.iter().enumerate() {
            // An exclusion reduces the count, which is what a rule like
            // `SecRule &ARGS:x "@eq 0"` is asking about.
            let mut count = 0usize;
            if plan.is_some_and(|plan| plan.rules_out_target(position, &self.widths)) {
                continue;
            }
            // An exclusion names one variable, so it can only take values of
            // a target with that variable: the others are not filtered.
            let filter_targets = rule_has_removals
                && self
                    .controls
                    .removes_from_variable(rule.id.as_deref(), rule.tags(), spec);
            let each = |name: ResolvedName<'_>, value: Cow<'_, str>| {
                if filter_targets {
                    // Rendered only for a target a `ctl:` exclusion can concern.
                    let name = &name.rendered();
                    let removed_by_id = filter_by_id
                        && self
                            .controls
                            .is_target_removed(rule.id.as_deref(), spec, name);
                    let removed_by_tag = filter_by_tag
                        && self
                            .controls
                            .is_target_removed_by_tag(rule.tags(), spec, name);
                    if removed_by_id || removed_by_tag {
                        return;
                    }
                }
                if spec.count_mode {
                    count += 1;
                } else {
                    test(TargetName::Value(name), value);
                }
            };
            // A target the plan prepared is read where the plan says; the
            // resolver finds any other, and every target without a plan.
            match plan.map(|plan| plan.target(position)) {
                Some(TargetPlan::TxKey {
                    key,
                    lowered,
                    position,
                }) => resolver.visit_tx_key(key, lowered, *position, each),
                Some(TargetPlan::TxRegex { pattern, positions }) => resolver.visit_tx_regex(
                    spec,
                    pattern,
                    positions,
                    self.ruleset.initial_state().map(|state| state.tx()),
                    each,
                ),
                Some(TargetPlan::HeaderKey { key, lowered }) => {
                    resolver.visit_header_key(key, lowered, each)
                }
                Some(TargetPlan::Resolver) | None => resolver.visit(spec, each),
            }
            if spec.count_mode {
                test(TargetName::Count(spec), Cow::Owned(count.to_string()));
            }
        }

        Ok(())
    }

    /// Expand `%{...}` macros in an operator argument, or a rule's message,
    /// against the transaction as it is now.
    ///
    /// Any variable expands, as in libmodsecurity: `MATCHED_VAR` and
    /// `MATCHED_VAR_NAME`, the `TX` collection (thresholds,
    /// `tx.allowed_methods`), `REQUEST_HEADERS.<name>`, a member of any other
    /// collection (CRS 920650 compares REQUEST_METHOD with `%{ARGS._method}`)
    /// and a bare variable name (`%{REQUEST_METHOD}`), else a TX key of that
    /// name. A variable this engine does not resolve expands to nothing.
    fn expand_operator_macros<'a>(&'a self, arg: &'a str) -> Cow<'a, str> {
        let tx =
            |name: &str| Cow::Borrowed(self.tx.values(name).first().map_or("", String::as_str));
        operand_macro::expand(arg, |operand| match operand {
            OperandMacro::MatchedVar => {
                Cow::Borrowed(self.matched_vars.last().map_or("", |(_, v)| v.as_str()))
            }
            OperandMacro::MatchedVarName => {
                Cow::Borrowed(self.matched_vars.last().map_or("", |(n, _)| n.as_str()))
            }
            OperandMacro::Tx(name) => tx(name),
            OperandMacro::Bare(name) => self
                .macro_variable(&name.to_ascii_uppercase())
                .map(Cow::Owned)
                .unwrap_or_else(|| tx(name)),
            OperandMacro::RequestHeader(name) => Cow::Borrowed(
                self.request
                    .headers
                    .values(&name.to_ascii_lowercase())
                    .first()
                    .map_or("", String::as_str),
            ),
            OperandMacro::Member(collection, name) => Cow::Owned(
                self.macro_variable(&format!("{}:{}", collection.to_ascii_uppercase(), name))
                    .unwrap_or_default(),
            ),
        })
    }

    /// The first value of a variable written as a rule target (`ARGS:_method`,
    /// `REQUEST_METHOD`), for a macro. `None` when the name is not a variable
    /// this engine resolves.
    fn macro_variable(&self, target: &str) -> Option<String> {
        let spec = crate::parser::parse_single_variable(target).ok()?;
        if !spec.name.is_implemented() {
            return None;
        }
        let resolver = VariableResolver::new(
            &self.request,
            &self.response,
            &self.tx,
            self.matched_vars.last().map(|(_, value)| value.as_str()),
            &self.matched_vars,
            &self.captures,
        );
        Some(
            resolver
                .resolve(&spec)
                .into_iter()
                .next()
                .map(|(_, v)| v)
                .unwrap_or_default(),
        )
    }

    /// Publish the captures of a `capture` rule as `TX:0`..`TX:9`.
    ///
    /// `whole` is the text the operator matched (TX:0); `groups` are the regex
    /// groups, in order (TX:1...). Slots the match did not fill are removed so
    /// a stale value from an earlier rule cannot be read.
    ///
    /// Clearing all ten slots first is deliberate, and differs from
    /// libmodsecurity v3: there each capture is stored on its own and nothing
    /// is removed (`operators/rx.cc:104-113`), so a higher slot written by an
    /// earlier rule survives a match that did not fill it. A rule that reads
    /// `%{tx.3}` after a match with two groups then sees the old value. No
    /// ruleset should depend on a leftover like that, so the stale read is
    /// closed here.
    fn store_captures(&mut self, whole: Option<String>, groups: &[String]) {
        self.tx.delete_captures();
        if let Some(w) = whole {
            self.tx.set(CAPTURE_KEYS[0].to_owned(), w);
        }
        for (i, g) in groups.iter().take(9).enumerate() {
            self.tx.set(CAPTURE_KEYS[i + 1].to_owned(), g.clone());
        }
    }

    /// Apply a setvar operation.
    fn apply_setvar(&mut self, op: &RuleSetVar, rule_id: Option<&str>) {
        // The variable name may carry a macro too (CRS 920450:
        // `tx.header_name_920450_%{tx.0}`, one variable per request header);
        // without expanding it every header would overwrite one variable.
        let name = if op.name.contains("%{") {
            Cow::Owned(self.expand_operator_macros(&op.name).into_owned())
        } else {
            Cow::Borrowed(op.name.as_str())
        };
        // A macro-bearing value (e.g. `+%{tx.critical_anomaly_score}`) is
        // resolved here, where TX state is available. Which operation it is
        // comes from the text as written, before any expansion.
        let change = match &op.operation {
            SetVarOperation::Macro(raw) => {
                let (kind, operand) = split_setvar_rhs(raw);
                let operand = self.expand_operator_macros(operand);
                match kind {
                    SetVarKind::Set => SetVarChange::Set(operand.into_owned()),
                    SetVarKind::Add => SetVarChange::Increment(leading_int(&operand)),
                    SetVarKind::Subtract => SetVarChange::Decrement(leading_int(&operand)),
                }
            }
            SetVarOperation::Set(value) => SetVarChange::Set(value.clone()),
            SetVarOperation::Increment(n) => SetVarChange::Increment(*n),
            SetVarOperation::Decrement(n) => SetVarChange::Decrement(*n),
            SetVarOperation::Delete => SetVarChange::Delete,
        };

        if let Some(rule_id) = rule_id.filter(|_| self.record_setvar_effects) {
            self.setvar_effects.push(SetVarEffect {
                rule_id: rule_id.to_string(),
                collection: op.collection.to_ascii_lowercase(),
                key: name.to_string(),
                op: change.clone(),
            });
        }

        // The rule's own text is copied only where TX has to own it.
        match change {
            SetVarChange::Set(value) => self.tx.set(name.into_owned(), value),
            SetVarChange::Increment(n) => self.tx.increment(&name, n),
            SetVarChange::Decrement(n) => self.tx.decrement(&name, n),
            SetVarChange::Delete => self.tx.delete(&name),
        }
    }
}

/// How a `setvar` right-hand side changes its variable.
enum SetVarKind {
    /// `setvar:tx.x=value`
    Set,
    /// `setvar:tx.x=+n`
    Add,
    /// `setvar:tx.x=-n`
    Subtract,
}

/// Split a `setvar` right-hand side, as written in the rule, into the
/// operation and the text of its operand.
///
/// libmodsecurity fixes the operation when it parses the rule: `=+` and `=-`
/// are tokens of their own (`seclang-scanner.ll:489-490`, `726-728`, mapped
/// to `sumAndSetOperation` and `substractAndSetOperation` at
/// `seclang-parser.yy:3145-3152`), and only the operand after them is a
/// run-time string. So `setvar:tx.x=%{tx.0}` is an assignment even when
/// `TX:0` expands to `-7`; reading the sign after expansion would turn it into
/// a decrement.
fn split_setvar_rhs(raw: &str) -> (SetVarKind, &str) {
    if let Some(rest) = raw.strip_prefix('+') {
        (SetVarKind::Add, rest)
    } else if let Some(rest) = raw.strip_prefix('-') {
        (SetVarKind::Subtract, rest)
    } else {
        (SetVarKind::Set, raw)
    }
}

/// The integer at the start of an expanded operand, or 0 when there is none.
///
/// libmodsecurity reads the operand with `stoi` and takes 0 if that throws
/// (`set_var.cc:93-100`), so `5abc` is 5, `abc` and the empty string are 0,
/// and a sign belongs to the number: `=+%{tx.0}` with `TX:0` = `-7` adds -7.
/// (Not identical to `stoi`: that is 32-bit, this is 64-bit, and `trim_start`
/// skips Unicode whitespace where `stoi` skips the C locale's `isspace`.)
fn leading_int(s: &str) -> i64 {
    let s = s.trim_start();
    let digits = s
        .strip_prefix(['+', '-'])
        .unwrap_or(s)
        .bytes()
        .take_while(u8::is_ascii_digit)
        .count();
    let sign = s.len() - s.strip_prefix(['+', '-']).unwrap_or(s).len();
    s[..sign + digits].parse().unwrap_or(0)
}

impl std::fmt::Debug for Transaction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Transaction")
            .field("phase", &self.phase)
            .field("has_intervention", &self.intervention.is_some())
            .field("anomaly_score", &self.anomaly_score())
            .field("matched_rules", &self.matched_rules())
            .finish()
    }
}

/// A fresh identifier for a new transaction, backing `UNIQUE_ID`.
///
/// Three parts: the creation time `now` in microseconds, so IDs stay distinct
/// across restarts; a process-wide sequence number, so two transactions
/// created in the same microsecond still differ; and a random part, so the
/// value cannot be predicted. CRS hashes it to decide which requests fall
/// inside its sampling percentage (rule 901410), and a client able to
/// predict it could choose to fall outside the sample.
///
/// The random part comes from the standard library's per-process hash seed,
/// which avoids a dependency on a random number crate for a value that does
/// not need to be cryptographically strong.
fn generate_unique_id(now: std::time::Duration) -> String {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::atomic::{AtomicU64, Ordering};
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);

    let seq = SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(seq);
    hasher.write_u128(now.as_nanos());
    format!(
        "{}{:06}-{:x}-{:016x}",
        now.as_secs(),
        now.subsec_micros(),
        seq,
        hasher.finish()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::variables::Collection;

    fn make_ruleset(rules: &str) -> Arc<CompiledRuleset> {
        Arc::new(CompiledRuleset::from_string(rules).unwrap())
    }

    #[test]
    fn test_basic_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(tx.has_intervention());
        let intervention = tx.intervention().unwrap();
        assert_eq!(intervention.status, 403);
    }

    #[test]
    fn test_no_match() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/public/index.html", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
    }

    #[test]
    fn test_setvar() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /test" "id:1,phase:1,pass,setvar:TX.score=5"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/test/page", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();

        assert!(!tx.has_intervention());
        let score = tx
            .tx()
            .get("score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(score, Some("5".to_string()));
    }

    #[test]
    fn test_operator_arg_macro_ge_threshold() {
        // @ge with a %{tx.*} argument must compare against the resolved value.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            tx.has_intervention(),
            "score 10 >= threshold 5 should block"
        );
    }

    #[test]
    fn test_operator_arg_macro_ge_below_threshold() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=3"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(
            !tx.has_intervention(),
            "score 3 < threshold 5 should not block"
        );
    }

    #[test]
    fn test_negated_within_macro_does_not_block_allowed() {
        // Regression for the 911100 case: a negated @within whose argument is a
        // resolvable macro must not block when the value IS in the list.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(!tx.has_intervention(), "GET is allowed, must not block");
    }

    #[test]
    fn test_negated_within_macro_blocks_disallowed() {
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:tx.allowed=GET"
            SecRule REQUEST_METHOD "!@within %{tx.allowed}" "id:2,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "POST", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "POST is not allowed, must block");
    }

    #[test]
    fn test_secaction_sets_tx_and_macro_resolves() {
        // CRS-style: SecAction (no variables) seeds a TX threshold that a later
        // rule's operator macro resolves against.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.threshold=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:tx.score=10"
            SecRule TX:score "@ge %{tx.threshold}" "id:3,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let threshold = tx
            .tx()
            .get("threshold")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            threshold,
            Some("5".to_string()),
            "SecAction setvar must apply"
        );
        assert!(tx.has_intervention(), "10 >= 5 should block");
    }

    #[test]
    fn test_request_header_named_selector_matches() {
        // REQUEST_HEADERS:User-Agent must match regardless of header-name case.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_HEADERS:User-Agent "@contains sqlmap" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.add_request_header("User-Agent", "sqlmap/1.0").unwrap();
        tx.process_request_headers().unwrap();
        assert!(tx.has_intervention(), "User-Agent selector should match");
    }

    #[test]
    fn test_setvar_value_macro_accumulates() {
        // CRS-style score accumulation: setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'
        // must add the resolved delta (5), and twice must yield 10.
        let ruleset = make_ruleset(
            r#"
            SecAction "id:1,phase:1,pass,nolog,setvar:tx.critical_anomaly_score=5"
            SecRule REQUEST_URI "@contains /" "id:2,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
            SecRule REQUEST_URI "@contains /" "id:3,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.critical_anomaly_score}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("10".to_string()),
            "two +5 macro increments should total 10"
        );
    }

    #[test]
    fn test_setvar_value_macro_unresolved_is_noop() {
        // An unresolved macro delta must not silently increment by 1.
        let ruleset = make_ruleset(
            r#"
            SecRule REQUEST_URI "@contains /" "id:1,phase:1,pass,nolog,setvar:'tx.anomaly_score=+%{tx.missing}'"
        "#,
        );
        let mut tx = Transaction::new(ruleset, 403);
        tx.process_uri("/", "GET", "HTTP/1.1").unwrap();
        tx.process_request_headers().unwrap();
        let score = tx
            .tx()
            .get("anomaly_score")
            .and_then(|v| v.first().map(|s| s.to_string()));
        assert_eq!(
            score,
            Some("0".to_string()),
            "unresolved macro increment should be a no-op"
        );
    }

    #[test]
    fn test_detection_only_mode() {
        let _ruleset = make_ruleset(
            r#"
            SecRuleEngine DetectionOnly
            SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
        "#,
        );
        let mut tx = Transaction::new(
            Arc::new(
                CompiledRuleset::from_string(
                    r#"
                SecRuleEngine DetectionOnly
                SecRule REQUEST_URI "@contains /admin" "id:1,phase:1,deny"
            "#,
                )
                .unwrap(),
            ),
            403,
        );
        tx.process_uri("/admin/dashboard", "GET", "HTTP/1.1")
            .unwrap();
        tx.process_request_headers().unwrap();

        // Should match but not block
        assert!(!tx.has_intervention());
        assert!(tx.matched_rules().contains(&"1".to_string()));
    }
}
