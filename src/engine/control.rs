//! Per-transaction control directives (`ctl:`).
//!
//! `ctl:` actions override engine behaviour for the remainder of one
//! transaction only. They must never mutate the shared compiled ruleset:
//! rulesets are behind an `Arc` and evaluated concurrently, so a rule removed
//! by one request would vanish for every request in flight.
//!
//! State therefore lives on the [`Transaction`](super::transaction::Transaction)
//! in [`TransactionControls`], is consulted during evaluation, and dies with
//! the transaction.
//!
//! Directives this engine cannot honour are reported at load time rather than
//! accepted and quietly dropped — see [`CtlDirective::Unsupported`] and
//! [`unsupported_controls`]. Silently accepting a security directive that does
//! nothing is the failure this module exists to fix, so reintroducing it for
//! the subset that is not implemented would defeat the point.
//!
//! Reporting is a warning rather than a hard error because CRS ships
//! directives this engine does not implement: rejecting those would make CRS
//! unloadable, which is a worse outcome than running it with a known and stated gap.

use std::collections::HashSet;

use crate::parser::{ControlAction, Selection, VariableSpec};

use super::body::XmlArgsMode;
use super::ruleset::RuleEngineMode;

/// An inclusive range of rule IDs, as written by `ctl:ruleRemoveById`.
///
/// ModSecurity accepts both a single ID and a `start-end` range; a single ID
/// is stored as a range whose ends are equal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleIdRange {
    start: u64,
    end: u64,
}

impl RuleIdRange {
    fn contains(&self, id: &str) -> bool {
        match id.trim().parse::<u64>() {
            Ok(n) => n >= self.start && n <= self.end,
            // Non-numeric rule IDs are legal in SecLang but cannot fall inside
            // a numeric range.
            Err(_) => false,
        }
    }
}

/// Transaction-local audit mode for the embedding application's log writer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditEngineMode {
    /// Record the transaction.
    On,
    /// Do not record the transaction.
    Off,
    /// Let the writer apply its relevance policy.
    RelevantOnly,
}

/// A parsed `ctl:` directive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CtlDirective {
    /// `ctl:auditEngine=On|Off|RelevantOnly`, exposed to the log writer.
    AuditEngine(AuditEngineMode),
    /// Add or remove audit parts in order; no audit output is written here.
    AuditLogParts {
        /// True adds parts, false removes them.
        add: bool,
        /// The selected audit part letters.
        parts: String,
    },
    /// `ctl:ruleEngine=On|Off|DetectionOnly`
    RuleEngine(RuleEngineMode),
    /// `ctl:ruleRemoveById=ID` or `=START-END`, or several separated by commas.
    RuleRemoveById(Vec<RuleIdRange>),
    /// `ctl:ruleRemoveTargetById=ID;TARGET`
    RuleRemoveTargetById {
        /// ID of the rule the exclusion applies to.
        rule_id: String,
        /// Target to drop from that rule, e.g. `ARGS:token`.
        target: String,
    },
    /// `ctl:ruleRemoveByTag=TAG`
    RuleRemoveByTag(String),
    /// `ctl:ruleRemoveTargetByTag=TAG;TARGET`
    RuleRemoveTargetByTag {
        /// Tag of the rules the exclusion applies to.
        tag: String,
        /// Target to drop from those rules, e.g. `REQUEST_FILENAME`.
        target: String,
    },
    /// `ctl:requestBodyAccess=On|Off`
    RequestBodyAccess(bool),
    /// `ctl:requestBodyProcessor=URLENCODED|MULTIPART|JSON|XML`
    RequestBodyProcessor(String),
    /// `ctl:forceRequestBodyVariable=On|Off`
    ///
    /// Accepted with no effect. In ModSecurity it makes `REQUEST_BODY`
    /// available when no body processor ran; this engine always exposes the
    /// raw body as `REQUEST_BODY`, whichever processor ran or none, so the
    /// directive is satisfied either way. `Off` does not hide it either:
    /// removing an inspection target on request would only open a gap.
    ForceRequestBodyVariable(bool),
    /// `ctl:parseXmlIntoArgs=On|Off|OnlyArgs`
    ParseXmlIntoArgs(XmlArgsMode),
    /// A directive this engine does not implement.
    ///
    /// Kept as a distinct variant so it can be reported rather than discarded.
    Unsupported {
        /// The directive name as written.
        directive: String,
        /// The value as written, empty if the directive had none.
        value: String,
        /// Why this engine cannot honour it, for the operator-facing warning.
        reason: &'static str,
    },
}

/// Body processors this engine can actually run.
const SUPPORTED_BODY_PROCESSORS: &[&str] = &["URLENCODED", "MULTIPART", "JSON", "XML"];

impl CtlDirective {
    /// Interpret a parsed `ctl:` action.
    ///
    /// Never fails: anything unrecognised becomes [`CtlDirective::Unsupported`]
    /// carrying the reason, so the caller decides whether to warn or reject.
    pub fn parse(action: &ControlAction) -> Self {
        let directive = action.directive.trim();
        let value = action.value.trim();

        match directive.to_ascii_lowercase().as_str() {
            "ruleengine" => match value.to_ascii_lowercase().as_str() {
                "on" => CtlDirective::RuleEngine(RuleEngineMode::On),
                "off" => CtlDirective::RuleEngine(RuleEngineMode::Off),
                "detectiononly" => CtlDirective::RuleEngine(RuleEngineMode::DetectionOnly),
                _ => CtlDirective::unsupported(
                    directive,
                    value,
                    "ruleEngine accepts only On, Off or DetectionOnly",
                ),
            },

            "ruleremovebyid" => match parse_id_ranges(value) {
                Some(ranges) if !ranges.is_empty() => CtlDirective::RuleRemoveById(ranges),
                _ => CtlDirective::unsupported(
                    directive,
                    value,
                    "ruleRemoveById expects a rule ID or an ID range such as 942100-942999",
                ),
            },

            "ruleremovetargetbyid" => match value.split_once(';') {
                Some((rule_id, target))
                    if !rule_id.trim().is_empty() && !target.trim().is_empty() =>
                {
                    CtlDirective::RuleRemoveTargetById {
                        rule_id: rule_id.trim().to_string(),
                        target: target.trim().to_string(),
                    }
                }
                _ => CtlDirective::unsupported(
                    directive,
                    value,
                    "ruleRemoveTargetById expects ID;TARGET, for example 942100;ARGS:token",
                ),
            },

            "ruleremovebytag" if !value.is_empty() => {
                CtlDirective::RuleRemoveByTag(value.to_string())
            }
            "ruleremovebytag" => CtlDirective::unsupported(
                directive,
                value,
                "ruleRemoveByTag expects a tag, for example OWASP_CRS",
            ),

            "ruleremovetargetbytag" => match value.split_once(';') {
                Some((tag, target)) if !tag.trim().is_empty() && !target.trim().is_empty() => {
                    CtlDirective::RuleRemoveTargetByTag {
                        tag: tag.trim().to_string(),
                        target: target.trim().to_string(),
                    }
                }
                _ => CtlDirective::unsupported(
                    directive,
                    value,
                    "ruleRemoveTargetByTag expects TAG;TARGET, for example \
                     xss-perf-disable;REQUEST_FILENAME",
                ),
            },

            "requestbodyaccess" => match value.to_ascii_lowercase().as_str() {
                "on" => CtlDirective::RequestBodyAccess(true),
                "off" => CtlDirective::RequestBodyAccess(false),
                _ => CtlDirective::unsupported(
                    directive,
                    value,
                    "requestBodyAccess accepts only On or Off",
                ),
            },

            "requestbodyprocessor" => {
                let upper = value.to_ascii_uppercase();
                if SUPPORTED_BODY_PROCESSORS.contains(&upper.as_str()) {
                    CtlDirective::RequestBodyProcessor(upper)
                } else {
                    CtlDirective::unsupported(
                        directive,
                        value,
                        "requestBodyProcessor accepts only URLENCODED, MULTIPART, \
                         JSON or XML",
                    )
                }
            }

            "forcerequestbodyvariable" => match value.to_ascii_lowercase().as_str() {
                "on" => CtlDirective::ForceRequestBodyVariable(true),
                "off" => CtlDirective::ForceRequestBodyVariable(false),
                _ => CtlDirective::unsupported(
                    directive,
                    value,
                    "forceRequestBodyVariable accepts only On or Off",
                ),
            },

            "parsexmlintoargs" => match XmlArgsMode::parse(value) {
                Some(mode) => CtlDirective::ParseXmlIntoArgs(mode),
                None => CtlDirective::unsupported(
                    directive,
                    value,
                    "parseXmlIntoArgs accepts only On, Off or OnlyArgs",
                ),
            },

            "auditengine" => match value.to_ascii_lowercase().as_str() {
                "on" => Self::AuditEngine(AuditEngineMode::On),
                "off" => Self::AuditEngine(AuditEngineMode::Off),
                "relevantonly" => Self::AuditEngine(AuditEngineMode::RelevantOnly),
                _ => Self::unsupported(
                    directive,
                    value,
                    "auditEngine accepts On, Off or RelevantOnly",
                ),
            },
            "auditlogparts" => match value.as_bytes().first() {
                Some(b'+' | b'-')
                    if !value[1..].is_empty()
                        && value[1..].bytes().all(|c| b"ABCDEFGHIJKZ".contains(&c)) =>
                {
                    Self::AuditLogParts {
                        add: value.starts_with('+'),
                        parts: value[1..].to_owned(),
                    }
                }
                _ => Self::unsupported(directive, value, "auditLogParts expects +PARTS or -PARTS"),
            },

            _ => CtlDirective::unsupported(directive, value, "unrecognised ctl directive"),
        }
    }

    fn unsupported(directive: &str, value: &str, reason: &'static str) -> Self {
        CtlDirective::Unsupported {
            directive: directive.to_string(),
            value: value.to_string(),
            reason,
        }
    }
}

/// Parse `942100`, `942100-942999`, or a comma-separated mix of the two.
fn parse_id_ranges(value: &str) -> Option<Vec<RuleIdRange>> {
    let mut ranges = Vec::new();
    for part in value.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        // Rule IDs are unsigned, so a '-' can only be a range separator.
        let range = match part.split_once('-') {
            Some((start, end)) => {
                let start: u64 = start.trim().parse().ok()?;
                let end: u64 = end.trim().parse().ok()?;
                if start > end {
                    return None;
                }
                RuleIdRange { start, end }
            }
            None => {
                let id: u64 = part.parse().ok()?;
                RuleIdRange { start: id, end: id }
            }
        };
        ranges.push(range);
    }
    Some(ranges)
}

/// Control state accumulated over the life of one transaction.
///
/// Every field is an override: `None`/empty means "defer to the ruleset".
#[derive(Debug, Default, Clone)]
pub struct TransactionControls {
    audit_engine: Option<AuditEngineMode>,
    audit_parts: Vec<(bool, String)>,
    engine_mode: Option<RuleEngineMode>,
    removed_rules: Vec<RuleIdRange>,
    /// `(rule id, parsed target)` pairs from `ctl:ruleRemoveTargetById`.
    ///
    /// The target is parsed once when the directive fires rather than once per
    /// resolved value: a rule over a large collection would otherwise re-parse
    /// the same string thousands of times.
    removed_targets: Vec<(String, VariableSpec)>,
    /// Tags named by `ctl:ruleRemoveByTag`.
    removed_tags: Vec<String>,
    /// `(tag, target as written, parsed target)` from
    /// `ctl:ruleRemoveTargetByTag`. Parsed once for the same reason as
    /// `removed_targets`; the text is kept to recognise a repeat.
    removed_targets_by_tag: Vec<(String, String, VariableSpec)>,
    request_body_access: Option<bool>,
    request_body_processor: Option<String>,
    xml_args: Option<XmlArgsMode>,
    /// Unsupported directives already reported, so a rule that fires on every
    /// request does not produce a warning per request.
    reported: HashSet<String>,
}

impl TransactionControls {
    /// The last audit mode selected by this transaction's rules.
    pub fn audit_engine(&self) -> Option<AuditEngineMode> {
        self.audit_engine
    }

    /// Apply the ordered audit-part additions and removals to a writer's defaults.
    /// Returns parts in canonical `ABCDEFGHIJKZ` order, omitting other base letters.
    pub fn audit_log_parts(&self, base: &str) -> String {
        "ABCDEFGHIJKZ"
            .chars()
            .filter(|part| {
                let mut selected = base.contains(*part);
                for (add, parts) in &self.audit_parts {
                    if parts.contains(*part) {
                        selected = *add;
                    }
                }
                selected
            })
            .collect()
    }

    /// Apply a directive to this transaction.
    ///
    /// Later directives win over earlier ones for single-valued settings;
    /// removals accumulate, since `ctl:ruleRemoveById` is additive in
    /// ModSecurity.
    pub fn apply(&mut self, directive: CtlDirective) {
        match directive {
            CtlDirective::AuditEngine(mode) => self.audit_engine = Some(mode),
            CtlDirective::AuditLogParts { add, parts } => self.audit_parts.push((add, parts)),
            CtlDirective::RuleEngine(mode) => self.engine_mode = Some(mode),
            CtlDirective::RuleRemoveById(mut ranges) => self.removed_rules.append(&mut ranges),
            CtlDirective::RuleRemoveTargetById { rule_id, target } => {
                if let Some(spec) = self.parse_target("ruleRemoveTargetById", &rule_id, &target) {
                    self.removed_targets.push((rule_id, spec));
                }
            }
            CtlDirective::RuleRemoveByTag(tag) => {
                if !self.removed_tags.contains(&tag) {
                    self.removed_tags.push(tag);
                }
            }
            CtlDirective::RuleRemoveTargetByTag { tag, target } => {
                // Keep the list from growing if a ruleset fires the same
                // exclusion more than once in a transaction.
                let duplicate = self
                    .removed_targets_by_tag
                    .iter()
                    .any(|(t, raw, _)| *t == tag && *raw == target);
                if duplicate {
                    return;
                }
                if let Some(spec) = self.parse_target("ruleRemoveTargetByTag", &tag, &target) {
                    self.removed_targets_by_tag.push((tag, target, spec));
                }
            }
            CtlDirective::RequestBodyAccess(on) => self.request_body_access = Some(on),
            CtlDirective::RequestBodyProcessor(p) => self.request_body_processor = Some(p),
            CtlDirective::ParseXmlIntoArgs(mode) => self.xml_args = Some(mode),
            // REQUEST_BODY is always populated; see the variant's docs.
            CtlDirective::ForceRequestBodyVariable(_) => {}
            CtlDirective::Unsupported {
                directive,
                value,
                reason,
            } => {
                // The ruleset compiler already warned about these once, at
                // load time. Warning again here would repeat that line once
                // per transaction -- once per request for a rule that matches
                // every request -- so record it at debug level only.
                let key = format!("{directive}={value}");
                if self.reported.insert(key) {
                    tracing::debug!(
                        directive = %directive,
                        value = %value,
                        reason = %reason,
                        "ignoring unsupported ctl directive"
                    );
                }
            }
        }
    }

    /// Parse the target of a `ctl:ruleRemoveTarget*` directive.
    ///
    /// Uses the same parser as rule variables so collection names round-trip:
    /// SecLang writes `REQUEST_HEADERS` where the enum variant renders as
    /// `RequestHeaders`. An unparseable target is dropped; the ruleset
    /// compiler warned about it once, at load time, so it is recorded at debug
    /// level only, as for [`CtlDirective::Unsupported`].
    fn parse_target(
        &mut self,
        directive: &str,
        selector: &str,
        target: &str,
    ) -> Option<VariableSpec> {
        match crate::parser::parse_single_variable(target) {
            Ok(spec) => Some(spec),
            Err(_) => {
                let key = format!("{directive}={selector};{target}");
                if self.reported.insert(key) {
                    tracing::debug!(
                        directive = %directive,
                        selector = %selector,
                        target = %target,
                        "ignoring ctl: target exclusion with an unparseable target"
                    );
                }
                None
            }
        }
    }

    /// Engine mode for this transaction, given the ruleset's configured mode.
    pub fn engine_mode(&self, ruleset_mode: RuleEngineMode) -> RuleEngineMode {
        self.engine_mode.unwrap_or(ruleset_mode)
    }

    /// Whether `ctl:ruleRemoveById` has excluded this rule.
    pub fn is_rule_removed(&self, rule_id: Option<&str>) -> bool {
        let Some(id) = rule_id else {
            // A rule with no ID cannot be named by ruleRemoveById.
            return false;
        };
        self.removed_rules.iter().any(|r| r.contains(id))
    }

    /// Whether `ctl:ruleRemoveByTag` has excluded a rule carrying these tags.
    ///
    /// Tags are compared exactly. ModSecurity versions differ on whether the
    /// argument is a literal or a regular expression; every use in CRS is a
    /// literal tag, and a literal never widens an exclusion beyond what the
    /// operator wrote.
    pub fn is_rule_removed_by_tag<'a>(&self, rule_tags: impl IntoIterator<Item = &'a str>) -> bool {
        if self.removed_tags.is_empty() {
            return false;
        }
        rule_tags
            .into_iter()
            .any(|tag| self.removed_tags.iter().any(|t| t == tag))
    }

    /// Whether any `ctl:ruleRemoveTargetByTag` exclusion applies to a rule
    /// carrying these tags.
    ///
    /// Checked once per rule before the per-value filter. CRS 941010 activates
    /// an exclusion on almost every request, so this path runs for every rule
    /// of those transactions and allocates nothing: it walks the (short) list
    /// of exclusions and the rule's tags in place.
    pub fn has_tag_target_removals<'a, T>(&self, rule_tags: T) -> bool
    where
        T: IntoIterator<Item = &'a str> + Clone,
    {
        self.removed_targets_by_tag
            .iter()
            .any(|(tag, _, _)| has_tag(rule_tags.clone(), tag))
    }

    /// Whether one resolved value was excluded from a rule carrying these tags
    /// by `ctl:ruleRemoveTargetByTag`.
    ///
    /// Same value-level semantics as
    /// [`is_target_removed`](Self::is_target_removed), and allocation-free for
    /// the same reason as
    /// [`has_tag_target_removals`](Self::has_tag_target_removals).
    pub fn is_target_removed_by_tag<'a, T>(
        &self,
        rule_tags: T,
        var: &VariableSpec,
        resolved_name: &str,
    ) -> bool
    where
        T: IntoIterator<Item = &'a str> + Clone,
    {
        self.removed_targets_by_tag.iter().any(|(tag, _, target)| {
            target_matches_resolved(var, target, resolved_name) && has_tag(rule_tags.clone(), tag)
        })
    }

    /// Whether a target exclusion of this rule, by id or by tag, names the
    /// variable of `var`.
    ///
    /// Only such an exclusion can take a value from that target, so this is
    /// asked once per target before any of its values is named. CRS 941010
    /// excludes `REQUEST_FILENAME` from a whole class of rules on almost every
    /// request; their other targets have nothing to compare.
    pub(crate) fn removes_from_variable<'a, T>(
        &self,
        rule_id: Option<&str>,
        rule_tags: T,
        var: &VariableSpec,
    ) -> bool
    where
        T: IntoIterator<Item = &'a str> + Clone,
    {
        self.removed_targets
            .iter()
            .any(|(r, target)| target.name == var.name && Some(r.as_str()) == rule_id)
            || self
                .removed_targets_by_tag
                .iter()
                .any(|(tag, _, target)| target.name == var.name && has_tag(rule_tags.clone(), tag))
    }

    /// Whether any target exclusion applies to this rule.
    ///
    /// Checked before the per-variable filter so the common case -- no
    /// exclusions at all -- costs one comparison rather than a scan per
    /// variable.
    pub fn has_target_removals(&self, rule_id: Option<&str>) -> bool {
        match rule_id {
            Some(id) => self.removed_targets.iter().any(|(r, _)| r == id),
            None => false,
        }
    }

    /// Whether one resolved value was excluded from this rule by
    /// `ctl:ruleRemoveTargetById`.
    ///
    /// Exclusion filters *values*, not variable specifications, because the
    /// shape CRS actually uses is a rule targeting a whole collection with an
    /// exclusion naming one member:
    ///
    /// ```text
    /// SecRule ARGS "@detectSQLi" "id:942100,..."
    /// ctl:ruleRemoveTargetById=942100;ARGS:json.token
    /// ```
    ///
    /// Dropping the spec would remove `ARGS` entirely and disable the rule;
    /// leaving it would exclude nothing. Only removing the one resolved value
    /// named `ARGS:json.token` does what the operator asked.
    ///
    /// `resolved_name` is the name the resolver produced, in `COLLECTION:key`
    /// form for collections and a bare name otherwise.
    pub fn is_target_removed(
        &self,
        rule_id: Option<&str>,
        var: &VariableSpec,
        resolved_name: &str,
    ) -> bool {
        let Some(id) = rule_id else {
            return false;
        };
        self.removed_targets
            .iter()
            .any(|(r, target)| r == id && target_matches_resolved(var, target, resolved_name))
    }

    /// Whether the request body should be parsed at all.
    pub fn request_body_access(&self) -> bool {
        self.request_body_access_with_default(true)
    }

    pub(crate) fn request_body_access_with_default(&self, default: bool) -> bool {
        self.request_body_access.unwrap_or(default)
    }

    /// `ctl:parseXmlIntoArgs` if a rule set it, else `SecParseXmlIntoArgs`.
    pub(crate) fn xml_args_with_default(&self, default: XmlArgsMode) -> XmlArgsMode {
        self.xml_args.unwrap_or(default)
    }

    /// Body processor forced by `ctl:requestBodyProcessor`, if any.
    pub fn request_body_processor(&self) -> Option<&str> {
        self.request_body_processor.as_deref()
    }
}

/// Whether a rule carrying `rule_tags` carries `tag`, compared exactly.
fn has_tag<'a>(rule_tags: impl IntoIterator<Item = &'a str>, tag: &str) -> bool {
    rule_tags.into_iter().any(|t| t == tag)
}

/// Whether a resolved value falls under the target named by a `ctl:` argument
/// such as `ARGS:bar` or `REQUEST_HEADERS`.
///
/// The target is parsed with the same parser used for rule variables so
/// collection names round-trip: SecLang writes `REQUEST_HEADERS` where the
/// enum variant renders as `RequestHeaders`, and comparing rendered names
/// would silently never match.
fn target_matches_resolved(var: &VariableSpec, target: &VariableSpec, resolved_name: &str) -> bool {
    if var.name != target.name {
        return false;
    }

    match &target.selection {
        // `ctl:...=ID;ARGS` excludes the whole collection from this rule.
        None => true,
        Some(Selection::Key(wanted)) => {
            // The target as the rule writes it, such as `XML://@*`, whose
            // values are named by their path.
            if matches!(&var.selection, Some(Selection::Key(key)) if key == wanted) {
                return true;
            }
            // The resolver names collection members `COLLECTION:key`. A bare
            // name means a scalar variable, which a keyed target cannot select.
            let Some((_, key)) = resolved_name.split_once(':') else {
                return false;
            };
            if header_keys_are_case_insensitive(var) {
                key.eq_ignore_ascii_case(wanted.as_str())
            } else {
                key == wanted.as_str()
            }
        }
        // A regex selection in a ctl: target is not something ModSecurity
        // accepts here; refuse rather than guess.
        Some(Selection::Regex(_)) => false,
    }
}

/// Whether member keys of this variable's collection compare case-insensitively.
///
/// Only the HTTP header collections do — the resolver looks those up with a
/// lowercased key. Argument names are case-sensitive in ModSecurity, and
/// matching them loosely would silently widen an exclusion beyond what the
/// operator wrote.
fn header_keys_are_case_insensitive(var: &VariableSpec) -> bool {
    matches!(
        var.name,
        crate::parser::VariableName::RequestHeaders | crate::parser::VariableName::ResponseHeaders
    )
}

/// Collect the unsupported `ctl:` directives in a set of actions.
///
/// Used at ruleset compile time so an operator learns at startup that a
/// directive will not take effect, rather than discovering it from a
/// bypassed rule in production.
pub fn unsupported_controls(
    actions: &[crate::parser::Action],
) -> Vec<(String, String, &'static str)> {
    let mut found = Vec::new();
    for action in actions {
        if let crate::parser::Action::Control(ctl) = action {
            if let CtlDirective::Unsupported {
                directive,
                value,
                reason,
            } = CtlDirective::parse(ctl)
            {
                found.push((directive, value, reason));
            }
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctl(directive: &str, value: &str) -> ControlAction {
        ControlAction {
            directive: directive.to_string(),
            value: value.to_string(),
        }
    }

    #[test]
    fn rule_engine_values_are_case_insensitive() {
        for (value, expected) in [
            ("Off", RuleEngineMode::Off),
            ("off", RuleEngineMode::Off),
            ("On", RuleEngineMode::On),
            ("DetectionOnly", RuleEngineMode::DetectionOnly),
            ("detectiononly", RuleEngineMode::DetectionOnly),
        ] {
            assert_eq!(
                CtlDirective::parse(&ctl("ruleEngine", value)),
                CtlDirective::RuleEngine(expected),
                "ruleEngine={value}"
            );
        }
    }

    #[test]
    fn parse_xml_into_args_values_are_case_insensitive() {
        for (value, expected) in [
            ("On", XmlArgsMode::On),
            ("off", XmlArgsMode::Off),
            ("OnlyArgs", XmlArgsMode::OnlyArgs),
            ("onlyargs", XmlArgsMode::OnlyArgs),
        ] {
            assert_eq!(
                CtlDirective::parse(&ctl("parseXmlIntoArgs", value)),
                CtlDirective::ParseXmlIntoArgs(expected),
                "parseXmlIntoArgs={value}"
            );
        }
        assert!(matches!(
            CtlDirective::parse(&ctl("parseXmlIntoArgs", "yes")),
            CtlDirective::Unsupported { .. }
        ));
    }

    #[test]
    fn directive_names_are_case_insensitive() {
        // CRS writes ctl:ruleRemoveById, but SecLang is not case sensitive here.
        assert!(matches!(
            CtlDirective::parse(&ctl("RULEREMOVEBYID", "1")),
            CtlDirective::RuleRemoveById(_)
        ));
    }

    #[test]
    fn single_ids_ranges_and_lists_all_parse() {
        let single = CtlDirective::parse(&ctl("ruleRemoveById", "942100"));
        assert_eq!(
            single,
            CtlDirective::RuleRemoveById(vec![RuleIdRange {
                start: 942100,
                end: 942100
            }])
        );

        let range = CtlDirective::parse(&ctl("ruleRemoveById", "942100-942999"));
        assert_eq!(
            range,
            CtlDirective::RuleRemoveById(vec![RuleIdRange {
                start: 942100,
                end: 942999
            }])
        );

        let list = CtlDirective::parse(&ctl("ruleRemoveById", "1,5-7"));
        assert_eq!(
            list,
            CtlDirective::RuleRemoveById(vec![
                RuleIdRange { start: 1, end: 1 },
                RuleIdRange { start: 5, end: 7 },
            ])
        );
    }

    #[test]
    fn an_inverted_range_is_rejected_rather_than_silently_empty() {
        // 999-1 matching nothing would look identical to a working exclusion.
        assert!(matches!(
            CtlDirective::parse(&ctl("ruleRemoveById", "999-1")),
            CtlDirective::Unsupported { .. }
        ));
    }

    #[test]
    fn ranges_match_ids_by_number_not_string() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl("ruleRemoveById", "942100-942999")));

        assert!(controls.is_rule_removed(Some("942100")));
        assert!(controls.is_rule_removed(Some("942500")));
        assert!(controls.is_rule_removed(Some("942999")));
        assert!(!controls.is_rule_removed(Some("943000")));
        // String comparison would place "9421000" inside the range.
        assert!(!controls.is_rule_removed(Some("9421000")));
        assert!(!controls.is_rule_removed(None));
    }

    #[test]
    fn removals_accumulate_but_engine_mode_is_replaced() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl("ruleRemoveById", "1")));
        controls.apply(CtlDirective::parse(&ctl("ruleRemoveById", "2")));
        assert!(controls.is_rule_removed(Some("1")));
        assert!(controls.is_rule_removed(Some("2")));

        controls.apply(CtlDirective::parse(&ctl("ruleEngine", "Off")));
        controls.apply(CtlDirective::parse(&ctl("ruleEngine", "DetectionOnly")));
        assert_eq!(
            controls.engine_mode(RuleEngineMode::On),
            RuleEngineMode::DetectionOnly
        );
    }

    #[test]
    fn engine_mode_defers_to_the_ruleset_when_unset() {
        let controls = TransactionControls::default();
        assert_eq!(
            controls.engine_mode(RuleEngineMode::DetectionOnly),
            RuleEngineMode::DetectionOnly
        );
    }

    #[test]
    fn remove_target_requires_both_halves() {
        assert_eq!(
            CtlDirective::parse(&ctl("ruleRemoveTargetById", "942100;ARGS:token")),
            CtlDirective::RuleRemoveTargetById {
                rule_id: "942100".to_string(),
                target: "ARGS:token".to_string(),
            }
        );
        for bad in ["942100", "942100;", ";ARGS:token", ""] {
            assert!(
                matches!(
                    CtlDirective::parse(&ctl("ruleRemoveTargetById", bad)),
                    CtlDirective::Unsupported { .. }
                ),
                "{bad:?} should not parse"
            );
        }
    }

    #[test]
    fn target_matching_uses_seclang_names() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl(
            "ruleRemoveTargetById",
            "1;REQUEST_HEADERS:User-Agent",
        )));

        let var = crate::parser::parse_single_variable("REQUEST_HEADERS:User-Agent").unwrap();
        assert!(controls.is_target_removed(Some("1"), &var, "REQUEST_HEADERS:User-Agent"));
        // Same target, different rule.
        assert!(!controls.is_target_removed(Some("2"), &var, "REQUEST_HEADERS:User-Agent"));

        let other = crate::parser::parse_single_variable("REQUEST_HEADERS:Referer").unwrap();
        assert!(!controls.is_target_removed(Some("1"), &other, "REQUEST_HEADERS:Referer"));

        // Header keys are case insensitive.
        assert!(controls.is_target_removed(Some("1"), &var, "REQUEST_HEADERS:user-agent"));
    }

    /// The shape CRS actually uses: the rule targets a whole collection and
    /// the exclusion names one member. Matching on the specification alone
    /// cannot express this -- the spec is `ARGS` either way -- so the resolved
    /// value name is what decides.
    #[test]
    fn a_keyed_target_excludes_one_member_of_a_collection_rule() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl(
            "ruleRemoveTargetById",
            "942100;ARGS:json.token",
        )));

        let whole_args = crate::parser::parse_single_variable("ARGS").unwrap();
        assert!(controls.is_target_removed(Some("942100"), &whole_args, "ARGS:json.token"));
        assert!(!controls.is_target_removed(Some("942100"), &whole_args, "ARGS:json.query"));
    }

    /// Argument names are case sensitive in ModSecurity, unlike header names.
    /// Matching them loosely would widen an exclusion past what was written.
    #[test]
    fn argument_keys_are_matched_case_sensitively() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl(
            "ruleRemoveTargetById",
            "1;ARGS:Token",
        )));

        let args = crate::parser::parse_single_variable("ARGS").unwrap();
        assert!(controls.is_target_removed(Some("1"), &args, "ARGS:Token"));
        assert!(!controls.is_target_removed(Some("1"), &args, "ARGS:token"));
    }

    /// A keyed target cannot select a scalar variable, which has no members.
    #[test]
    fn a_keyed_target_does_not_match_a_scalar_variable() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl(
            "ruleRemoveTargetById",
            "1;REQUEST_URI:x",
        )));

        let uri = crate::parser::parse_single_variable("REQUEST_URI").unwrap();
        assert!(!controls.is_target_removed(Some("1"), &uri, "REQUEST_URI"));
    }

    #[test]
    fn an_unkeyed_target_excludes_the_whole_collection() {
        let mut controls = TransactionControls::default();
        controls.apply(CtlDirective::parse(&ctl("ruleRemoveTargetById", "1;ARGS")));

        // Naming the collection with no key excludes every member of it, for
        // a rule targeting the collection or any single member.
        let whole = crate::parser::parse_single_variable("ARGS").unwrap();
        assert!(controls.is_target_removed(Some("1"), &whole, "ARGS:token"));
        assert!(controls.is_target_removed(Some("1"), &whole, "ARGS:anything"));

        let keyed = crate::parser::parse_single_variable("ARGS:token").unwrap();
        assert!(controls.is_target_removed(Some("1"), &keyed, "ARGS:token"));

        // A different collection is untouched.
        let cookies = crate::parser::parse_single_variable("REQUEST_COOKIES").unwrap();
        assert!(!controls.is_target_removed(Some("1"), &cookies, "REQUEST_COOKIES:token"));
    }

    #[test]
    fn remove_by_tag_parses_and_requires_a_tag() {
        assert_eq!(
            CtlDirective::parse(&ctl("ruleRemoveByTag", "OWASP_CRS")),
            CtlDirective::RuleRemoveByTag("OWASP_CRS".to_string())
        );
        assert!(matches!(
            CtlDirective::parse(&ctl("ruleRemoveByTag", "  ")),
            CtlDirective::Unsupported { .. }
        ));
    }

    #[test]
    fn remove_target_by_tag_requires_both_halves() {
        assert_eq!(
            CtlDirective::parse(&ctl(
                "ruleRemoveTargetByTag",
                "xss-perf-disable;REQUEST_FILENAME"
            )),
            CtlDirective::RuleRemoveTargetByTag {
                tag: "xss-perf-disable".to_string(),
                target: "REQUEST_FILENAME".to_string(),
            }
        );
        for bad in [
            "xss-perf-disable",
            "xss-perf-disable;",
            ";REQUEST_FILENAME",
            "",
        ] {
            assert!(
                matches!(
                    CtlDirective::parse(&ctl("ruleRemoveTargetByTag", bad)),
                    CtlDirective::Unsupported { .. }
                ),
                "{bad:?} should not parse"
            );
        }
    }

    #[test]
    fn tag_removal_matches_tags_exactly_and_accumulates() {
        let mut controls = TransactionControls::default();
        assert!(!controls.is_rule_removed_by_tag(["OWASP_CRS"]));

        controls.apply(CtlDirective::parse(&ctl("ruleRemoveByTag", "OWASP_CRS")));
        controls.apply(CtlDirective::parse(&ctl("ruleRemoveByTag", "attack-xss")));

        assert!(controls.is_rule_removed_by_tag(["application-multi", "OWASP_CRS"]));
        assert!(controls.is_rule_removed_by_tag(["attack-xss"]));
        // Exact, case-sensitive: no prefix, substring or case folding.
        assert!(!controls.is_rule_removed_by_tag(["OWASP_CRS/attack-xss"]));
        assert!(!controls.is_rule_removed_by_tag(["owasp_crs"]));
        assert!(!controls.is_rule_removed_by_tag(std::iter::empty::<&str>()));
    }

    #[test]
    fn tag_target_removal_applies_only_to_rules_with_the_tag() {
        let mut controls = TransactionControls::default();
        assert!(!controls.has_tag_target_removals(["xss-perf-disable"]));

        controls.apply(CtlDirective::parse(&ctl(
            "ruleRemoveTargetByTag",
            "xss-perf-disable;REQUEST_FILENAME",
        )));
        // Firing again (CRS does, on every request) does not duplicate it.
        controls.apply(CtlDirective::parse(&ctl(
            "ruleRemoveTargetByTag",
            "xss-perf-disable;REQUEST_FILENAME",
        )));
        assert_eq!(controls.removed_targets_by_tag.len(), 1);

        let xss = ["attack-xss", "xss-perf-disable"];
        let sqli = ["attack-sqli"];
        assert!(controls.has_tag_target_removals(xss));
        assert!(!controls.has_tag_target_removals(sqli));

        let filename = crate::parser::parse_single_variable("REQUEST_FILENAME").unwrap();
        let uri = crate::parser::parse_single_variable("REQUEST_URI").unwrap();
        assert!(controls.is_target_removed_by_tag(xss, &filename, "REQUEST_FILENAME"));
        assert!(!controls.is_target_removed_by_tag(xss, &uri, "REQUEST_URI"));
        assert!(!controls.is_target_removed_by_tag(sqli, &filename, "REQUEST_FILENAME"));
    }

    #[test]
    fn unimplemented_features_are_reported_not_accepted() {
        // The whole point: a directive this engine cannot honour must not look
        // like it worked.
        for (directive, value) in [
            ("requestBodyProcessor", "YAML"),
            ("auditEngine", "invalid"),
            ("auditLogParts", "+INVALID"),
            ("forceRequestBodyVariable", "Maybe"),
        ] {
            assert!(
                matches!(
                    CtlDirective::parse(&ctl(directive, value)),
                    CtlDirective::Unsupported { .. }
                ),
                "ctl:{directive}={value} should be reported as unsupported"
            );
        }
    }

    #[test]
    fn implemented_body_processors_are_accepted() {
        for value in [
            "URLENCODED",
            "urlencoded",
            "MULTIPART",
            "JSON",
            "json",
            "XML",
            "xml",
        ] {
            assert!(
                matches!(
                    CtlDirective::parse(&ctl("requestBodyProcessor", value)),
                    CtlDirective::RequestBodyProcessor(_)
                ),
                "ctl:requestBodyProcessor={value} should be accepted"
            );
        }
    }

    #[test]
    fn force_request_body_variable_is_accepted() {
        for (value, expected) in [("On", true), ("on", true), ("Off", false)] {
            assert_eq!(
                CtlDirective::parse(&ctl("forceRequestBodyVariable", value)),
                CtlDirective::ForceRequestBodyVariable(expected),
                "forceRequestBodyVariable={value}"
            );
        }
    }

    #[test]
    fn body_access_defaults_to_on() {
        let mut controls = TransactionControls::default();
        assert!(controls.request_body_access());

        controls.apply(CtlDirective::parse(&ctl("requestBodyAccess", "Off")));
        assert!(!controls.request_body_access());
    }
}
