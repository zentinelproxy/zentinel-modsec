//! Directive types for ModSecurity configuration.

use super::{Action, OperatorSpec, VariableSpec};
use crate::error::SourceLocation;
use std::path::PathBuf;

/// A parsed ModSecurity directive.
#[derive(Debug, Clone)]
pub enum Directive {
    /// SecRule directive - the main rule type.
    SecRule(SecRule),
    /// SecAction directive - actions without matching.
    SecAction(SecAction),
    /// SecMarker directive - named marker for skipAfter.
    SecMarker(SecMarker),
    /// SecRuleEngine directive - enable/disable rules.
    SecRuleEngine(RuleEngineMode),
    /// SecDefaultAction directive - default actions for rules.
    SecDefaultAction(Vec<Action>),
    /// SecRuleRemoveById directive - remove rules by ID or ID range.
    SecRuleRemoveById(Vec<RuleIdSelector>),
    /// SecRuleRemoveByTag directive - remove rules carrying this exact tag.
    SecRuleRemoveByTag(String),
    /// SecRuleRemoveByMsg directive - remove rules with this exact message.
    SecRuleRemoveByMsg(String),
    /// SecRuleUpdateTargetById directive - update rule targets (CRS exclusions).
    SecRuleUpdateTargetById(UpdateTargetById),
    /// SecRuleUpdateTargetByTag directive - update the targets of the rules
    /// carrying this exact tag.
    SecRuleUpdateTargetByTag(UpdateTargetByMetadata),
    /// SecRuleUpdateTargetByMsg directive - update the targets of the rules
    /// with this exact message.
    SecRuleUpdateTargetByMsg(UpdateTargetByMetadata),
    /// SecRuleUpdateActionById directive - run more actions with a rule.
    SecRuleUpdateActionById {
        /// ID of the rule whose actions are being amended.
        id: u64,
        /// Actions to run with that rule, as ModSecurity v3 runs them.
        actions: Vec<Action>,
    },
    /// SecRequestBodyAccess directive.
    SecRequestBodyAccess(bool),
    /// SecResponseBodyAccess directive.
    SecResponseBodyAccess(bool),
    /// SecRequestBodyLimit directive.
    SecRequestBodyLimit(usize),
    /// SecResponseBodyLimit directive.
    SecResponseBodyLimit(usize),
    /// Action when the request body exceeds its limit.
    SecRequestBodyLimitAction(BodyLimitAction),
    /// Action when the response body exceeds its limit.
    SecResponseBodyLimitAction(BodyLimitAction),
    /// Response media types eligible for inspection.
    SecResponseBodyMimeType(Vec<String>),
    /// Clear the configured response media types.
    SecResponseBodyMimeTypesClear,
    /// SecParseXmlIntoArgs directive - whether the XML body processor adds
    /// the document's leaf elements to `ARGS`.
    SecParseXmlIntoArgs(XmlArgsMode),
    /// SecComponentSignature directive - a name for the rule set's
    /// components, which v3 writes into the audit log.
    SecComponentSignature(String),
    /// SecUnicodeMapFile directive - the unicode map `t:urlDecodeUni`
    /// consults.
    SecUnicodeMapFile(UnicodeMapFile),
    /// Include directive - include another file.
    Include(PathBuf),
    /// Unknown directive (logged and skipped).
    Unknown(String),
}

/// A parsed `SecUnicodeMapFile <file> <code page>` directive.
#[derive(Debug, Clone)]
pub struct UnicodeMapFile {
    /// The map file, resolved as a `@pmFromFile` file is.
    pub path: PathBuf,
    /// The code page whose section of the file is read.
    pub code_page: f64,
    /// Source location for diagnostics.
    pub location: SourceLocation,
}

/// A rule ID selector: a single ID or an inclusive ID range.
///
/// ModSecurity accepts both forms in `SecRuleRemoveById` and
/// `SecRuleUpdateTargetById` (e.g. `942100` or `942100-942199`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleIdSelector {
    /// A single rule ID.
    Single(u64),
    /// An inclusive range of rule IDs.
    Range(u64, u64),
}

impl RuleIdSelector {
    /// Check whether a rule ID matches this selector.
    pub fn matches(&self, id: u64) -> bool {
        match *self {
            Self::Single(s) => id == s,
            Self::Range(start, end) => (start..=end).contains(&id),
        }
    }
}

/// A parsed `SecRuleUpdateTargetById` directive.
///
/// Per ModSecurity semantics:
/// - positive targets (`ARGS:foo`) are appended to the rule's variable list
///   (or replace `replaced` when a third argument is given);
/// - `!`-prefixed targets (`!ARGS:password`) add a target exclusion so that
///   the named variable is no longer inspected by the rule.
#[derive(Debug, Clone)]
pub struct UpdateTargetById {
    /// The rule IDs (or ranges) to update.
    pub ids: Vec<RuleIdSelector>,
    /// Positive targets to append (or to substitute for `replaced`).
    pub additions: Vec<VariableSpec>,
    /// Target exclusions (the text after `!`, e.g. `ARGS:password`).
    pub exclusions: Vec<String>,
    /// Optional target to replace (third directive argument).
    pub replaced: Option<String>,
    /// Source location for diagnostics.
    pub location: SourceLocation,
}

/// A parsed `SecRuleUpdateTargetByTag` or `SecRuleUpdateTargetByMsg`
/// directive.
///
/// ModSecurity v3 takes one list of targets after the selector
/// (`seclang-parser.yy`): additions and `!`-prefixed exclusions, as in
/// [`UpdateTargetById`], but no target to replace.
#[derive(Debug, Clone)]
pub struct UpdateTargetByMetadata {
    /// The tag or message of the rules to update, compared exactly.
    pub value: String,
    /// Positive targets to append.
    pub additions: Vec<VariableSpec>,
    /// Target exclusions (the text after `!`, e.g. `ARGS:password`).
    pub exclusions: Vec<String>,
    /// Source location for diagnostics.
    pub location: SourceLocation,
}

/// A SecRule directive.
#[derive(Debug, Clone)]
pub struct SecRule {
    /// Variables to inspect.
    pub variables: Vec<VariableSpec>,
    /// Operator to apply.
    pub operator: OperatorSpec,
    /// Actions to execute on match.
    pub actions: Vec<Action>,
    /// Source location for error reporting.
    pub location: SourceLocation,
}

/// A SecAction directive.
#[derive(Debug, Clone)]
pub struct SecAction {
    /// Actions to execute.
    pub actions: Vec<Action>,
    /// Source location for error reporting.
    pub location: SourceLocation,
}

/// A SecMarker directive.
#[derive(Debug, Clone)]
pub struct SecMarker {
    /// Marker name.
    pub name: String,
}

/// Rule engine mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RuleEngineMode {
    /// Rules are enabled and will block.
    On,
    /// Rules are disabled.
    #[default]
    Off,
    /// Rules are enabled but will only log, not block.
    DetectionOnly,
}

impl SecRule {
    /// Check if this rule has the chain action.
    pub fn is_chained(&self) -> bool {
        self.actions
            .iter()
            .any(|a| matches!(a, Action::Flow(super::FlowAction::Chain)))
    }

    /// Get the rule ID if present.
    pub fn id(&self) -> Option<u64> {
        for action in &self.actions {
            if let Action::Metadata(super::MetadataAction::Id(id)) = action {
                return Some(*id);
            }
        }
        None
    }

    /// Get the phase for this rule (defaults to 2).
    pub fn phase(&self) -> u8 {
        for action in &self.actions {
            if let Action::Metadata(super::MetadataAction::Phase(phase)) = action {
                return *phase;
            }
        }
        2 // Default phase is 2 (request body)
    }
}

/// `SecParseXmlIntoArgs` and `ctl:parseXmlIntoArgs`: whether, and how, the
/// XML body processor puts the document into `ARGS`, as ModSecurity v3 does
/// (`request_body_processor/xml.cc`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum XmlArgsMode {
    /// The document is only in `XML:`, v3's default.
    #[default]
    Off,
    /// The document is in `XML:`, and its leaf elements are in `ARGS`.
    On,
    /// The leaf elements are in `ARGS`, and `XML:` is empty.
    OnlyArgs,
}

impl XmlArgsMode {
    /// `On`, `Off` or `OnlyArgs`, compared without case as v3's scanner does.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            "onlyargs" => Some(Self::OnlyArgs),
            _ => None,
        }
    }
}

/// What to do with a body exceeding its configured size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyLimitAction {
    /// Raise an intervention when the rule engine is enabled.
    Reject,
    /// Inspect only the prefix fitting within the limit.
    ProcessPartial,
}
