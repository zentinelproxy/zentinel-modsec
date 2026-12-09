//! Action system for ModSecurity rule execution.

mod data;
mod disruptive;
mod flow;
mod metadata;

pub use data::*;
pub use disruptive::*;
pub use flow::*;
pub use metadata::*;

use crate::parser::{
    Action, ControlAction, DataAction, DisruptiveAction, FlowAction, LoggingAction, MetadataAction,
    SetVarValue,
};

/// Result of action execution.
#[derive(Debug, Clone)]
pub struct ActionResult {
    /// Whether to stop processing (disruptive action taken).
    pub disruptive: Option<DisruptiveOutcome>,
    /// Flow control modifications.
    pub flow: FlowOutcome,
    /// Variables to set.
    pub setvar_ops: Vec<SetVarOp>,
    /// Captures from regex.
    pub captures: Vec<String>,
    /// Metadata collected.
    pub metadata: RuleMetadata,
    /// `ctl:` directives to apply to the transaction.
    ///
    /// Collected rather than applied here: they change engine state that lives
    /// on the transaction, which this function has no access to.
    pub control_ops: Vec<ControlAction>,
}

impl Default for ActionResult {
    fn default() -> Self {
        Self {
            disruptive: None,
            flow: FlowOutcome::Continue,
            setvar_ops: Vec::new(),
            captures: Vec::new(),
            metadata: RuleMetadata::default(),
            control_ops: Vec::new(),
        }
    }
}

/// Outcome of a disruptive action.
#[derive(Debug, Clone)]
pub enum DisruptiveOutcome {
    /// Deny the request with status code.
    Deny(u16),
    /// Block (defer to SecRuleEngine).
    Block,
    /// Allow the request.
    Allow,
    /// Redirect to URL.
    Redirect(String),
    /// Pass (continue but mark as matched).
    Pass,
    /// Drop the connection.
    Drop,
}

/// Flow control outcome.
#[derive(Debug, Clone, PartialEq)]
pub enum FlowOutcome {
    /// Continue normal processing.
    Continue,
    /// Chain to next rule.
    Chain,
    /// Skip N rules.
    Skip(u32),
    /// Skip to marker.
    SkipAfter(String),
}

/// Variable set operation.
#[derive(Debug, Clone)]
pub struct SetVarOp {
    /// Collection name (usually "TX").
    pub collection: String,
    /// Variable name.
    pub name: String,
    /// Operation to perform.
    pub operation: SetVarOperation,
}

/// Type of setvar operation.
#[derive(Debug, Clone)]
pub enum SetVarOperation {
    /// Set to value.
    Set(String),
    /// Increment by value.
    Increment(i64),
    /// Decrement by value.
    Decrement(i64),
    /// Delete the variable.
    Delete,
    /// Raw right-hand side with `%{...}` macros, resolved by the transaction.
    Macro(String),
}

/// Metadata from a rule.
#[derive(Debug, Clone, Default)]
pub struct RuleMetadata {
    /// Rule ID.
    pub id: Option<String>,
    /// Rule message.
    pub msg: Option<String>,
    /// Log message.
    pub logdata: Option<String>,
    /// Severity (0-7).
    pub severity: Option<u8>,
    /// Tags.
    pub tags: Vec<String>,
    /// Maturity level.
    pub maturity: Option<u8>,
    /// Accuracy level.
    pub accuracy: Option<u8>,
    /// Revision.
    pub rev: Option<String>,
    /// Version.
    pub ver: Option<String>,
    /// Whether the rule's match leaves no message, as v3's `m_saveMessage`
    /// cleared: set by `nolog` and `noauditlog`, cleared by `log` and
    /// `auditlog`, the last of them written deciding.
    pub nolog: bool,
    /// `noauditlog`: the rule's message is not for the audit log, as v3's
    /// `m_noAuditLog`; cleared by `auditlog`.
    pub no_audit_log: bool,
}

/// Execute actions and collect results.
pub fn execute_actions(
    actions: &[Action],
    matched_value: Option<&str>,
    captures: &[String],
) -> ActionResult {
    let mut result = execute_actions_without_metadata(actions, matched_value);
    result.captures = captures.to_vec();
    result.metadata = rule_metadata(actions);
    result
}

/// The metadata a rule's actions carry: `id`, `msg`, `tag` and the rest.
pub fn rule_metadata(actions: &[Action]) -> RuleMetadata {
    rule_metadata_after_defaults(&[], actions)
}

/// [`rule_metadata`] for a rule that runs the logging actions of `defaults`
/// before its own, as a `SecAction` runs its phase's `SecDefaultAction`.
pub(crate) fn rule_metadata_after_defaults(
    defaults: &[Action],
    actions: &[Action],
) -> RuleMetadata {
    let mut metadata = RuleMetadata::default();
    apply_logging(defaults, &mut metadata);
    for action in actions {
        match action {
            Action::Metadata(m) => execute_metadata(m, &mut metadata),
            Action::Logging(l) => execute_logging(l, &mut metadata),
            _ => {}
        }
    }
    metadata
}

/// Run the logging actions among `actions` on `metadata`, in order.
pub(crate) fn apply_logging(actions: &[Action], metadata: &mut RuleMetadata) {
    for action in actions {
        if let Action::Logging(l) = action {
            execute_logging(l, metadata);
        }
    }
}

/// Execute actions, leaving [`ActionResult::metadata`] empty.
///
/// Metadata is only read when a rule intervenes, and copying a rule's message
/// and tags for every match costs more than the rest of this function.
/// [`rule_metadata`] collects it when it is wanted.
pub fn execute_actions_without_metadata(
    actions: &[Action],
    matched_value: Option<&str>,
) -> ActionResult {
    let mut result = ActionResult::default();

    for action in actions {
        match action {
            Action::Disruptive(d) => {
                result.disruptive = Some(execute_disruptive(d));
            }
            Action::Flow(f) => {
                result.flow = execute_flow(f);
            }
            Action::Data(d) => {
                execute_data(d, &mut result, matched_value);
            }
            Action::Metadata(_) | Action::Logging(_) => {
                // Collected by `rule_metadata`.
            }
            Action::Control(ctl) => {
                // Applied by the transaction after this returns: ctl: changes
                // per-transaction state, which is not reachable from here.
                result.control_ops.push(ctl.clone());
            }
            Action::Transformation(_) => {
                // Transformations are applied during variable resolution, not execution
            }
        }
    }

    // `status` names the response status of a rule that denies. `block` denies
    // here, so it takes the status too; without one it keeps the default.
    if let Some(status) = named_status(actions) {
        if matches!(
            result.disruptive,
            Some(DisruptiveOutcome::Deny(_) | DisruptiveOutcome::Block)
        ) {
            result.disruptive = Some(DisruptiveOutcome::Deny(status));
        }
    }

    result
}

/// The response status the last `status` action of a rule names.
pub(crate) fn named_status(actions: &[Action]) -> Option<u16> {
    actions.iter().rev().find_map(|action| match action {
        Action::Metadata(MetadataAction::Status(status)) => Some(*status),
        _ => None,
    })
}

/// Execute a disruptive action.
fn execute_disruptive(action: &DisruptiveAction) -> DisruptiveOutcome {
    match action {
        DisruptiveAction::Deny => DisruptiveOutcome::Deny(403),
        DisruptiveAction::Block => DisruptiveOutcome::Block,
        DisruptiveAction::Allow | DisruptiveAction::AllowPhase | DisruptiveAction::AllowRequest => {
            DisruptiveOutcome::Allow
        }
        DisruptiveAction::Pass => DisruptiveOutcome::Pass,
        DisruptiveAction::Drop => DisruptiveOutcome::Drop,
        DisruptiveAction::Redirect(url) => DisruptiveOutcome::Redirect(url.clone()),
    }
}

/// Execute a flow action.
fn execute_flow(action: &FlowAction) -> FlowOutcome {
    match action {
        FlowAction::Chain => FlowOutcome::Chain,
        FlowAction::Skip(n) => FlowOutcome::Skip(*n),
        FlowAction::SkipAfter(marker) => FlowOutcome::SkipAfter(marker.clone()),
        FlowAction::MultiMatch => FlowOutcome::Continue, // MultiMatch affects matching, not post-match flow
    }
}

/// Execute a data action.
fn execute_data(action: &DataAction, result: &mut ActionResult, _matched_value: Option<&str>) {
    match action {
        DataAction::Capture => {
            // Captures are already populated from regex match
        }
        DataAction::SetVar(spec) => {
            let op = match &spec.value {
                SetVarValue::String(v) => SetVarOperation::Set(v.clone()),
                SetVarValue::Int(v) => SetVarOperation::Set(v.to_string()),
                SetVarValue::Increment(v) => SetVarOperation::Increment(*v),
                SetVarValue::Decrement(v) => SetVarOperation::Decrement(*v),
                SetVarValue::Delete => SetVarOperation::Delete,
                SetVarValue::Macro(s) => SetVarOperation::Macro(s.clone()),
            };
            result.setvar_ops.push(SetVarOp {
                collection: spec.collection.clone(),
                name: spec.key.clone(),
                operation: op,
            });
        }
        DataAction::InitCol { .. } => {
            // Collection initialization not implemented yet
        }
        DataAction::SetUid(_) => {
            // User ID setting not implemented yet
        }
        DataAction::SetSid(_) => {
            // Session ID setting not implemented yet
        }
        DataAction::ExpireVar { .. } => {
            // Variable expiration not implemented yet
        }
        DataAction::DeprecateVar(_) => {
            // Variable deprecation not implemented yet
        }
        DataAction::Exec(_) => {
            // Script execution not implemented
        }
        DataAction::Prepend(_) | DataAction::Append(_) => {
            // Response body modification not implemented
        }
    }
}

/// Execute a metadata action.
fn execute_metadata(action: &MetadataAction, metadata: &mut RuleMetadata) {
    match action {
        MetadataAction::Id(id) => {
            metadata.id = Some(id.to_string());
        }
        MetadataAction::Phase(_) => {
            // Phase is handled at rule level
        }
        MetadataAction::Msg(msg) => {
            metadata.msg = Some(msg.clone());
        }
        MetadataAction::Severity(sev) => {
            metadata.severity = Some(*sev);
        }
        MetadataAction::Tag(tag) => {
            metadata.tags.push(tag.clone());
        }
        MetadataAction::Maturity(m) => {
            metadata.maturity = Some(*m);
        }
        MetadataAction::Accuracy(a) => {
            metadata.accuracy = Some(*a);
        }
        MetadataAction::Rev(rev) => {
            metadata.rev = Some(rev.clone());
        }
        MetadataAction::Ver(ver) => {
            metadata.ver = Some(ver.clone());
        }
        MetadataAction::LogData(data) => {
            metadata.logdata = Some(data.clone());
        }
        MetadataAction::Status(_) => {
            // Applied to the disruptive action by `execute_actions_without_metadata`.
        }
    }
}

/// Execute a logging action, as v3's `Log`, `NoLog`, `AuditLog` and
/// `NoAuditLog::evaluate` do (`src/actions/log.cc`, `no_log.cc`,
/// `audit_log.cc`, `no_audit_log.cc`): `auditlog` and `noauditlog` set whether
/// the match leaves a message as `log` and `nolog` do. Writing the audit log is
/// the embedding application's.
fn execute_logging(action: &LoggingAction, metadata: &mut RuleMetadata) {
    match action {
        LoggingAction::Log => metadata.nolog = false,
        LoggingAction::NoLog => metadata.nolog = true,
        LoggingAction::AuditLog => {
            metadata.nolog = false;
            metadata.no_audit_log = false;
        }
        LoggingAction::NoAuditLog => {
            metadata.nolog = true;
            metadata.no_audit_log = true;
        }
        LoggingAction::SanitiseMatched | LoggingAction::SanitizeMatched => {
            // Sanitization not implemented yet
        }
        LoggingAction::SanitiseArg(_)
        | LoggingAction::SanitiseRequestHeader(_)
        | LoggingAction::SanitiseResponseHeader(_) => {
            // Sanitization not implemented yet
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::{Action, DisruptiveAction, MetadataAction};

    #[test]
    fn test_execute_deny() {
        let actions = vec![Action::Disruptive(DisruptiveAction::Deny)];
        let result = execute_actions(&actions, None, &[]);
        assert!(matches!(
            result.disruptive,
            Some(DisruptiveOutcome::Deny(403))
        ));
    }

    #[test]
    fn test_execute_metadata() {
        let actions = vec![
            Action::Metadata(MetadataAction::Id(12345)),
            Action::Metadata(MetadataAction::Msg("Test rule".to_string())),
            Action::Metadata(MetadataAction::Severity(2)),
            Action::Metadata(MetadataAction::Tag("attack-sqli".to_string())),
        ];
        let result = execute_actions(&actions, None, &[]);
        assert_eq!(result.metadata.id, Some("12345".to_string()));
        assert_eq!(result.metadata.msg, Some("Test rule".to_string()));
        assert_eq!(result.metadata.severity, Some(2));
        assert_eq!(result.metadata.tags, vec!["attack-sqli".to_string()]);
    }
}
