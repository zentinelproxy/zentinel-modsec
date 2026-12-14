//! SecRule parser module.
//!
//! This module handles parsing of ModSecurity configuration directives including:
//! - SecRule: The main rule directive
//! - SecAction: Actions without matching
//! - SecMarker: Named markers for skipAfter
//! - SecRuleEngine: Enable/disable rule processing
//! - Include: File inclusion
//!
//! ## SecRule Syntax
//!
//! ```text
//! SecRule VARIABLES "OPERATOR" "ACTIONS"
//! ```
//!
//! Where:
//! - VARIABLES: Comma-separated list of variables to inspect
//! - OPERATOR: Pattern to match (e.g., @rx, @contains)
//! - ACTIONS: Comma-separated list of actions (e.g., id:1,deny,log)

mod action;
mod directive;
mod lexer;
mod operator;
mod variable;

pub use action::{
    parse_actions, Action, ControlAction, DataAction, DisruptiveAction, FlowAction, LoggingAction,
    MetadataAction, SetVarSpec, SetVarValue,
};
pub use directive::{
    BodyLimitAction, Directive, RuleEngineMode, RuleIdSelector, SecAction, SecMarker, SecRule,
    UnicodeMapFile, UpdateTargetById, UpdateTargetByMetadata, XmlArgsMode,
};
pub use lexer::{Lexer, Token, TokenKind};
pub use operator::{OperatorName, OperatorSpec};
pub(crate) use variable::parse_single_variable;
pub use variable::{Selection, TargetExclusion, VariableName, VariableSpec, XmlTarget};

use crate::error::{Error, Result, SourceLocation};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

// How deeply Include directives may nest. ModSecurity v3 has no limit; the
// number is the one Coraza uses, applied to nesting so that any number of
// sibling includes stays loadable.
const MAX_INCLUDE_DEPTH: usize = 100;

/// What the application that loads a configuration decides about it: where
/// the files it names are, and what a directive that is the application's
/// own means. Called only while a configuration is parsed.
///
/// An application that keeps its rules somewhere other than under the
/// paths they are written with, in an archive or a staging directory,
/// resolves them here, and one with directives of its own takes them
/// instead of having them skipped with a warning.
pub trait ParserHost: Send + Sync {
    /// A file is about to be parsed with these contents: one given to
    /// [`Parser::parse_file`] or [`Parser::parse_glob`], or included. An
    /// application can keep the source of its rules without reading the
    /// files again.
    fn parsed_file(&self, _path: &Path, _contents: &str) {}

    /// The files an `Include` operand names, in the order to read them.
    /// `declaring_file` is the file the directive is in, or `None` for one
    /// in a string. The default uses the parser's normal working-directory-first
    /// include resolution, then tries beside the declaring file.
    fn includes(&self, declaring_file: Option<&Path>, operand: &Path) -> Result<Vec<PathBuf>> {
        let mut parser = Parser::new();
        parser.location.file = declaring_file.map(Path::to_path_buf);
        parser
            .resolve_include(&operand.to_string_lossy())
            .map(|(_, files)| files)
    }

    /// The file a `@pmFromFile` or `@ipMatchFromFile` operand or a
    /// `SecUnicodeMapFile` directive names. `declaring_file` is the file the
    /// rule or directive is in. The default tries a relative path beside that
    /// file when it exists, otherwise retains the operand.
    fn data_file(&self, declaring_file: Option<&Path>, operand: &Path) -> Result<PathBuf> {
        Ok(resolve_data_file(declaring_file, operand))
    }

    /// A directive the parser does not know, with the rest of its line.
    /// `Ok` accepts it as the application's own; an error fails the parse,
    /// and should name `location`. As the parser learns additional directives,
    /// they stop reaching this callback; it only receives unrecognized names.
    fn unknown_directive(
        &self,
        name: &str,
        argument: &str,
        location: &SourceLocation,
    ) -> Result<()>;
}

/// Parser for ModSecurity configuration files.
pub struct Parser {
    /// Who resolves files and takes unknown directives, if not the parser.
    host: Option<Arc<dyn ParserHost>>,
    /// Parsed directives.
    directives: Vec<Directive>,
    /// Canonical paths of the included files currently being read, outermost
    /// first.
    include_stack: Vec<PathBuf>,
    /// Current source location for error reporting.
    location: SourceLocation,
    /// Default actions to apply to rules, keyed by the phase they configure.
    ///
    /// `SecDefaultAction` is per-phase in ModSecurity -- CRS issues one for
    /// each of the five phases -- so a single flat list would let the last
    /// directive parsed govern every phase.
    default_actions: HashMap<u8, Vec<Action>>,
    /// The phase of the chain the next `SecRule` continues, if the last one
    /// asked for `chain`. v3 gives a link its starter's phase as it is added
    /// (`Driver::addSecRule`, `src/parser/driver.cc`), so a link inherits
    /// that phase's defaults.
    open_chain_phase: Option<u8>,
}

impl Parser {
    /// Create a new parser.
    pub fn new() -> Self {
        Self {
            host: None,
            directives: Vec::new(),
            include_stack: Vec::new(),
            location: SourceLocation::default(),
            default_actions: HashMap::new(),
            open_chain_phase: None,
        }
    }

    /// Leave the files a configuration names and the directives the parser
    /// does not know to `host`.
    pub fn with_host(mut self, host: Arc<dyn ParserHost>) -> Self {
        self.host = Some(host);
        self
    }

    /// Append one caller-supplied source atomically. Included files participate
    /// in the same append, so rollback only needs a single checkpoint.
    fn try_append(&mut self, parse: impl FnOnce(&mut Self) -> Result<()>) -> Result<()> {
        let count = self.directives.len();
        let defaults = self.default_actions.clone();
        let open_chain_phase = self.open_chain_phase;
        let location = self.location.clone();
        if let Err(error) = parse(self) {
            self.directives.truncate(count);
            self.default_actions = defaults;
            self.open_chain_phase = open_chain_phase;
            self.location = location;
            return Err(error);
        }
        Ok(())
    }

    /// Parse a configuration string.
    pub fn parse(&mut self, input: &str) -> Result<()> {
        self.parse_with_location(input, None)
    }

    /// Parse a configuration string with file location.
    pub fn parse_with_location(&mut self, input: &str, file: Option<&Path>) -> Result<()> {
        self.try_append(|parser| parser.parse_input(input, file))
    }

    fn parse_input(&mut self, input: &str, file: Option<&Path>) -> Result<()> {
        self.location.file = file.map(|p| p.to_path_buf());
        self.location.line = 1;
        self.location.column = 1;

        let mut lexer = Lexer::new(input);

        while let Some(token) = lexer.next_token() {
            self.location.line = token.line;
            self.location.column = token.column;

            match token.kind {
                TokenKind::Directive(name) => {
                    let directive = self.parse_directive(&name, &mut lexer)?;
                    self.directives.push(directive);
                }
                TokenKind::Comment => {
                    // Skip comments
                }
                TokenKind::Newline => {
                    // Skip blank lines
                }
                _ => {
                    return Err(Error::parse(
                        format!("unexpected token: {:?}", token.kind),
                        self.location.to_string(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Parse a configuration file.
    pub fn parse_file(&mut self, path: &Path) -> Result<()> {
        self.try_append(|parser| parser.read_file(path))
    }

    fn read_file(&mut self, path: &Path) -> Result<()> {
        let content = std::fs::read_to_string(path).map_err(|e| Error::RuleFileLoad {
            path: path.to_path_buf(),
            source: e,
        })?;
        if let Some(host) = &self.host {
            host.parsed_file(path, &content);
        }
        self.parse_input(&content, Some(path))
    }

    /// Parse files matching a glob pattern.
    pub fn parse_glob(&mut self, pattern: &str) -> Result<()> {
        self.try_append(|parser| parser.read_glob(pattern))
    }

    fn read_glob(&mut self, pattern: &str) -> Result<()> {
        glob_files(pattern)?
            .iter()
            .try_for_each(|path| self.read_file(path))
    }

    /// Get the parsed directives.
    pub fn into_directives(self) -> Vec<Directive> {
        self.directives
    }

    /// Get a reference to the parsed directives.
    pub fn directives(&self) -> &[Directive] {
        &self.directives
    }

    /// Parse a directive starting from the directive name.
    fn parse_directive(&mut self, name: &str, lexer: &mut Lexer) -> Result<Directive> {
        match name.to_lowercase().as_str() {
            "secrule" => self.parse_secrule(lexer),
            "secaction" => self.parse_secaction(lexer),
            "secmarker" => self.parse_secmarker(lexer),
            "secruleengine" => self.parse_secruleengine(lexer),
            "secdefaultaction" => self.parse_secdefaultaction(lexer),
            "secruleremovebyid" => self.parse_secruleremovebyid(lexer),
            "secruleremovebytag" | "secruleremovebymsg" => {
                let value = lexer.remaining_argument();
                if value.is_empty() {
                    return Err(Error::parse(
                        format!("{name} requires a value"),
                        self.location.to_string(),
                    ));
                }
                Ok(if name.eq_ignore_ascii_case("SecRuleRemoveByTag") {
                    Directive::SecRuleRemoveByTag(value)
                } else {
                    Directive::SecRuleRemoveByMsg(value)
                })
            }
            "secruleupdatetargetbyid" => self.parse_secruleupdatetargetbyid(lexer),
            "secruleupdatetargetbytag" => Ok(self
                .parse_update_target_by_metadata(lexer, "SecRuleUpdateTargetByTag")?
                .map_or_else(
                    || Directive::Unknown(name.to_string()),
                    Directive::SecRuleUpdateTargetByTag,
                )),
            "secruleupdatetargetbymsg" => Ok(self
                .parse_update_target_by_metadata(lexer, "SecRuleUpdateTargetByMsg")?
                .map_or_else(
                    || Directive::Unknown(name.to_string()),
                    Directive::SecRuleUpdateTargetByMsg,
                )),
            "secruleupdateactionbyid" => Ok(self
                .parse_update_action_by_id(lexer)
                .unwrap_or_else(|| Directive::Unknown(name.to_string()))),
            "secrequestbodyaccess" => self.parse_boolean_directive(lexer, "SecRequestBodyAccess"),
            "secresponsebodyaccess" => self.parse_boolean_directive(lexer, "SecResponseBodyAccess"),
            "secrequestbodylimit" => self.parse_body_limit(lexer, Directive::SecRequestBodyLimit),
            "secresponsebodylimit" => self.parse_body_limit(lexer, Directive::SecResponseBodyLimit),
            "secrequestbodylimitaction" => {
                self.parse_limit_action(lexer, Directive::SecRequestBodyLimitAction)
            }
            "secresponsebodylimitaction" => {
                self.parse_limit_action(lexer, Directive::SecResponseBodyLimitAction)
            }
            "secresponsebodymimetype" => {
                let mut types = Vec::new();
                while self.peek_more_arguments(lexer) {
                    types.extend(
                        self.expect_argument(lexer, "SecResponseBodyMimeType")?
                            .split_whitespace()
                            .map(str::to_owned),
                    );
                }
                if types.is_empty() {
                    return Err(Error::parse(
                        "expected a response MIME type",
                        self.location.to_string(),
                    ));
                }
                Ok(Directive::SecResponseBodyMimeType(types))
            }
            "secresponsebodymimetypesclear" => {
                if self.peek_more_arguments(lexer) {
                    return Err(Error::parse(
                        "SecResponseBodyMimeTypesClear takes no arguments",
                        self.location.to_string(),
                    ));
                }
                Ok(Directive::SecResponseBodyMimeTypesClear)
            }
            "secparsexmlintoargs" => {
                let value = self.expect_argument(lexer, "SecParseXmlIntoArgs")?;
                let mode = XmlArgsMode::parse(&value).ok_or_else(|| {
                    Error::parse(
                        format!("invalid SecParseXmlIntoArgs value: {value} (expected On, Off or OnlyArgs)"),
                        self.location.to_string(),
                    )
                })?;
                Ok(Directive::SecParseXmlIntoArgs(mode))
            }
            "include" => self.parse_include(lexer),
            "secunicodemapfile" => Ok(Directive::SecUnicodeMapFile(
                self.parse_unicode_map_file(lexer)?,
            )),
            // Recognized engine-config/metadata directives that have no effect on
            // rule evaluation — skip quietly rather than warning.
            "seccomponentsignature" => self.parse_component_signature(lexer),
            "seccollectiontimeout" => {
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown(name.to_string()))
            }
            _ => {
                if let Some(host) = &self.host {
                    host.unknown_directive(name, &lexer.remaining_argument(), &self.location)?;
                    return Ok(Directive::Unknown(name.to_string()));
                }
                // Skip unknown directives with a warning
                tracing::warn!(
                    directive = name,
                    location = %self.location,
                    "unknown directive, skipping"
                );
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown(name.to_string()))
            }
        }
    }

    /// Parse `SecComponentSignature "<name>"`. v3's parser takes exactly one
    /// value (`CONFIG_COMPONENT_SIG` in `src/parser/seclang-scanner.ll`) and
    /// rejects anything else; such a line is skipped with a warning instead,
    /// as it was before the directive was kept.
    fn parse_component_signature(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let name = if self.peek_more_arguments(lexer) {
            Some(self.expect_argument(lexer, "SecComponentSignature")?)
        } else {
            None
        };
        match name {
            Some(name) if !self.peek_more_arguments(lexer) => {
                self.skip_to_end_of_line(lexer);
                Ok(Directive::SecComponentSignature(name))
            }
            _ => {
                tracing::warn!(
                    location = %self.location,
                    "SecComponentSignature takes one value, skipping"
                );
                self.skip_to_end_of_line(lexer);
                Ok(Directive::Unknown("SecComponentSignature".to_string()))
            }
        }
    }

    /// Parse a SecRule directive.
    fn parse_secrule(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        // Parse variables
        let variables_str = self.expect_argument(lexer, "SecRule variables")?;
        let variables = variable::parse_variables(&variables_str)?;

        // Parse operator
        let operator_str = self.expect_quoted_argument(lexer, "SecRule operator")?;
        let mut operator = operator::parse_operator(&operator_str)?;
        self.resolve_operator_file_path(&mut operator)?;

        // Parse actions (optional). With none of its own, a rule still
        // inherits the defaults for the phase it lands in.
        let own = if self.peek_quoted(lexer) {
            let actions_str = self.expect_quoted_argument(lexer, "SecRule actions")?;
            action::parse_actions(&actions_str)?
        } else {
            Vec::new()
        };
        let phase = self
            .open_chain_phase
            .take()
            .or_else(|| phase_of(&own))
            .unwrap_or(DEFAULT_PHASE);
        if own
            .iter()
            .any(|a| matches!(a, Action::Flow(FlowAction::Chain)))
        {
            self.open_chain_phase = Some(phase);
        }
        let actions = self.merge_default_actions(own, phase);

        Ok(Directive::SecRule(SecRule {
            variables,
            operator,
            actions,
            location: self.location.clone(),
        }))
    }

    /// Resolve a relative data-file argument (`@pmFromFile`/`@ipMatchFromFile`)
    /// against the directory of the file currently being parsed, matching how
    /// ModSecurity/CRS reference their `.data` files.
    fn resolve_operator_file_path(&self, operator: &mut OperatorSpec) -> Result<()> {
        if !matches!(
            operator.name,
            OperatorName::PmFromFile
                | OperatorName::Pmf
                | OperatorName::IpMatchFromFile
                | OperatorName::IpMatchF
        ) {
            return Ok(());
        }
        operator.argument = self
            .data_file(Path::new(&operator.argument))?
            .to_string_lossy()
            .into_owned();
        Ok(())
    }

    /// The data file an operand of the file being parsed names: the host's
    /// answer, or the operand beside that file when it exists there.
    fn data_file(&self, operand: &Path) -> Result<PathBuf> {
        let declaring_file = self.location.file.as_deref();
        match &self.host {
            Some(host) => host.data_file(declaring_file, operand),
            None => Ok(resolve_data_file(declaring_file, operand)),
        }
    }

    /// Parse a `SecUnicodeMapFile <file> <code page>` directive, as v3's
    /// `seclang-parser.yy` does: the code page is the last word, and the
    /// words before it are the file, resolved as a `@pmFromFile` file is.
    /// A directive without a numeric code page is an error, as in v3.
    fn parse_unicode_map_file(&mut self, lexer: &mut Lexer) -> Result<UnicodeMapFile> {
        let argument = lexer.remaining_argument();
        // v3's scanner takes digits only for the code page
        let parsed = argument
            .rsplit_once([' ', '\t'])
            .filter(|(file, code_page)| {
                !file.trim_end().is_empty()
                    && !code_page.is_empty()
                    && code_page.bytes().all(|b| b.is_ascii_digit())
            })
            .and_then(|(file, code_page)| Some((file.trim_end(), code_page.parse::<f64>().ok()?)));
        let Some((file, code_page)) = parsed else {
            return Err(Error::parse(
                format!("SecUnicodeMapFile expects a map file and a numeric code page, not '{argument}'"),
                self.location.to_string(),
            ));
        };
        Ok(UnicodeMapFile {
            path: self.data_file(Path::new(file))?,
            code_page,
            location: self.location.clone(),
        })
    }

    /// Parse a SecAction directive.
    fn parse_secaction(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let actions_str = self.expect_quoted_argument(lexer, "SecAction")?;
        let actions = action::parse_actions(&actions_str)?;

        Ok(Directive::SecAction(SecAction {
            actions,
            location: self.location.clone(),
        }))
    }

    /// Parse a SecMarker directive.
    fn parse_secmarker(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let name = self.expect_argument(lexer, "SecMarker name")?;
        Ok(Directive::SecMarker(SecMarker { name }))
    }

    /// Parse a SecRuleEngine directive.
    fn parse_secruleengine(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mode_str = self.expect_argument(lexer, "SecRuleEngine mode")?;
        let mode = match mode_str.to_lowercase().as_str() {
            "on" => RuleEngineMode::On,
            "off" => RuleEngineMode::Off,
            "detectiononly" => RuleEngineMode::DetectionOnly,
            _ => {
                return Err(Error::parse(
                    format!("invalid SecRuleEngine mode: {}", mode_str),
                    self.location.to_string(),
                ));
            }
        };
        Ok(Directive::SecRuleEngine(mode))
    }

    /// Parse a SecDefaultAction directive.
    fn parse_secdefaultaction(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let actions_str = self.expect_quoted_argument(lexer, "SecDefaultAction")?;
        let actions = action::parse_actions(&actions_str)?;
        self.default_actions
            .insert(phase_of(&actions).unwrap_or(DEFAULT_PHASE), actions.clone());
        Ok(Directive::SecDefaultAction(actions))
    }

    /// Parse a SecRuleRemoveById directive.
    ///
    /// ModSecurity allows multiple IDs and ID ranges in a single directive,
    /// e.g. `SecRuleRemoveById 1 2 "9000-9010"`. IDs may appear as several
    /// arguments and/or space-separated inside one (quoted) argument.
    fn parse_secruleremovebyid(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let mut ids = Vec::new();
        loop {
            let arg = self.expect_argument(lexer, "SecRuleRemoveById")?;
            ids.extend(self.parse_id_selectors(&arg, "SecRuleRemoveById")?);
            if !self.peek_more_arguments(lexer) {
                break;
            }
        }
        Ok(Directive::SecRuleRemoveById(ids))
    }

    /// Parse a SecRuleUpdateTargetById directive.
    ///
    /// Syntax: `SecRuleUpdateTargetById ID TARGET1[|TARGET2|...] [REPLACED_TARGET]`
    /// where ID is a rule ID or ID range (space-separated lists accepted when
    /// quoted), targets may be `!`-prefixed exclusions, and the optional third
    /// argument names an existing target to replace.
    fn parse_secruleupdatetargetbyid(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let ids_str = self.expect_argument(lexer, "SecRuleUpdateTargetById id")?;
        let ids = self.parse_id_selectors(&ids_str, "SecRuleUpdateTargetById")?;

        let (additions, exclusions) = self.parse_target_list(lexer, "SecRuleUpdateTargetById")?;

        let replaced = if self.peek_more_arguments(lexer) {
            Some(self.expect_argument(lexer, "SecRuleUpdateTargetById replaced target")?)
        } else {
            None
        };

        Ok(Directive::SecRuleUpdateTargetById(UpdateTargetById {
            ids,
            additions,
            exclusions,
            replaced,
            location: self.location.clone(),
        }))
    }

    /// Parse a SecRuleUpdateActionById directive: `SecRuleUpdateActionById ID
    /// ACTIONS`.
    ///
    /// ModSecurity v3 reads the ID with `std::stod`
    /// (`seclang-parser.yy:1541-1566`), which stops at the first character
    /// that cannot continue the number, so `100-200` and `100:1` both name
    /// rule 100 only. The same is done here,
    /// with a warning. What v3 rejects (no number, no actions, an action it
    /// does not know) is skipped with a warning, returning `None`.
    fn parse_update_action_by_id(&mut self, lexer: &mut Lexer) -> Option<Directive> {
        const DIRECTIVE: &str = "SecRuleUpdateActionById";
        let selector = self
            .peek_more_arguments(lexer)
            .then(|| {
                self.expect_argument(lexer, "SecRuleUpdateActionById id")
                    .ok()
            })
            .flatten()
            .unwrap_or_default();
        let actions = self
            .peek_more_arguments(lexer)
            .then(|| {
                self.expect_argument(lexer, "SecRuleUpdateActionById actions")
                    .ok()
            })
            .flatten();
        self.skip_to_end_of_line(lexer);

        let digits = selector.trim_start();
        let digits = &digits[..digits
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(digits.len())];
        let Ok(id) = digits.parse::<u64>() else {
            tracing::warn!(
                directive = DIRECTIVE,
                id = %selector,
                location = %self.location,
                "not a rule id; the directive was skipped"
            );
            return None;
        };
        if digits.len() != selector.trim().len() {
            tracing::warn!(
                directive = DIRECTIVE,
                id = %selector,
                location = %self.location,
                "ModSecurity v3 takes a single rule id here and reads `{selector}` \
                 as rule {id}; the update applies to rule {id} only"
            );
        }
        let actions = match actions.as_deref().map(action::parse_actions) {
            Some(Ok(actions)) if !actions.is_empty() => actions,
            Some(Err(error)) => {
                tracing::warn!(
                    directive = DIRECTIVE,
                    id,
                    location = %self.location,
                    %error,
                    "invalid action list; the directive was skipped"
                );
                return None;
            }
            _ => {
                tracing::warn!(
                    directive = DIRECTIVE,
                    id,
                    location = %self.location,
                    "no actions given; the directive was skipped"
                );
                return None;
            }
        };
        Some(Directive::SecRuleUpdateActionById { id, actions })
    }

    /// Parse a SecRuleUpdateTargetByTag or SecRuleUpdateTargetByMsg directive.
    ///
    /// Syntax: `SecRuleUpdateTargetByTag TAG TARGET1[|TARGET2|...]` or
    /// `SecRuleUpdateTargetByMsg MSG TARGET1[|TARGET2|...]`, with the
    /// targets of `SecRuleUpdateTargetById`. ModSecurity v3 has no replaced
    /// target here (`seclang-parser.yy`), so a directive naming one is
    /// reported and skipped (`None`) rather than half applied.
    fn parse_update_target_by_metadata(
        &mut self,
        lexer: &mut Lexer,
        directive: &str,
    ) -> Result<Option<UpdateTargetByMetadata>> {
        let value = self.expect_argument(lexer, &format!("{directive} selector"))?;
        if value.is_empty() {
            return Err(Error::parse(
                format!("{directive} requires a value"),
                self.location.to_string(),
            ));
        }
        let (additions, exclusions) = self.parse_target_list(lexer, directive)?;
        if self.peek_more_arguments(lexer) {
            let replaced = self.expect_argument(lexer, &format!("{directive} argument"))?;
            tracing::warn!(
                directive,
                selector = %value,
                replaced = %replaced,
                location = %self.location,
                "ModSecurity v3 takes one list of targets here and no target to \
                 replace; the directive was skipped"
            );
            self.skip_to_end_of_line(lexer);
            return Ok(None);
        }
        Ok(Some(UpdateTargetByMetadata {
            value,
            additions,
            exclusions,
            location: self.location.clone(),
        }))
    }

    /// Parse the target list of a target update directive: additions, and
    /// exclusions written with `!`. At least one target is required.
    fn parse_target_list(
        &mut self,
        lexer: &mut Lexer,
        directive: &str,
    ) -> Result<(Vec<VariableSpec>, Vec<String>)> {
        let targets_str = self.expect_argument(lexer, &format!("{directive} targets"))?;
        let (additions, exclusions) = variable::parse_update_targets(&targets_str)?;
        if additions.is_empty() && exclusions.is_empty() {
            return Err(Error::parse(
                format!("{directive} requires at least one target"),
                self.location.to_string(),
            ));
        }
        Ok((additions, exclusions))
    }

    /// Parse a whitespace-separated list of rule IDs and inclusive ID ranges
    /// (`942100` or `942100-942199`).
    fn parse_id_selectors(&self, input: &str, context: &str) -> Result<Vec<RuleIdSelector>> {
        let mut selectors = Vec::new();
        for token in input.split_whitespace() {
            let selector = if let Some((start, end)) = token.split_once('-') {
                let start: u64 = start.trim().parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id range '{token}'"),
                        self.location.to_string(),
                    )
                })?;
                let end: u64 = end.trim().parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id range '{token}'"),
                        self.location.to_string(),
                    )
                })?;
                if start > end {
                    return Err(Error::parse(
                        format!("{context}: invalid rule id range '{token}' (start > end)"),
                        self.location.to_string(),
                    ));
                }
                RuleIdSelector::Range(start, end)
            } else {
                RuleIdSelector::Single(token.parse().map_err(|_| {
                    Error::parse(
                        format!("{context}: invalid rule id '{token}'"),
                        self.location.to_string(),
                    )
                })?)
            };
            selectors.push(selector);
        }
        if selectors.is_empty() {
            return Err(Error::parse(
                format!("{context}: expected at least one rule id"),
                self.location.to_string(),
            ));
        }
        Ok(selectors)
    }

    /// Check whether more arguments follow on the current logical line.
    fn peek_more_arguments(&self, lexer: &mut Lexer) -> bool {
        lexer.skip_whitespace();
        lexer
            .peek()
            .is_some_and(|c| c != '\r' && c != '#' && !lexer::is_line_terminator(c))
    }

    fn parse_body_limit(
        &mut self,
        lexer: &mut Lexer,
        directive: fn(usize) -> Directive,
    ) -> Result<Directive> {
        let text = self.expect_argument(lexer, "body limit")?;
        let limit = text.parse::<usize>().map_err(|_| {
            Error::parse(
                "body limit requires a nonnegative byte count",
                self.location.to_string(),
            )
        })?;
        if self.peek_more_arguments(lexer) {
            return Err(Error::parse(
                "body limit takes one argument",
                self.location.to_string(),
            ));
        }
        Ok(directive(limit))
    }

    fn parse_limit_action(
        &mut self,
        lexer: &mut Lexer,
        directive: fn(BodyLimitAction) -> Directive,
    ) -> Result<Directive> {
        let text = self.expect_argument(lexer, "body limit action")?;
        let action = match text.to_ascii_lowercase().as_str() {
            "reject" => BodyLimitAction::Reject,
            "processpartial" => BodyLimitAction::ProcessPartial,
            _ => {
                return Err(Error::parse(
                    "body limit action requires Reject or ProcessPartial",
                    self.location.to_string(),
                ))
            }
        };
        if self.peek_more_arguments(lexer) {
            return Err(Error::parse(
                "body limit action takes one argument",
                self.location.to_string(),
            ));
        }
        Ok(directive(action))
    }

    /// Parse a boolean directive (On/Off).
    fn parse_boolean_directive(&mut self, lexer: &mut Lexer, name: &str) -> Result<Directive> {
        let value_str = self.expect_argument(lexer, name)?;
        let value = match value_str.to_lowercase().as_str() {
            "on" => true,
            "off" => false,
            _ => {
                return Err(Error::parse(
                    format!("invalid {} value: {} (expected On/Off)", name, value_str),
                    self.location.to_string(),
                ));
            }
        };

        match name {
            "SecRequestBodyAccess" => Ok(Directive::SecRequestBodyAccess(value)),
            "SecResponseBodyAccess" => Ok(Directive::SecResponseBodyAccess(value)),
            _ => Ok(Directive::Unknown(name.to_string())),
        }
    }

    /// Parse an Include directive.
    fn parse_include(&mut self, lexer: &mut Lexer) -> Result<Directive> {
        let operand = self.expect_argument(lexer, "Include path")?;
        let (resolved_path, files) = self.resolve_include(&operand)?;
        files
            .iter()
            .try_for_each(|file| self.read_included_file(file))?;
        Ok(Directive::Include(resolved_path))
    }

    /// Resolve an Include operand to the path it names and the files to read.
    ///
    /// Like ModSecurity v3, a relative operand is tried as given (relative to
    /// the working directory) first and beside the including file second.
    fn resolve_include(&self, operand: &str) -> Result<(PathBuf, Vec<PathBuf>)> {
        let given = Path::new(operand);
        let beside = self
            .location
            .file
            .as_deref()
            .and_then(Path::parent)
            .filter(|parent| given.is_relative() && !parent.as_os_str().is_empty());

        if let Some(host) = &self.host {
            let files = host.includes(self.location.file.as_deref(), given)?;
            return Ok((beside.unwrap_or(Path::new("")).join(given), files));
        }

        if !operand.contains(['*', '?', '[']) {
            let resolved = match beside {
                Some(parent) if !given.is_file() => parent.join(given),
                _ => given.to_path_buf(),
            };
            return Ok((resolved.clone(), vec![resolved]));
        }

        let files = glob_files(operand)?;
        match beside {
            Some(parent) if files.is_empty() => {
                // Only the directive's operand is a pattern. The declaring
                // directory may itself have brackets or other glob characters.
                let literal_parent = parent.to_str().ok_or_else(|| {
                    Error::parse(
                        "glob include needs a UTF-8 directory",
                        self.location.to_string(),
                    )
                })?;
                let pattern = Path::new(&glob::Pattern::escape(literal_parent)).join(given);
                Ok((parent.join(given), glob_files(&pattern.to_string_lossy())?))
            }
            _ => Ok((given.to_path_buf(), files)),
        }
    }

    /// Read one included file, rejecting include cycles and excessive nesting.
    fn read_included_file(&mut self, path: &Path) -> Result<()> {
        if self.include_stack.len() >= MAX_INCLUDE_DEPTH {
            return Err(Error::parse(
                format!("Include directives are nested more than {MAX_INCLUDE_DEPTH} levels deep"),
                self.location.to_string(),
            ));
        }
        let canonical = path.canonicalize().map_err(|source| Error::RuleFileLoad {
            path: path.to_path_buf(),
            source,
        })?;
        if self.include_stack.contains(&canonical) {
            return Err(Error::parse(
                format!(
                    "Include cycle: {} is already being loaded",
                    canonical.display()
                ),
                self.location.to_string(),
            ));
        }

        let including_location = self.location.clone();
        self.include_stack.push(canonical);
        let read = self.read_file(path);
        self.include_stack.pop();
        self.location = including_location;
        read
    }

    /// Expect an unquoted argument.
    fn expect_argument(&mut self, lexer: &mut Lexer, context: &str) -> Result<String> {
        lexer.skip_whitespace();

        match lexer.next_token() {
            Some(token) => match token.kind {
                TokenKind::Word(s) | TokenKind::QuotedString(s) => Ok(s),
                _ => Err(Error::parse(
                    format!("expected {} but got {:?}", context, token.kind),
                    self.location.to_string(),
                )),
            },
            None => Err(Error::parse(
                format!("expected {} but got end of input", context),
                self.location.to_string(),
            )),
        }
    }

    /// Expect a quoted argument.
    fn expect_quoted_argument(&mut self, lexer: &mut Lexer, context: &str) -> Result<String> {
        lexer.skip_whitespace();

        match lexer.next_token() {
            Some(token) => match token.kind {
                TokenKind::QuotedString(s) => Ok(s),
                _ => Err(Error::parse(
                    format!("expected quoted {} but got {:?}", context, token.kind),
                    self.location.to_string(),
                )),
            },
            None => Err(Error::parse(
                format!("expected quoted {} but got end of input", context),
                self.location.to_string(),
            )),
        }
    }

    /// Check if next token is a quoted string.
    fn peek_quoted(&self, lexer: &mut Lexer) -> bool {
        lexer.skip_whitespace();
        lexer.peek().map(|c| c == '"' || c == '\'').unwrap_or(false)
    }

    /// Skip to end of current line.
    fn skip_to_end_of_line(&self, lexer: &mut Lexer) {
        while let Some(token) = lexer.next_token() {
            // Comment tokens already consume their terminating newline.
            if matches!(token.kind, TokenKind::Comment | TokenKind::Newline) {
                break;
            }
        }
    }

    /// Merge the default actions of `phase` with rule-specific actions.
    fn merge_default_actions(&self, rule_actions: Vec<Action>, phase: u8) -> Vec<Action> {
        let defaults = self.defaults_for_phase(phase);

        // `block` means "whatever disruptive action the defaults name", so the
        // default's disruptive action has to be captured before the merge below
        // discards it in favour of the rule's own.
        let inherited_disruptive = defaults
            .iter()
            .find(|a| matches!(a, Action::Disruptive(_)))
            .cloned();

        // A rule's actions replace the defaults they supersede (a `nolog`
        // displaces the default `log`), but must not displace each other:
        // `t:a,t:b`, `setvar:x,setvar:y`, `tag:a,tag:b` and `ctl:a,ctl:b` are
        // all meant to apply, in order. Only a single-valued action given
        // twice in one rule (two `msg:`, say) keeps just the last.
        let mut result = defaults.to_vec();
        let mut own: Vec<Action> = Vec::with_capacity(rule_actions.len());
        for action in rule_actions {
            result.retain(|a| !action_supersedes(&action, a));
            own.retain(|a| !action_supersedes(&action, a));
            own.push(action);
        }
        result.extend(own);

        // Resolve `block` against the inherited disruptive action. CRS sets
        // `SecDefaultAction "phase:N,log,auditlog,pass"` and then tags nearly
        // every rule `block`, meaning "score me, and let 949110 decide" -- so
        // treating `block` as a deny of its own turns the anomaly-scoring model
        // into block-on-first-match.
        if let Some(pos) = result
            .iter()
            .position(|a| matches!(a, Action::Disruptive(DisruptiveAction::Block)))
        {
            match inherited_disruptive {
                // A default that is itself `block` says nothing; leave it be.
                Some(Action::Disruptive(DisruptiveAction::Block)) | None => {}
                Some(inherited) => result[pos] = inherited,
            }
        }

        result
    }

    /// Defaults configured for a phase, or none if that phase has no
    /// `SecDefaultAction`.
    fn defaults_for_phase(&self, phase: u8) -> &[Action] {
        self.default_actions
            .get(&phase)
            .map(|v| v.as_slice())
            .unwrap_or(&[])
    }
}

fn resolve_data_file(declaring_file: Option<&Path>, operand: &Path) -> PathBuf {
    if operand.is_relative() {
        if let Some(parent) = declaring_file.and_then(Path::parent) {
            let joined = parent.join(operand);
            if joined.exists() {
                return joined;
            }
        }
    }
    operand.to_path_buf()
}

/// Expand a glob pattern to the regular files it matches.
///
/// A match that cannot be inspected, such as a dangling symlink, is skipped
/// with a warning so that it does not fail the whole load.
fn glob_files(pattern: &str) -> Result<Vec<PathBuf>> {
    let entries = glob::glob(pattern)
        .map_err(|e| Error::parse(format!("invalid glob pattern: {}", e), pattern))?;

    let mut files = Vec::new();
    for entry in entries {
        match entry {
            Ok(path) => match path.metadata() {
                Ok(metadata) if metadata.is_file() => files.push(path),
                Ok(_) => {}
                Err(error) => {
                    tracing::warn!(path = %path.display(), %error, "skipping unreadable glob match");
                }
            },
            Err(error) => {
                tracing::warn!(path = %error.path().display(), error = %error.error(), "skipping unreadable glob match");
            }
        }
    }
    Ok(files)
}

/// The phase ModSecurity assigns when a rule does not name one.
const DEFAULT_PHASE: u8 = 2;

/// Phase named by a `phase:` action, if any.
fn phase_of(actions: &[Action]) -> Option<u8> {
    actions.iter().find_map(|a| match a {
        Action::Metadata(MetadataAction::Phase(p)) => Some(*p),
        _ => None,
    })
}

impl Default for Parser {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether `new` supersedes `old`, so that `old` must be dropped when both are
/// present.
///
/// Actions that may legitimately repeat (transformations, `setvar`, `tag`,
/// `ctl`, `initcol`, ...) never supersede anything. Single-valued actions
/// supersede an earlier action of the same kind; `log`/`nolog` and
/// `auditlog`/`noauditlog` are opposites of one switch and supersede each other.
fn action_supersedes(new: &Action, old: &Action) -> bool {
    match (new, old) {
        (Action::Disruptive(_), Action::Disruptive(_)) => true,
        (Action::Flow(a), Action::Flow(b)) => {
            std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        (Action::Metadata(a), Action::Metadata(b)) => {
            // `tag` accumulates; the rest are single-valued.
            !matches!(a, MetadataAction::Tag(_))
                && std::mem::discriminant(a) == std::mem::discriminant(b)
        }
        (Action::Logging(a), Action::Logging(b)) => {
            let group = |l: &LoggingAction| match l {
                LoggingAction::Log | LoggingAction::NoLog => Some(0),
                LoggingAction::AuditLog | LoggingAction::NoAuditLog => Some(1),
                LoggingAction::SanitiseMatched | LoggingAction::SanitizeMatched => Some(2),
                _ => None,
            };
            matches!((group(a), group(b)), (Some(x), Some(y)) if x == y)
        }
        (Action::Data(DataAction::Capture), Action::Data(DataAction::Capture)) => true,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_rule() {
        let mut parser = Parser::new();
        parser
            .parse(r#"SecRule REQUEST_URI "@contains /admin" "id:1,deny,status:403""#)
            .unwrap();

        assert_eq!(parser.directives.len(), 1);
        match &parser.directives[0] {
            Directive::SecRule(rule) => {
                assert_eq!(rule.variables.len(), 1);
                assert_eq!(rule.variables[0].name, VariableName::RequestUri);
            }
            _ => panic!("expected SecRule"),
        }
    }

    #[test]
    fn test_parse_secruleengine() {
        let mut parser = Parser::new();
        parser.parse("SecRuleEngine On").unwrap();

        assert_eq!(parser.directives.len(), 1);
        match &parser.directives[0] {
            Directive::SecRuleEngine(mode) => {
                assert_eq!(*mode, RuleEngineMode::On);
            }
            _ => panic!("expected SecRuleEngine"),
        }
    }

    #[test]
    fn test_relative_include_glob_resolves() {
        // `Include rules/*.conf` must resolve relative to the including file,
        // not the process CWD.
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("rules");
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(
            sub.join("a.conf"),
            r#"SecRule REQUEST_URI "@contains /a" "id:101,phase:1,deny""#,
        )
        .unwrap();
        std::fs::write(
            sub.join("b.conf"),
            r#"SecRule REQUEST_URI "@contains /b" "id:102,phase:1,deny""#,
        )
        .unwrap();
        let entry = dir.path().join("entry.conf");
        std::fs::write(&entry, "Include rules/*.conf\n").unwrap();

        let mut parser = Parser::new();
        parser.parse_file(&entry).unwrap();
        let secrules = parser
            .directives
            .iter()
            .filter(|d| matches!(d, Directive::SecRule(_)))
            .count();
        assert_eq!(secrules, 2, "both included rule files should be parsed");
    }

    #[test]
    fn test_pmfromfile_relative_path_resolves() {
        // `@pmFromFile patterns.data` must resolve next to the rule file.
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("patterns.data"), "evilword\n").unwrap();
        let conf = dir.path().join("rules.conf");
        std::fs::write(
            &conf,
            r#"SecRule ARGS "@pmFromFile patterns.data" "id:201,phase:1,deny""#,
        )
        .unwrap();

        let mut parser = Parser::new();
        parser.parse_file(&conf).unwrap();
        match &parser.directives[0] {
            Directive::SecRule(rule) => {
                let arg = &rule.operator.argument;
                let p = std::path::Path::new(arg);
                assert!(
                    p.is_absolute(),
                    "data path should be resolved to absolute: {arg}"
                );
                assert!(p.exists(), "resolved data path should exist: {arg}");
            }
            _ => panic!("expected SecRule"),
        }
    }

    #[test]
    fn test_normalise_path_transformation_alias() {
        // CRS uses the British spelling t:normalisePath; it must compile.
        let rs = crate::engine::CompiledRuleset::from_string(
            r#"SecRule REQUEST_URI "@contains /etc" "id:301,phase:1,t:normalisePath,deny""#,
        );
        assert!(
            rs.is_ok(),
            "normalisePath must be recognized: {:?}",
            rs.err()
        );
    }
}
