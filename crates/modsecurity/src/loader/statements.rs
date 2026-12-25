//! Applying a configuration: what the statements the parser gives
//! (`modsecurity-seclang`) build.
//!
//! Each statement is applied as soon as it is read, so that an `Include`d
//! file is loaded in place and the first error stops the load, with the
//! statements before it applied.
//!
//! The parser knows the language: every name and value of a statement is
//! one the language has. What is built here is what the parser cannot
//! judge: the operators, the regular expressions and the scripts. The
//! directives that are a keyword and a value are in `settings.rs`.

use std::sync::Arc;

use crate::actions::set_var::{SetVar, SetVarOperation};
use crate::actions::transformation::Transformation;
use crate::actions::{Identifier, Logging, RuleAction, sanitize::Sanitize};
use crate::audit_log::AuditEngine;
use crate::loader::{Loader, Refused};
use crate::lua::Script;
use crate::macro_string::MacroString;
use crate::operators::{self, RuleOperator};
use crate::rule::{Rule, RuleKind, SecRule, WrittenActions};
use crate::rule_set::properties::PhaseDefaults;
use crate::variables::new_variable;
use crate::variables::variable::{Targets, Variable};
use modsecurity_seclang::values::Phase;
use modsecurity_seclang::{self as seclang, ActionKind, Directive, Modifier, Piece, Rules, Target, VarRef, json};

/// Loads the configuration `data`, read from the file named `file`: each
/// statement is applied before the next is read.
pub(crate) fn load(loader: &mut Loader, data: &[u8], file: &str) -> Result<(), Refused> {
    let source = seclang::Source::new(data);
    for statement in seclang::statements(&source) {
        apply(loader, file, &source, statement)?;
    }
    Ok(())
}

/// Loads the configuration in JSON `data`, read from the file `file`, as
/// [`load`] does.
pub(crate) fn load_json(loader: &mut Loader, data: &[u8], file: &str) -> Result<(), Refused> {
    let source = seclang::Source::new(data);
    for directive in json::directives(&source) {
        // A rule starts a chain of its own, whatever came before it.
        loader.end_chain();
        match directive {
            Ok(statements) => {
                for statement in statements {
                    apply(loader, file, &source, Ok(statement))?;
                }
            }
            Err(e) => apply(loader, file, &source, Err(e))?,
        }
    }
    Ok(())
}

/// Whether the file at `path` holds a configuration in JSON: its name
/// says so.
pub(crate) fn is_json(path: &std::path::Path) -> bool {
    path.extension().is_some_and(|extension| extension.eq_ignore_ascii_case("json"))
}

/// Applies a statement of the file `file`, or fails with the error the
/// parser gives in its place.
fn apply(
    loader: &mut Loader,
    file: &str,
    source: &seclang::Source<'_>,
    statement: Result<seclang::Statement<'_>, seclang::SyntaxError>,
) -> Result<(), Refused> {
    match statement {
        Ok(seclang::Statement { directive, span, place }) => {
            // The line of the keyword.
            let line = source.position(span.start).line;
            let mut applier = Applier { loader, file, source, line, at: span.start, place };
            applier.directive(directive)
        }
        Err(e) => {
            let message = syntax_error_message(source.bytes(), &e);
            Err(Refused(error_at(file, source.position(e.span.start), &message, "")))
        }
    }
}

/// The text of an error at `at` of the file named `file`: where it is, the
/// message `m` (with a space after it) and its context `c`.
fn error_at(file: &str, at: seclang::Position, m: &str, c: &str) -> String {
    let space = if m.is_empty() { "" } else { " " };
    format!("Rules error. File: {file}. Line: {}. Column: {}. {m}{space}{c}", at.line, at.column)
}

/// The message of a syntax error in the configuration `data`, in the
/// words of libmodsecurity (the C API gives it to the server, which logs
/// it). The text after `Invalid input:` is the file's, as UTF-8 (as in
/// every other message about the configuration).
fn syntax_error_message(data: &[u8], e: &seclang::SyntaxError) -> String {
    match &e.kind {
        seclang::SyntaxErrorKind::UnexpectedEndOfLine => "Unexpected end of line.".to_string(),
        seclang::SyntaxErrorKind::InvalidInput => {
            format!("Invalid input: {}", String::from_utf8_lossy(&data[e.span.start..e.span.end]))
        }
        seclang::SyntaxErrorKind::Refused(message) => message.clone(),
    }
}

/// Applies one statement.
pub(super) struct Applier<'d> {
    pub(super) loader: &'d mut Loader,
    /// The name of the file of the statement, and its text.
    pub(super) file: &'d str,
    source: &'d seclang::Source<'d>,
    /// The line of the directive keyword.
    pub(super) line: usize,
    /// Where errors are reported: the directive, or the part of it being
    /// built.
    at: usize,
    /// What the messages of the errors start with
    /// ([`seclang::Statement::place`]).
    place: String,
}

impl Applier<'_> {
    /// Fails with `msg`, at the directive or the part of it being built.
    pub(super) fn fail<T>(&mut self, msg: &str) -> Result<T, Refused> {
        let at = self.source.position(self.at);
        Err(Refused(error_at(self.file, at, &format!("{}{msg}", self.place), "")))
    }

    /// Fails because the file `name` of the directive could not be opened.
    pub(super) fn fail_to_open<T>(&mut self, name: &str, looked_at: &str) -> Result<T, Refused> {
        let at = self.source.position(self.at);
        let context = format!("{}{name}: Not able to open file. {looked_at}", self.place);
        Err(Refused(error_at(self.file, at, "", &context)))
    }

    /// Fails with the message of `result`, when it is one.
    fn check<T>(&mut self, result: Result<T, String>) -> Result<T, Refused> {
        result.or_else(|error| self.fail(&error))
    }

    fn directive(&mut self, directive: Directive<'_>) -> Result<(), Refused> {
        match directive {
            Directive::Rule { variables, operator, actions } => {
                let targets = self.targets(variables)?;
                let operator = self.operator(operator)?;
                let rule = self.rule(actions, RuleKind::SecRule(SecRule { targets, operator }))?;
                self.loader.add_rule(rule).map_err(Refused)
            }
            Directive::Action(actions) => {
                let rule = self.rule(actions, RuleKind::SecAction)?;
                self.loader.add_chain_of(rule);
                Ok(())
            }
            Directive::Script { path, actions } => {
                let script = Script::compile(&path).map_err(|error| format!("Failed to load script: {error}"));
                let script = self.check(script)?;
                let rule = self.rule(actions, RuleKind::SecRuleScript(script))?;
                // A rule as a `SecRule` is: it continues an open chain (or
                // starts one), and needs an id of its own.
                self.loader.add_rule(rule).map_err(Refused)
            }
            Directive::DefaultAction(actions) => self.default_action(actions),
            Directive::UpdateTarget { rules, variables } => {
                let targets = self.targets(variables)?;
                let exceptions = &mut self.loader.rules.properties.exceptions;
                match rules {
                    Rules::Id(id) => exceptions.update_targets_by_id(id, targets),
                    Rules::Tag(tag) => exceptions.update_targets_by_tag(&tag, targets),
                    Rules::Msg(msg) => exceptions.update_targets_by_msg(&msg, targets),
                }
                Ok(())
            }
            Directive::UpdateAction { id, actions } => {
                let WrittenActions { actions, transformations, .. } = self.actions(actions)?;
                self.loader.rules.properties.exceptions.update_actions_by_id(id, actions, transformations);
                Ok(())
            }
            Directive::Jwt(check) => self.jwt(check),
            Directive::Setting { setting, value } => self.setting(setting, &value),
        }
    }

    /// The rule of the directive being applied.
    fn rule(&mut self, actions: Vec<seclang::Action<'_>>, kind: RuleKind) -> Result<Rule, Refused> {
        let directive = self.at;
        let actions = self.actions(actions)?;
        self.at = directive;
        let rule = Rule::new(actions, self.file, self.line, kind);
        self.challenge_phase(rule.phase, rule.actions.disruptive())?;
        Ok(rule)
    }

    // -----------------------------------------------------------------------
    // Variables
    // -----------------------------------------------------------------------

    fn targets(&mut self, targets: Vec<Target>) -> Result<Targets, Refused> {
        let mut list = Targets::default();
        for t in targets {
            let var = self.var(t.var)?;
            match t.modifier {
                Some(Modifier::Exclusion) => list.excluded.push(Arc::new(var)),
                Some(Modifier::Count) => list.inspected.push(Arc::new(Variable::count(var))),
                None => list.inspected.push(Arc::new(var)),
            }
        }
        Ok(list)
    }

    /// A rule target or a macro variable.
    fn var(&mut self, v: VarRef) -> Result<Variable, Refused> {
        new_variable(v.name, v.selector).or_else(|error| self.fail(&error))
    }

    fn macro_string(&mut self, pieces: Vec<Piece<'_>>) -> Result<MacroString, Refused> {
        let mut string = MacroString::default();
        for piece in pieces {
            match piece {
                Piece::Text(text) => string.append_bytes(&text),
                Piece::Macro { var, .. } => string.append_var(self.var(var)?),
            }
        }
        Ok(string)
    }

    fn operator(&mut self, o: seclang::Operator<'_>) -> Result<RuleOperator, Refused> {
        let param = self.macro_string(o.param)?;
        let operator = operators::build(o.name, &param, self.file, &self.loader.rules.files);
        Ok(RuleOperator::new(self.check(operator)?, param, o.negated))
    }

    // -----------------------------------------------------------------------
    // Actions
    // -----------------------------------------------------------------------

    fn actions(&mut self, list: Vec<seclang::Action<'_>>) -> Result<WrittenActions, Refused> {
        let mut actions = WrittenActions::default();
        for action in list {
            self.at = action.span.start;
            self.action(action.kind, &mut actions)?;
        }
        Ok(actions)
    }

    /// Adds an action to those of its rule.
    fn action(&mut self, action: ActionKind<'_>, to: &mut WrittenActions) -> Result<(), Refused> {
        match action {
            // What a rule says of itself: the last one counts.
            ActionKind::Id(id) => to.id = Some(id),
            ActionKind::Phase(phase) => to.phase = Some(phase),
            ActionKind::Rev(rev) => to.metadata.rev = rev,
            ActionKind::Ver(ver) => to.metadata.ver = ver,
            ActionKind::Accuracy(accuracy) => to.metadata.accuracy = accuracy,
            ActionKind::Maturity(maturity) => to.metadata.maturity = maturity,
            ActionKind::Chain => to.chain = true,

            ActionKind::Transformation(transformation, written) => {
                to.transformations.push(Transformation::of_rule(transformation, &written));
            }
            ActionKind::LuaTransformation(script, written) => {
                let transformation = self.check(Transformation::lua(&script, &written))?;
                to.transformations.push(transformation);
            }

            ActionKind::Allow(allow) => to.add(RuleAction::Allow(allow)),
            ActionKind::Block => to.add(RuleAction::Block),
            ActionKind::Challenge(level) => to.add(RuleAction::Challenge(level)),
            ActionKind::Deny => to.add(RuleAction::Deny),
            ActionKind::Drop => to.add(RuleAction::Drop),
            ActionKind::Pass => to.add(RuleAction::Pass),
            ActionKind::Redirect(url) => to.add(RuleAction::Redirect(self.macro_string(url)?)),
            ActionKind::Status(status) => to.add(RuleAction::Status(status)),

            ActionKind::AuditLog => to.add(RuleAction::Logging(Logging::AuditLog)),
            ActionKind::NoAuditLog => to.add(RuleAction::Logging(Logging::NoAuditLog)),
            ActionKind::Log => to.add(RuleAction::Logging(Logging::Log)),
            ActionKind::NoLog => to.add(RuleAction::Logging(Logging::NoLog)),
            ActionKind::LogData(data) => to.add(RuleAction::LogData(self.macro_string(data)?)),
            ActionKind::Msg(msg) => to.add(RuleAction::Msg(self.macro_string(msg)?)),
            ActionKind::Severity(severity) => to.add(RuleAction::Severity(severity)),
            ActionKind::Tag(tag) => to.add(RuleAction::Tag(self.macro_string(tag)?)),
            ActionKind::SanitizeArg(name) => to.add(RuleAction::Sanitize(Sanitize::Arg(name.into_bytes()))),
            ActionKind::SanitizeRequestHeader(name) => {
                to.add(RuleAction::Sanitize(Sanitize::RequestHeader(name.into_bytes())))
            }
            ActionKind::SanitizeResponseHeader(name) => {
                to.add(RuleAction::Sanitize(Sanitize::ResponseHeader(name.into_bytes())))
            }
            ActionKind::SanitizeMatched => to.add(RuleAction::Sanitize(Sanitize::Matched)),
            ActionKind::SanitizeMatchedBytes { keep_start, keep_end } => {
                to.add(RuleAction::Sanitize(Sanitize::MatchedBytes { keep_start, keep_end }))
            }

            ActionKind::Capture => to.capture = true,
            ActionKind::ExpireVar(expiry) => to.add(RuleAction::ExpireVar(self.macro_string(expiry)?)),
            ActionKind::InitCol { collection, key } => to.add(RuleAction::InitCol(collection, self.macro_string(key)?)),
            ActionKind::SetEnv(assignment) => to.add(RuleAction::SetEnv(self.macro_string(assignment)?)),
            ActionKind::SetRsc(key) => to.add(RuleAction::SetIdentifier(Identifier::Resource, self.macro_string(key)?)),
            ActionKind::SetSid(key) => to.add(RuleAction::SetIdentifier(Identifier::Session, self.macro_string(key)?)),
            ActionKind::SetUid(key) => to.add(RuleAction::SetIdentifier(Identifier::User, self.macro_string(key)?)),
            ActionKind::SetVar { collection, key, change } => {
                let key = self.macro_string(key)?;
                let operation = match change {
                    seclang::VariableChange::Set(value) => SetVarOperation::Set(self.macro_string(value)?),
                    seclang::VariableChange::Add(value) => SetVarOperation::Add(self.macro_string(value)?),
                    seclang::VariableChange::Subtract(value) => SetVarOperation::Subtract(self.macro_string(value)?),
                    seclang::VariableChange::One => SetVarOperation::SetToOne,
                    seclang::VariableChange::Unset => SetVarOperation::Unset,
                };
                to.add(RuleAction::SetVar(SetVar::new(collection, key, operation)))
            }

            ActionKind::Ctl(change) => {
                // `ctl:auditEngine` needs the audit log set up even when
                // `SecAuditEngine` is off.
                if matches!(&change, seclang::Ctl::AuditEngine(status) if *status != AuditEngine::Off) {
                    self.loader.rules.properties.audit_log.turned_on_by_ctl = true;
                }
                to.add(RuleAction::Ctl(change))
            }
            ActionKind::Exec(script) => to.add(self.check(RuleAction::exec(&script))?),
            ActionKind::MultiMatch => to.multi_match = true,
            ActionKind::Skip(rules) => to.add(RuleAction::Skip(rules)),
            ActionKind::SkipAfter(marker) => to.add(RuleAction::SkipAfter(marker.into())),
            ActionKind::XmlNs { prefix, uri } => to.add(RuleAction::XmlNs { prefix, uri }),
        }
        Ok(())
    }

    /// `challenge` answers the request with a page, before its response: a
    /// rule of a later phase cannot have it (nor `block` there, through
    /// `SecDefaultAction`).
    fn challenge_phase(&mut self, phase: Phase, disruptive: Option<&RuleAction>) -> Result<(), Refused> {
        if phase > Phase::RequestBody && matches!(disruptive, Some(RuleAction::Challenge(_))) {
            return self.fail(&format!(
                "The action challenge is for the phases of the request (1 and 2), not phase {}.",
                phase.number()
            ));
        }
        Ok(())
    }

    /// `SecDefaultAction`
    fn default_action(&mut self, actions: Vec<seclang::Action<'_>>) -> Result<(), Refused> {
        let directive = self.at;
        let WrittenActions { phase, actions, transformations, .. } = self.actions(actions)?;
        self.at = directive;
        if transformations.iter().any(Transformation::is_none) {
            return self.fail("The transformation none is not suitable to be part of the SecDefaultActions");
        }
        // `block` stands for the action given here, so it is not one.
        if !actions.iter().any(RuleAction::is_disruptive) {
            return self.fail("SecDefaultAction must specify a disruptive action.");
        }
        let phase = phase.unwrap_or(Phase::RequestHeaders);
        let defaults = PhaseDefaults { actions: actions.into_iter().map(Arc::new).collect(), transformations };
        let disruptive = defaults.actions.iter().map(|a| &**a).rfind(|a| a.is_disruptive());
        self.challenge_phase(phase, disruptive)?;
        if self.loader.has_default_actions(phase) {
            let msg = format!(
                "SecDefaultActions can only be placed once per phase and configuration context. Phase {} was informed already.",
                phase.number()
            );
            return self.fail(&msg);
        }
        self.loader.rules.properties.default_actions[phase.index()] = defaults;
        Ok(())
    }
}
