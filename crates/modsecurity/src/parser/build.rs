//! Applying a configuration: what the statements the parser gives
//! (`modsecurity-seclang`, as `parser::syntax`) build.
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

use crate::actions::block::Block;
use crate::actions::capture::Capture;
use crate::actions::ctl::Ctl;
use crate::actions::disruptive::allow::Allow;
use crate::actions::disruptive::challenge::Challenge;
use crate::actions::disruptive::deny::Deny;
use crate::actions::disruptive::drop::Drop;
use crate::actions::disruptive::pass::Pass;
use crate::actions::disruptive::redirect::Redirect;
use crate::actions::exec::Exec;
use crate::actions::expire_var::ExpireVar;
use crate::actions::init_col::InitCol;
use crate::actions::log_data::LogData;
use crate::actions::logging::Logging;
use crate::actions::msg::Msg;
use crate::actions::multi_match::MultiMatch;
use crate::actions::rule_action::RuleAction;
use crate::actions::sanitize::Sanitize;
use crate::actions::set_env::SetEnv;
use crate::actions::set_identifier::{Identifier, SetIdentifier};
use crate::actions::set_var::{Destination, SetVar, SetVarOperation};
use crate::actions::severity::Severity;
use crate::actions::skip::Skip;
use crate::actions::skip_after::SkipAfter;
use crate::actions::status::Status;
use crate::actions::tag::Tag;
use crate::actions::transformation::Transformation;
use crate::actions::xmlns::XmlNs;
use crate::audit_log::AuditLogStatus;
use crate::collection::Persistent;
use crate::lua::Lua;
use crate::operators::operator::{self, RuleOperator};
use crate::parser::driver::{Driver, Failed, Position, Res};
use crate::parser::syntax::{self, ActionKind, Directive, Modifier, Piece, Rules, Target, VarRef, json, values};
use crate::phases::Phase;
use crate::rule::sec_rule::SecRule;
use crate::rule::{Rule, RuleActions, RuleKind};
use crate::rules_set::properties::PhaseDefaults;
use crate::run_time_string::RunTimeString;
use crate::variables::new_variable;
use crate::variables::variable::{Targets, Variable};

/// Loads the configuration `data`, read from the file `file` (an index in
/// the driver's file names): each statement is applied before the next is
/// read. `whole_file: false` reads the statements one by one even when
/// the file has no syntax error, as after one (the tests compare both
/// ways).
pub(crate) fn load_with(driver: &mut Driver, data: &[u8], file: usize, whole_file: bool) -> Res<()> {
    let source = syntax::Source::new(data);
    let statements = if whole_file { syntax::statements(&source) } else { syntax::statements_one_by_one(&source) };
    for statement in statements {
        apply(driver, file, &source, statement)?;
    }
    Ok(())
}

/// Loads the configuration in JSON `data`, read from the file `file`, as
/// [`load_with`] does.
pub(crate) fn load_json(driver: &mut Driver, data: &[u8], file: usize) -> Res<()> {
    let source = syntax::Source::new(data);
    for directive in json::directives(&source) {
        // A rule starts a chain of its own, whatever came before it.
        driver.end_chain();
        match directive {
            Ok(statements) => {
                for statement in statements {
                    apply(driver, file, &source, Ok(statement))?;
                }
            }
            Err(e) => apply(driver, file, &source, Err(e))?,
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
    driver: &mut Driver,
    file: usize,
    source: &syntax::Source<'_>,
    statement: Result<syntax::Statement<'_>, syntax::SyntaxError>,
) -> Res<()> {
    let position = |at: usize| {
        let syntax::Position { line, column } = source.position(at);
        Position { file, line, column }
    };
    match statement {
        Ok(syntax::Statement { directive, span, place }) => {
            // The line of the keyword.
            let line = position(span.start).line;
            let mut b = Builder { driver, file, position: &position, line, at: span.start, place };
            b.directive(directive)
        }
        Err(e) => {
            let message = syntax_error_message(source.bytes(), &e);
            Err(Failed(driver.error_at(position(e.span.start), &message, "")))
        }
    }
}

/// The message of a syntax error in the configuration `data`, in the
/// words of libmodsecurity (the C API gives it to the server, which logs
/// it). The text after `Invalid input:` is the file's, as UTF-8 (as in
/// every other message about the configuration).
fn syntax_error_message(data: &[u8], e: &syntax::SyntaxError) -> String {
    match &e.kind {
        syntax::SyntaxErrorKind::UnexpectedEndOfLine => "Unexpected end of line.".to_string(),
        syntax::SyntaxErrorKind::InvalidInput => {
            format!("Invalid input: {}", String::from_utf8_lossy(&data[e.span.start..e.span.end]))
        }
        syntax::SyntaxErrorKind::Refused(message) => message.clone(),
    }
}

/// Applies one statement.
pub(super) struct Builder<'d> {
    pub(super) driver: &'d mut Driver,
    file: usize,
    /// Where an offset of the file is.
    position: &'d dyn Fn(usize) -> Position,
    /// The line of the directive keyword.
    pub(super) line: usize,
    /// Where errors are reported: the directive, or the part of it being
    /// built.
    at: usize,
    /// What the messages of the errors start with
    /// ([`syntax::Statement::place`]).
    place: String,
}

impl Builder<'_> {
    /// Fails with `msg`, at the directive or the part of it being built.
    pub(super) fn fail<T>(&mut self, msg: &str) -> Res<T> {
        let at = (self.position)(self.at);
        Err(Failed(self.driver.error_at(at, &format!("{}{msg}", self.place), "")))
    }

    /// Fails because the file `name` of the directive could not be opened.
    pub(super) fn fail_to_open<T>(&mut self, name: &str, looked_at: &str) -> Res<T> {
        let at = (self.position)(self.at);
        let context = format!("{}{name}: Not able to open file. {looked_at}", self.place);
        Err(Failed(self.driver.error_at(at, "", &context)))
    }

    pub(super) fn file_name(&self) -> String {
        self.driver.filename(self.file).to_string()
    }

    /// Fails with the message of `result`, when it is one.
    fn check<T>(&mut self, result: Result<T, String>) -> Res<T> {
        result.or_else(|error| self.fail(&error))
    }

    fn directive(&mut self, directive: Directive<'_>) -> Res<()> {
        match directive {
            Directive::Rule { variables, operator, actions } => {
                let variables = self.targets(variables)?.of_rule();
                let operator = self.operator(operator)?;
                let rule = self.rule(actions, RuleKind::SecRule(SecRule::new(operator, variables)))?;
                self.driver.add_sec_rule(rule).map_err(Failed)
            }
            Directive::Action(actions) => {
                let rule = self.rule(actions, RuleKind::SecAction)?;
                self.driver.add_rule(rule);
                Ok(())
            }
            Directive::Script { path, actions } => {
                let script = Lua::compile(&path).map_err(|error| format!("Failed to load script: {error}"));
                let script = self.check(script)?;
                let rule = self.rule(actions, RuleKind::SecRuleScript(script))?;
                // A rule as a `SecRule` is: it continues an open chain (or
                // starts one), and needs an id of its own.
                self.driver.add_sec_rule(rule).map_err(Failed)
            }
            Directive::DefaultAction(actions) => self.default_action(actions),
            Directive::UpdateTarget { rules, variables } => {
                let targets = self.targets(variables)?;
                let exceptions = &mut self.driver.rules.properties.exceptions;
                match rules {
                    Rules::Id(id) => exceptions.update_targets_by_id(id, targets),
                    Rules::Tag(tag) => exceptions.update_targets_by_tag(&tag, targets),
                    Rules::Msg(msg) => exceptions.update_targets_by_msg(&msg, targets),
                }
                Ok(())
            }
            Directive::UpdateAction { id, actions } => {
                let RuleActions { actions, transformations, .. } = self.actions(actions)?;
                self.driver.rules.properties.exceptions.update_actions_by_id(id, actions, transformations);
                Ok(())
            }
            Directive::Setting { name, value } => self.setting(name, &value),
        }
    }

    /// The rule of the directive being applied.
    fn rule(&mut self, actions: Vec<syntax::Action<'_>>, kind: RuleKind) -> Res<Rule> {
        let directive = self.at;
        let actions = self.actions(actions)?;
        self.at = directive;
        let rule = Rule::new(actions, self.driver.filename(self.file), self.line, kind);
        self.challenge_phase(rule.phase(), rule.actions().disruptive())?;
        Ok(rule)
    }

    // -----------------------------------------------------------------------
    // Variables
    // -----------------------------------------------------------------------

    fn targets(&mut self, targets: Vec<Target>) -> Res<Targets> {
        let mut list = Targets::default();
        for t in targets {
            let var = self.var(t.var)?;
            match t.modifier {
                Some(Modifier::Exclusion) => list.excluded.push(var),
                Some(Modifier::Count) => list.inspected.push(Variable::count(var)),
                None => list.inspected.push(var),
            }
        }
        Ok(list)
    }

    /// A rule target or a macro variable.
    fn var(&mut self, v: VarRef) -> Res<Variable> {
        new_variable(v.name, v.selector).or_else(|error| self.fail(&error.to_string()))
    }

    fn run_time_string(&mut self, pieces: Vec<Piece<'_>>) -> Res<RunTimeString> {
        let mut string = RunTimeString::new();
        for piece in pieces {
            match piece {
                Piece::Text(text) => string.append_bytes(&text),
                Piece::Macro { var, .. } => string.append_var(self.var(var)?),
            }
        }
        Ok(string)
    }

    fn operator(&mut self, o: syntax::Operator<'_>) -> Res<RuleOperator> {
        let param = self.run_time_string(o.param)?;
        let operator = operator::build(o.name, &param, &self.file_name());
        Ok(RuleOperator::new(self.check(operator)?, param, o.negated))
    }

    // -----------------------------------------------------------------------
    // Actions
    // -----------------------------------------------------------------------

    fn actions(&mut self, list: Vec<syntax::Action<'_>>) -> Res<RuleActions> {
        let mut actions = RuleActions::default();
        for action in list {
            self.at = action.span.start;
            self.action(action.kind, &mut actions)?;
        }
        Ok(actions)
    }

    /// Adds an action to those of its rule.
    fn action(&mut self, action: ActionKind<'_>, to: &mut RuleActions) -> Res<()> {
        match action {
            // What a rule says of itself: the last one counts.
            ActionKind::Id(id) => to.id = Some(id),
            ActionKind::Phase(phase) => to.phase = Some(phase_of(phase)),
            ActionKind::Rev(rev) => to.metadata.rev = rev,
            ActionKind::Ver(ver) => to.metadata.ver = ver,
            ActionKind::Accuracy(accuracy) => to.metadata.accuracy = accuracy,
            ActionKind::Maturity(maturity) => to.metadata.maturity = maturity,
            ActionKind::Chain => to.chain = true,

            ActionKind::Transformation(transformation, written) => {
                to.transformations.push(Transformation::new(transformation, &written));
            }
            ActionKind::LuaTransformation(script, written) => {
                let transformation = self.check(Transformation::lua(&script, &written))?;
                to.transformations.push(transformation);
            }

            ActionKind::Allow(allow) => to.add(Allow(allow)),
            ActionKind::Block => to.add(Block),
            ActionKind::Challenge(level) => to.add(Challenge(level)),
            ActionKind::Deny => to.add(Deny),
            ActionKind::Drop => to.add(Drop),
            ActionKind::Pass => to.add(Pass),
            ActionKind::Redirect(url) => to.add(Redirect::new(self.run_time_string(url)?)),
            ActionKind::Status(status) => to.add(Status(status)),

            ActionKind::AuditLog => to.add(Logging::AuditLog),
            ActionKind::NoAuditLog => to.add(Logging::NoAuditLog),
            ActionKind::Log => to.add(Logging::Log),
            ActionKind::NoLog => to.add(Logging::NoLog),
            ActionKind::LogData(data) => to.add(LogData::new(self.run_time_string(data)?)),
            ActionKind::Msg(msg) => to.add(Msg::new(self.run_time_string(msg)?)),
            ActionKind::Severity(severity) => to.add(Severity(severity)),
            ActionKind::Tag(tag) => to.add(Tag::new(self.run_time_string(tag)?)),
            ActionKind::SanitizeArg(name) => to.add(Sanitize::argument(&name)),
            ActionKind::SanitizeRequestHeader(name) => to.add(Sanitize::request_header(&name)),
            ActionKind::SanitizeResponseHeader(name) => to.add(Sanitize::response_header(&name)),
            ActionKind::SanitizeMatched => to.add(Sanitize::matched()),
            ActionKind::SanitizeMatchedBytes { keep_start, keep_end } => {
                to.add(Sanitize::matched_bytes(keep_start, keep_end))
            }

            ActionKind::Capture => to.add(Capture),
            ActionKind::ExpireVar(expiry) => to.add(ExpireVar::new(self.run_time_string(expiry)?)),
            ActionKind::InitCol { collection, key } => {
                to.add(InitCol::new(persistent(collection), self.run_time_string(key)?))
            }
            ActionKind::SetEnv(assignment) => to.add(SetEnv::new(self.run_time_string(assignment)?)),
            ActionKind::SetRsc(key) => to.add(SetIdentifier::new(Identifier::Resource, self.run_time_string(key)?)),
            ActionKind::SetSid(key) => to.add(SetIdentifier::new(Identifier::Session, self.run_time_string(key)?)),
            ActionKind::SetUid(key) => to.add(SetIdentifier::new(Identifier::User, self.run_time_string(key)?)),
            ActionKind::SetVar { collection, key, change } => {
                let destination = match collection {
                    values::Collection::Tx => Destination::Tx,
                    values::Collection::Persistent(collection) => Destination::Persistent(persistent(collection)),
                };
                let key = self.run_time_string(key)?;
                let operation = match change {
                    syntax::SetVar::Set(value) => SetVarOperation::Set(self.run_time_string(value)?),
                    syntax::SetVar::Add(value) => SetVarOperation::Add(self.run_time_string(value)?),
                    syntax::SetVar::Subtract(value) => SetVarOperation::Subtract(self.run_time_string(value)?),
                    syntax::SetVar::One => SetVarOperation::SetToOne,
                    syntax::SetVar::Unset => SetVarOperation::Unset,
                };
                to.add(SetVar::new(destination, key, operation))
            }

            ActionKind::Ctl(change) => {
                // `ctl:auditEngine` needs the audit log set up even when
                // `SecAuditEngine` is off.
                if matches!(&change, syntax::Ctl::AuditEngine(status) if *status != AuditLogStatus::Off) {
                    self.driver.rules.properties.audit_log.set_ctl_audit_engine_active();
                }
                to.add(Ctl(change))
            }
            ActionKind::Exec(script) => to.add(self.check(Exec::new(&script))?),
            ActionKind::MultiMatch => to.add(MultiMatch),
            ActionKind::Skip(rules) => to.add(Skip(rules)),
            ActionKind::SkipAfter(marker) => to.add(SkipAfter::new(&marker)),
            ActionKind::XmlNs { prefix, uri } => to.add(XmlNs { prefix, uri }),
        }
        Ok(())
    }

    /// `challenge` answers the request with a page, before its response: a
    /// rule of a later phase cannot have it (nor `block` there, through
    /// `SecDefaultAction`).
    fn challenge_phase(&mut self, phase: Phase, disruptive: Option<&RuleAction>) -> Res<()> {
        if phase > Phase::RequestBody && matches!(disruptive, Some(RuleAction::Challenge(_))) {
            return self.fail(&format!(
                "The action challenge is for the phases of the request (1 and 2), not phase {}.",
                phase.number()
            ));
        }
        Ok(())
    }

    /// `SecDefaultAction`
    fn default_action(&mut self, actions: Vec<syntax::Action<'_>>) -> Res<()> {
        let directive = self.at;
        let RuleActions { phase, actions, transformations, .. } = self.actions(actions)?;
        self.at = directive;
        if transformations.iter().any(Transformation::is_none) {
            return self.fail("The transformation none is not suitable to be part of the SecDefaultActions");
        }
        // `block` stands for the action given here.
        if !actions.iter().any(|a| a.is_disruptive() && !matches!(a, RuleAction::Block(_))) {
            return self.fail("SecDefaultAction must specify a disruptive action.");
        }
        let phase = phase.unwrap_or(Phase::RequestHeaders);
        let defaults = PhaseDefaults { actions: actions.into_iter().map(Arc::new).collect(), transformations };
        let disruptive = defaults.actions.iter().map(|a| &**a).rfind(|a| a.is_disruptive());
        self.challenge_phase(phase, disruptive)?;
        if self.driver.has_default_actions(phase) {
            let msg = format!(
                "SecDefaultActions can only be placed once per phase and configuration context. Phase {} was informed already.",
                phase.number()
            );
            return self.fail(&msg);
        }
        self.driver.rules.properties.default_actions[phase.index()] = defaults;
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// The values of the parser
// ---------------------------------------------------------------------------

fn phase_of(phase: values::Phase) -> Phase {
    match phase {
        values::Phase::Connection => Phase::Connection,
        values::Phase::RequestHeaders => Phase::RequestHeaders,
        values::Phase::RequestBody => Phase::RequestBody,
        values::Phase::ResponseHeaders => Phase::ResponseHeaders,
        values::Phase::ResponseBody => Phase::ResponseBody,
        values::Phase::Logging => Phase::Logging,
    }
}

fn persistent(collection: values::Persistent) -> Persistent {
    match collection {
        values::Persistent::Global => Persistent::Global,
        values::Persistent::Ip => Persistent::Ip,
        values::Persistent::Resource => Persistent::Resource,
        values::Persistent::Session => Persistent::Session,
        values::Persistent::User => Persistent::User,
    }
}
