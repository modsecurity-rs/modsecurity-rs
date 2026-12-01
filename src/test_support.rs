//! Helpers shared by the unit tests of the crate: a debug log kept in
//! memory, rule sets that write to one, and rules and variables built in
//! code.

pub use crate::actions::rule_action::RuleAction;
use crate::debug_log::DebugLog;
use crate::rule::{Rule, RuleKind};
use crate::rules_set::RulesSet;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use crate::variables::variable::Variable;
use crate::variables::{VariableSelector, new_variable};
use std::sync::{Arc, Mutex};

/// A debug log for tests: keeps every message (level 9) with its level.
#[derive(Debug, Default)]
pub struct CaptureLog {
    lines: Captured,
}

/// The messages of a [`CaptureLog`], readable after the log is given
/// to a rule set.
#[derive(Debug, Default, Clone)]
pub struct Captured(Arc<Mutex<Vec<(u8, String)>>>);

impl Captured {
    /// The messages so far.
    pub fn messages(&self) -> Vec<String> {
        self.0.lock().unwrap().iter().map(|(_, m)| m.clone()).collect()
    }

    /// The messages so far, one `[level] message` line each.
    pub fn text(&self) -> String {
        self.0.lock().unwrap().iter().map(|(level, m)| format!("[{level}] {m}\n")).collect()
    }
}

impl CaptureLog {
    /// The messages so far of the capture log installed in `log`.
    pub fn lines_of(log: &dyn DebugLog) -> Vec<String> {
        let any: &dyn std::any::Any = log;
        any.downcast_ref::<CaptureLog>().expect("a CaptureLog").lines.messages()
    }
}

/// A rule set with a capture log, and the messages of that log.
pub fn rules_with_log() -> (RulesSet, Captured) {
    let log = CaptureLog::default();
    let captured = log.lines.clone();
    (RulesSet::with_debug_log(Box::new(log)), captured)
}

impl DebugLog for CaptureLog {
    fn write(&self, level: u8, msg: &str) {
        self.lines.0.lock().unwrap().push((level, msg.to_string()));
    }
    fn write_ctx(&self, level: u8, _id: &str, _uri: &str, msg: &str) {
        self.write(level, msg);
    }
    fn level(&self) -> Option<u8> {
        Some(9)
    }
    fn set_level(&mut self, _level: u8) {}
    fn file(&self) -> Option<&str> {
        None
    }
    fn set_file(&mut self, _file_name: &str) -> Result<(), String> {
        Ok(())
    }
}

pub fn rules() -> RulesSet {
    RulesSet::with_debug_log(Box::new(CaptureLog::default()))
}

/// The debug messages logged so far.
pub fn logs(t: &Transaction<'_>) -> Vec<String> {
    CaptureLog::lines_of(t.rules.properties.debug_log.as_ref())
}

pub fn has_log(t: &Transaction<'_>, msg: &str) -> bool {
    logs(t).iter().any(|l| l == msg)
}

/// A `SecAction` with these actions.
pub fn rule(actions: Vec<RuleAction>) -> Rule {
    Rule::new(Vec::new(), actions, Vec::new(), "test.conf", 1, RuleKind::SecAction)
}

pub fn rts(s: &str) -> RunTimeString {
    RunTimeString::from_text(s)
}

/// `TX:<name>` as a `setvar` target (the key is a macro string).
pub fn tx(name: &str) -> Variable {
    new_variable("TX", VariableSelector::Dynamic(rts(name))).expect("TX is a variable")
}
