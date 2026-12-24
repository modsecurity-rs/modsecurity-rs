//! The run time actions of a rule, in the order they run.
//!
//! A rule has two moments for its actions. On every match of its operator
//! the actions that name the record of a collection (`initcol`, `setsid`,
//! `setuid`, `setrsc`) and then the `setvar`s run, whatever becomes of the
//! chain. Once the whole chain matched, the other actions run in a fixed
//! order: the `tag`s, `severity`, `logdata`, `msg`, the remaining actions as
//! written, and last the disruptive action. What runs in the end is up to
//! the rule set too: see
//! [`MatchActions`](crate::rules_set::plan::MatchActions).

use std::sync::Arc;

use crate::actions::RuleAction;
use crate::run_time_string::RunTimeString;

/// The run time actions of a rule, in the order they run (see [`stage`]).
#[derive(Debug, Default)]
pub struct Actions(Vec<Arc<RuleAction>>);

/// Where an action runs among those of its rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Stage {
    /// Names the record of a collection.
    Record,
    SetVar,
    Tag,
    Severity,
    LogData,
    Msg,
    Other,
    Disruptive,
}

/// The stage of `a`.
pub(crate) fn stage(a: &RuleAction) -> Stage {
    match a {
        RuleAction::InitCol(..) | RuleAction::SetIdentifier(..) => Stage::Record,
        RuleAction::SetVar(_) => Stage::SetVar,
        RuleAction::Tag(_) => Stage::Tag,
        RuleAction::Severity(_) => Stage::Severity,
        RuleAction::LogData(_) => Stage::LogData,
        RuleAction::Msg(_) => Stage::Msg,
        a if a.is_disruptive() => Stage::Disruptive,
        _ => Stage::Other,
    }
}

impl From<Vec<RuleAction>> for Actions {
    /// The actions of a rule, as written.
    fn from(written: Vec<RuleAction>) -> Self {
        let mut actions = Actions::default();
        for a in written {
            actions.add(a);
        }
        actions
    }
}

impl Actions {
    /// Adds a run time action. A rule has one `severity`, `logdata`, `msg`
    /// and disruptive action: a later one replaces the earlier.
    fn add(&mut self, a: RuleAction) {
        let at = stage(&a);
        if matches!(at, Stage::Severity | Stage::LogData | Stage::Msg | Stage::Disruptive) {
            self.0.retain(|b| stage(b) != at);
        }
        // After the actions of its stage and of the ones before it.
        let place = self.0.partition_point(|b| stage(b) <= at);
        self.0.insert(place, Arc::new(a));
    }

    pub fn all(&self) -> &[Arc<RuleAction>] {
        &self.0
    }

    pub fn tags(&self) -> impl Iterator<Item = &RunTimeString> {
        self.0.iter().filter_map(|a| match &**a {
            RuleAction::Tag(tag) => Some(tag),
            _ => None,
        })
    }

    pub fn severity(&self) -> Option<u8> {
        self.0.iter().find_map(|a| match &**a {
            RuleAction::Severity(severity) => Some(*severity),
            _ => None,
        })
    }

    pub fn log_data(&self) -> Option<&RunTimeString> {
        self.0.iter().find_map(|a| match &**a {
            RuleAction::LogData(l) => Some(l),
            _ => None,
        })
    }

    pub fn msg(&self) -> Option<&RunTimeString> {
        self.0.iter().find_map(|a| match &**a {
            RuleAction::Msg(m) => Some(m),
            _ => None,
        })
    }

    /// The disruptive action (`deny`, `pass`, ...): the last one.
    pub fn disruptive(&self) -> Option<&RuleAction> {
        self.0.last().map(|a| &**a).filter(|a| a.is_disruptive())
    }
}

#[cfg(test)]
mod tests {
    use crate::rules_set::RulesBuilder;

    #[test]
    fn order() {
        let mut rules = RulesBuilder::new();
        rules
            .load(
                "SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,status:403,msg:'m',setvar:tx.a=1,ctl:ruleEngine=Off,\\
                 tag:'t1',logdata:'d',capture,severity:2,tag:'t2',setvar:tx.b=2,setuid:u,skip:1,t:none\"",
            )
            .unwrap();
        let entry = &rules.by_phase.for_phase(modsecurity_seclang::values::Phase::RequestHeaders)[0];
        let names: Vec<_> = entry.as_rule().unwrap().actions.all().iter().map(|a| a.name()).collect();
        assert_eq!(names.join(" "), "setuid setvar setvar tag tag severity logdata msg status ctl skip deny");
    }

    /// A rule has one severity, logdata, msg and disruptive action.
    #[test]
    fn the_last_one_counts() {
        let mut rules = RulesBuilder::new();
        rules
            .load("SecRule ARGS \"@rx x\" \"id:1,phase:1,deny,msg:'first',severity:2,pass,msg:'second',severity:5\"")
            .unwrap();
        let entry = &rules.by_phase.for_phase(modsecurity_seclang::values::Phase::RequestHeaders)[0];
        let rule = entry.as_rule().unwrap();
        let actions = &rule.actions;
        assert_eq!(actions.all().len(), 3);
        assert_eq!(rule.actions.severity(), Some(5));
        assert_eq!(*actions.msg().unwrap().text(), *b"second");
        assert_eq!(actions.disruptive().unwrap().name(), "pass");
    }
}
