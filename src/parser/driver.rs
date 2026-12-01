//! The driver loads SecLang configurations (`build.rs`) into a rule set of
//! their own: the configuration properties and the rules of every phase.

use std::sync::Arc;

use crate::phases::{NUMBER_OF_PHASES, Phases};
use crate::rule::Rule;
use crate::rules_set::RulesSet;
use crate::rules_set::entry::Entry;
use crate::rules_set::marker::Marker;
use crate::utils::system::is_file;

/// A position in a configuration file, for error messages: the file (an
/// index in the driver's file names), and 1-based line and column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Position {
    pub file: usize,
    pub line: usize,
    pub column: usize,
}

/// Where the last `SecRule` lives: the rule at `index` of phase `phase`,
/// followed `depth` times through its chained children.
#[derive(Debug, Clone, Copy)]
struct LastRule {
    phase: Phases,
    index: usize,
    depth: usize,
}

/// One load of a configuration: the rule set it builds, and what only the
/// parsing needs.
pub struct Driver {
    /// The rules and the properties the configuration gives, merged into
    /// the rule set loading them once the whole load succeeded.
    pub(crate) rules: RulesSet,

    /// The file names referenced by the locations.
    filenames: Vec<String>,

    /// The last `SecRule` added, which a chained rule attaches to.
    last_rule: Option<LastRule>,

    /// The phases for which the rule set this driver loads into has a
    /// `SecDefaultAction` already: a second one is refused as within one
    /// load.
    pub(crate) default_actions_taken: [bool; NUMBER_OF_PHASES],
}

impl Default for Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver {
    pub fn new() -> Self {
        Driver {
            rules: RulesSet::new(),
            filenames: Vec::new(),
            last_rule: None,
            default_actions_taken: [false; NUMBER_OF_PHASES],
        }
    }

    /// Whether a `SecDefaultAction` is set for the phase with the index
    /// `phase`, by this load or by the rule set it loads into.
    pub(crate) fn has_default_actions(&self, phase: usize) -> bool {
        self.default_actions_taken[phase] || !self.rules.properties.default_actions[phase].is_empty()
    }

    /// Records a file name and returns its index.
    pub(crate) fn add_filename(&mut self, name: String) -> usize {
        self.filenames.push(name);
        self.filenames.len() - 1
    }

    pub(crate) fn filename(&self, index: usize) -> &str {
        self.filenames.get(index).map(String::as_str).unwrap_or("")
    }

    /// Adds a `SecMarker` to every phase.
    pub fn add_sec_marker(&mut self, marker: &str, file_name: &str, line_number: usize) {
        for phase in Phases::ALL {
            let mut rule = Marker::new(marker, file_name, line_number);
            rule.phase = phase;
            self.rules.rules_set_phases.insert(Arc::new(Entry::Marker(rule)));
        }
    }

    /// Adds a `SecAction` rule (a `SecRule` or `SecRuleScript` is added by
    /// [`Self::add_sec_rule`], which also chains it).
    pub fn add_rule(&mut self, rule: Rule) {
        self.rules.rules_set_phases.insert(Arc::new(Entry::Rule(rule)));
    }

    /// The rule `last_rule` points to.
    fn last_rule_mut(&mut self) -> Option<&mut Rule> {
        let lr = self.last_rule?;
        let arc = self.rules.rules_set_phases.for_phase_mut(lr.phase).get_mut(lr.index)?;
        // While parsing, the driver holds the only reference to its rules.
        let mut r = Arc::get_mut(arc)?.as_rule_mut()?;
        for _ in 0..lr.depth {
            r = r.chain.next.as_deref_mut()?;
        }
        Some(r)
    }

    /// Adds a `SecRule` or `SecRuleScript`, or chains it to the previous
    /// one when that one has the `chain` action.
    pub fn add_sec_rule(&mut self, mut r: Rule) -> bool {
        // A rule after one with the `chain` action continues that chain.
        if let Some(last) = self.last_rule_mut()
            && last.chain.continued
        {
            r.set_phase(last.phase());
            if r.has_disruptive_action() {
                self.rules
                    .properties
                    .parser_error
                    .push_str("Disruptive actions can only be specified by chain starter rules.");
                return false;
            }
            r.chain.is_continuation = true;
            last.chain.next = Some(Box::new(r));
            if let Some(lr) = self.last_rule.as_mut() {
                lr.depth += 1;
            }
            return true;
        }

        // The rule must have an id (0 is one), used by no other rule.
        let Some(id) = r.rule_id else {
            self.rules
                .properties
                .parser_error
                .push_str(&format!("Rules must have an ID. File: {} at line: {}\n", r.file_name, r.line_number));
            return false;
        };

        for phase in Phases::ALL {
            let rules = self.rules.rules_set_phases.for_phase(phase);
            for lr in rules {
                if lr.unique_id() == Some(id) {
                    self.rules.properties.parser_error.push_str(&format!("Rule id: {} is duplicated\n", id));
                    return false;
                }
            }
        }

        let phase = r.phase();
        self.rules.rules_set_phases.insert(Arc::new(Entry::Rule(r)));
        let index = self.rules.rules_set_phases.for_phase(phase).len() - 1;
        self.last_rule = Some(LastRule { phase, index, depth: 0 });
        true
    }

    /// Parses the rules in `f`; `reference` names their
    /// origin in the error messages. Returns whether the rules were valid
    /// (the errors are in `properties.parser_error`).
    #[cfg(test)]
    pub fn parse(&mut self, f: &str, reference: &str) -> bool {
        self.parse_bytes(f.as_bytes(), reference)
    }

    pub(crate) fn parse_bytes(&mut self, f: &[u8], reference: &str) -> bool {
        self.last_rule = None;
        let idx = self.add_filename(Self::reference_name(reference));
        crate::parser::build::load(self, f, idx).is_ok()
    }

    fn reference_name(reference: &str) -> String {
        if reference.is_empty() { "<<reference missing or not informed>>".to_string() } else { reference.to_string() }
    }

    /// `parse_bytes`, reading the statements of the top file one by one (the
    /// way used after a syntax error), for the tests.
    #[cfg(test)]
    pub(crate) fn parse_bytes_incremental(&mut self, f: &[u8], reference: &str) -> bool {
        self.last_rule = None;
        let idx = self.add_filename(Self::reference_name(reference));
        crate::parser::build::load_with(self, f, idx, false).is_ok()
    }

    /// Parses the rules of the file `f`.
    pub fn parse_file(&mut self, f: &str) -> bool {
        let content = if is_file(f) { std::fs::read(f).ok() } else { None };
        let Some(content) = content else {
            self.rules.properties.parser_error.push_str(&format!("Failed to open the file: {}\n", f));
            return false;
        };
        self.parse_bytes(&content, f)
    }

    /// Appends the error message `m` and its context `c` to the parser
    /// errors; the first error also writes the position header.
    pub(crate) fn error(&mut self, at: Position, m: &str, c: &str) {
        if self.rules.properties.parser_error.is_empty() {
            let header =
                format!("Rules error. File: {}. Line: {}. Column: {}. ", self.filename(at.file), at.line, at.column);
            self.rules.properties.parser_error.push_str(&header);
        }
        if !m.is_empty() {
            self.rules.properties.parser_error.push_str(m);
            self.rules.properties.parser_error.push(' ');
        }
        if !c.is_empty() {
            self.rules.properties.parser_error.push_str(c);
        }
    }
}
