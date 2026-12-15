//! The driver loads SecLang configurations (`build.rs`) into a rule set of
//! their own: the configuration properties and the rules of every phase.

use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::Arc;

use crate::phases::{NUMBER_OF_PHASES, Phase};
use crate::rule::{Id, Rule};
use crate::rules_set::RulesBuilder;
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
    phase: Phase,
    index: usize,
    depth: usize,
}

/// One load of a configuration: the rule set it builds, and what only the
/// parsing needs.
pub struct Driver {
    /// The rules and the properties the configuration gives, merged into
    /// the rule set loading them once the whole load succeeded.
    pub(crate) rules: RulesBuilder,

    /// The file names referenced by the locations.
    filenames: Vec<String>,

    /// The files being loaded, each included by the one before it, by the
    /// one name each has ([`Driver::enter_file`]).
    open_files: Vec<PathBuf>,

    /// The last `SecRule` added, which a chained rule attaches to.
    last_rule: Option<LastRule>,

    /// The ids of this load that no other rule may have
    /// ([`Entry::unique_id`]).
    ids: HashSet<Id>,

    /// The phases for which the rule set this driver loads into has a
    /// `SecDefaultAction` already: a second one is refused as within one
    /// load.
    pub(crate) default_actions_taken: [bool; NUMBER_OF_PHASES],
}

/// A file whose load [`Driver::enter_file`] started.
pub(crate) struct OpenFile(());

impl Default for Driver {
    fn default() -> Self {
        Self::new()
    }
}

impl Driver {
    pub fn new() -> Self {
        Driver {
            rules: RulesBuilder::new(),
            filenames: Vec::new(),
            open_files: Vec::new(),
            last_rule: None,
            ids: HashSet::new(),
            default_actions_taken: [false; NUMBER_OF_PHASES],
        }
    }

    /// Whether a `SecDefaultAction` is set for `phase`, by this load or
    /// by the rule set it loads into.
    pub(crate) fn has_default_actions(&self, phase: Phase) -> bool {
        let phase = phase.index();
        self.default_actions_taken[phase] || !self.rules.properties.default_actions[phase].is_empty()
    }

    /// Starts the load of the file `name`, to be ended with
    /// [`Driver::leave_file`]. `None` when the file is being loaded already:
    /// it includes itself, alone or through the files it includes, and its
    /// load would never end.
    pub(crate) fn enter_file(&mut self, name: &str) -> Option<OpenFile> {
        // Two names of one file (a link, `rules/../main.conf`) are one.
        let path = std::fs::canonicalize(name).unwrap_or_else(|_| PathBuf::from(name));
        if self.open_files.contains(&path) {
            return None;
        }
        self.open_files.push(path);
        Some(OpenFile(()))
    }

    pub(crate) fn leave_file(&mut self, _file: OpenFile) {
        self.open_files.pop();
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
        for phase in Phase::ALL {
            self.rules.by_phase.insert(Entry::Marker(Marker::new(marker, file_name, line_number, phase)));
        }
    }

    /// Adds a `SecAction` rule (a `SecRule` or `SecRuleScript` is added by
    /// [`Self::add_sec_rule`], which also chains it).
    pub fn add_rule(&mut self, rule: Rule) {
        self.rules.by_phase.insert(Entry::Rule(Arc::new(rule)));
    }

    /// The rule `last_rule` points to.
    fn last_rule_mut(&mut self) -> Option<&mut Rule> {
        let lr = self.last_rule?;
        let Entry::Rule(rule) = self.rules.by_phase.for_phase_mut(lr.phase).get_mut(lr.index)? else {
            return None;
        };
        // While parsing, the driver holds the only reference to its rules.
        let mut r = Arc::get_mut(rule)?;
        for _ in 0..lr.depth {
            r = r.next_in_chain_mut()?;
        }
        Some(r)
    }

    /// Adds a `SecRule` or `SecRuleScript`, or chains it to the previous
    /// one when that one has the `chain` action.
    pub fn add_sec_rule(&mut self, mut r: Rule) -> Result<(), String> {
        // A rule after one with the `chain` action continues that chain.
        if let Some(last) = self.last_rule_mut()
            && last.has_chain_action()
        {
            r.set_phase(last.phase());
            if r.has_disruptive_action() {
                return Err("Disruptive actions can only be specified by chain starter rules.".to_string());
            }
            last.chain_to(r);
            if let Some(lr) = self.last_rule.as_mut() {
                lr.depth += 1;
            }
            return Ok(());
        }

        // The rule must have an id (0 is one), used by no other rule.
        let Some(id) = r.id() else {
            return Err(format!("Rules must have an ID. File: {} at line: {}\n", r.file_name(), r.line_number()));
        };
        if !self.ids.insert(id) {
            return Err(format!("Rule id: {} is duplicated\n", id));
        }

        let phase = r.phase();
        self.rules.by_phase.insert(Entry::Rule(Arc::new(r)));
        let index = self.rules.by_phase.for_phase(phase).len() - 1;
        self.last_rule = Some(LastRule { phase, index, depth: 0 });
        Ok(())
    }

    /// Parses the rules in `f`; `reference` names their origin in the
    /// error messages. The error is the message of the first directive
    /// that was refused; the load stops there.
    #[cfg(test)]
    pub fn parse(&mut self, f: &str, reference: &str) -> Result<(), String> {
        self.parse_bytes(f.as_bytes(), reference)
    }

    pub(crate) fn parse_bytes(&mut self, f: &[u8], reference: &str) -> Result<(), String> {
        self.parse_bytes_with(f, reference, true)
    }

    fn parse_bytes_with(&mut self, f: &[u8], reference: &str, whole_file: bool) -> Result<(), String> {
        self.last_rule = None;
        let name = if reference.is_empty() { "<<reference missing or not informed>>" } else { reference };
        let idx = self.add_filename(name.to_string());
        crate::parser::build::load_with(self, f, idx, whole_file).map_err(|failed| failed.0)
    }

    /// `parse_bytes`, reading the statements of the top file one by one (the
    /// way used after a syntax error), for the tests.
    #[cfg(test)]
    pub(crate) fn parse_bytes_incremental(&mut self, f: &[u8], reference: &str) -> Result<(), String> {
        self.parse_bytes_with(f, reference, false)
    }

    /// Parses the rules of the file `f`.
    pub fn parse_file(&mut self, f: &str) -> Result<(), String> {
        let content = if is_file(f) { std::fs::read(f).ok() } else { None };
        let content = content.ok_or_else(|| format!("Failed to open the file: {}\n", f))?;
        let Some(file) = self.enter_file(f) else {
            return Err(format!("{f}: the file includes itself"));
        };
        let parsed = self.parse_bytes(&content, f);
        self.leave_file(file);
        parsed
    }

    /// The text of an error at `at`: where it is, the message `m` (with a
    /// space after it) and its context `c`.
    pub(crate) fn error_at(&self, at: Position, m: &str, c: &str) -> String {
        let space = if m.is_empty() { "" } else { " " };
        format!(
            "Rules error. File: {}. Line: {}. Column: {}. {m}{space}{c}",
            self.filename(at.file),
            at.line,
            at.column
        )
    }
}
