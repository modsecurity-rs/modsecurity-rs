//! Loading a configuration.
//!
//! The `modsecurity-seclang` crate reads the text, SecLang or JSON, into
//! statements, and `statements.rs` applies them to a [`Loader`]
//! (`settings.rs` has the directives that are a keyword and a value). What
//! they give is a rule set of its own, merged into the one that is loading
//! once nothing of it was refused.

mod settings;
mod statements;
#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use crate::rule::{Chain, Id, Rule};
use crate::rule_set::RulesBuilder;
use crate::rule_set::entry::Entry;
use crate::utils::https_client::{self, Request};
use crate::utils::system::io_reason;
use modsecurity_operators::Resources;
use modsecurity_seclang::values::Phase;
use statements::{is_json, load, load_json};

/// The configuration was refused, with this error message: its load
/// stopped there.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refused(pub(crate) String);

/// One load of a configuration: the rule set it builds, and what only the
/// load needs.
pub struct Loader {
    /// The rules and the properties the configuration gives, merged into
    /// the rule set loading them once the whole load succeeded.
    pub(crate) rules: RulesBuilder,

    /// The files being loaded, each included by the one before it, by the
    /// one name each has ([`Loader::include`]).
    open_files: Vec<PathBuf>,

    /// Where the chain is that the next `SecRule` continues: its phase, and
    /// its place there.
    open_chain: Option<(Phase, usize)>,

    /// The ids of this load that no other rule may have
    /// ([`Entry::unique_id`]).
    ids: HashSet<Id>,

    /// The phases for which the rule set this one is merged into has a
    /// `SecDefaultAction` already: a second one is refused as within one
    /// load.
    pub(crate) default_actions_taken: [bool; Phase::ALL.len()],
}

/// What the message of [`FileError::IncludesItself`] says after the name
/// of the file.
pub(crate) const INCLUDES_ITSELF: &str = "the file includes itself";

/// A file of rules that could not be loaded.
pub(crate) enum FileError {
    Unreadable(std::io::Error),
    /// The file is being loaded already: it includes itself, alone or
    /// through the files it includes, and its load would never end.
    IncludesItself,
    /// A directive of the file was refused.
    Refused(Refused),
}

/// Downloads the rules `url`, sending `key` as `SecRemoteRules` does (an
/// empty one is not sent).
pub(crate) fn download_rules(key: &str, url: &str) -> Result<Vec<u8>, String> {
    let key = Some(key).filter(|key| !key.is_empty());
    https_client::fetch(url, Request { key, body: None }).map_err(|e| format!("{url} - Failed to download: {e}"))
}

impl Loader {
    pub fn new() -> Self {
        Loader {
            rules: RulesBuilder::new(),
            open_files: Vec::new(),
            open_chain: None,
            ids: HashSet::new(),
            default_actions_taken: [false; Phase::ALL.len()],
        }
    }

    /// Whether a `SecDefaultAction` is set for `phase`, by this load or
    /// by the rule set it loads into.
    pub(crate) fn has_default_actions(&self, phase: Phase) -> bool {
        let phase = phase.index();
        self.default_actions_taken[phase] || !self.rules.properties.default_actions[phase].is_empty()
    }

    /// Loads the rules of the file at `path` in place: after the directives
    /// applied so far. A file named `*.json` holds a configuration written
    /// in JSON, any other one in SecLang.
    pub(crate) fn include(&mut self, path: &Path) -> Result<(), FileError> {
        let data = self.rules.files.read(path).map_err(FileError::Unreadable)?;
        // Two names of one file (a link, `rules/../main.conf`) are one.
        let file = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        if self.open_files.contains(&file) {
            return Err(FileError::IncludesItself);
        }
        self.open_files.push(file);
        let name = path.to_string_lossy();
        let loaded = if is_json(path) { load_json(self, &data, &name) } else { load(self, &data, &name) };
        self.open_files.pop();
        loaded.map_err(FileError::Refused)
    }

    /// Adds a `SecMarker` to every phase.
    pub fn add_marker(&mut self, marker: &str) {
        for phase in Phase::ALL {
            self.rules.by_phase.insert(phase, Entry::Marker(marker.to_string()));
        }
    }

    /// Adds a rule that continues no other: a `SecAction`. (A `SecRule` or
    /// `SecRuleScript` may: [`Self::add_rule`].)
    pub fn add_chain_of(&mut self, rule: Rule) {
        self.rules.by_phase.insert(rule.phase, Entry::Chain(Chain::new(rule)));
    }

    /// The next rule starts a chain of its own, also after a rule with the
    /// `chain` action.
    pub(crate) fn end_chain(&mut self) {
        self.open_chain = None;
    }

    /// Adds a `SecRule` or `SecRuleScript`, or chains it to the previous
    /// one when that one has the `chain` action.
    pub fn add_rule(&mut self, mut rule: Rule) -> Result<(), String> {
        let is_continued = rule.is_continued;
        if let Some((phase, index)) = self.open_chain
            && let Some(chain) = self.rules.by_phase.chain_mut(phase, index)
        {
            if rule.actions.disruptive().is_some() {
                return Err("Disruptive actions can only be specified by chain starter rules.".to_string());
            }
            rule.phase = phase;
            chain.push(rule);
            if !is_continued {
                self.end_chain();
            }
            return Ok(());
        }

        // The rule must have an id (0 is one), used by no other rule.
        let Some(id) = rule.id else {
            return Err(format!("Rules must have an ID. File: {} at line: {}\n", rule.file_name, rule.line_number));
        };
        if !self.ids.insert(id) {
            return Err(format!("Rule id: {} is duplicated\n", id));
        }

        let phase = rule.phase;
        let index = self.rules.by_phase.for_phase(phase).len();
        self.add_chain_of(rule);
        self.open_chain = is_continued.then_some((phase, index));
        Ok(())
    }

    /// Loads the SecLang text `rules`; `reference` names its origin in the
    /// messages. The error is the message of the first directive that was
    /// refused; the load stops there.
    pub(crate) fn load(&mut self, rules: &[u8], reference: &str) -> Result<(), Refused> {
        self.end_chain();
        load(self, rules, reference_name(reference))
    }

    #[cfg(test)]
    pub fn load_text(&mut self, rules: &str, reference: &str) -> Result<(), String> {
        self.load(rules.as_bytes(), reference).map_err(|refused| refused.0)
    }

    /// [`Self::load`] for a configuration written in JSON.
    pub(crate) fn load_json(&mut self, rules: &[u8], reference: &str) -> Result<(), Refused> {
        load_json(self, rules, reference_name(reference))
    }

    /// [`Self::load`] for the file at `path`, whose name need not be UTF-8
    /// (the messages show it with its invalid bytes replaced).
    pub(crate) fn load_file(&mut self, path: &Path) -> Result<(), Refused> {
        self.include(path).map_err(|error| match error {
            FileError::Unreadable(e) => {
                Refused(format!("Failed to open the file: {}: {}\n", path.display(), io_reason(&e)))
            }
            FileError::IncludesItself => Refused(format!("{}: {INCLUDES_ITSELF}", path.display())),
            FileError::Refused(refused) => refused,
        })
    }
}

/// The name of rules that are not read from a file: where their loader
/// says they are from.
fn reference_name(reference: &str) -> &str {
    if reference.is_empty() { "<<reference missing or not informed>>" } else { reference }
}
