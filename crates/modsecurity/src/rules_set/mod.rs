//! A configuration: loaded and merged by a [`RulesBuilder`], run as
//! [`Rules`] by `crate::eval`.

pub mod entry;
pub mod exceptions;
pub(crate) mod files;
pub mod phases;
pub mod plan;
pub mod properties;

use crate::debug_log::{DebugLog, Logger};
use crate::parser::driver::{Driver, Res, download_rules};
use crate::rules_set::files::Files;
use crate::rules_set::phases::RulesByPhase;
use crate::rules_set::plan::Plan;
use crate::rules_set::properties::RulesSetProperties;
use std::borrow::Cow;
use std::path::Path;
use std::sync::Arc;

/// Rules that could not be loaded or merged.
///
/// The message holds every parser error the builder has collected so far,
/// as the C API reports them (`msc_rules_add*`): loading more rules after
/// an error reports the earlier errors again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    message: String,
}

impl LoadError {
    /// The parser errors.
    pub fn message(&self) -> &str {
        &self.message
    }
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.message.trim_end())
    }
}

impl std::error::Error for LoadError {}

/// A configuration being loaded: rules and settings are added to it, and
/// [`RulesBuilder::build`] makes the [`Rules`] that transactions run.
pub struct RulesBuilder {
    pub(crate) properties: RulesSetProperties,
    pub(crate) by_phase: RulesByPhase,
    /// The errors of the loads and merges that failed, one after the
    /// other (what the C API reports).
    errors: String,
    /// Where the files the configuration names are read.
    pub(crate) files: Arc<Files>,
}

/// A complete configuration, ready for transactions: the rules of every
/// phase, the configuration properties and the plan the rules are
/// evaluated by ([`plan`]). It does not change: to add rules, make a
/// builder of it again ([`Rules::into_builder`]).
pub struct Rules {
    pub(crate) properties: RulesSetProperties,
    pub(crate) by_phase: RulesByPhase,
    /// The errors of the builder, kept for [`Rules::into_builder`].
    errors: String,
    plan: Plan,
}

impl Default for RulesBuilder {
    fn default() -> Self {
        Self::new()
    }
}

impl RulesBuilder {
    pub fn new() -> Self {
        // Before the server forks: its processes share the key.
        crate::challenge::make_process_key();
        RulesBuilder {
            properties: RulesSetProperties::default(),
            by_phase: RulesByPhase::default(),
            errors: String::new(),
            files: Arc::default(),
        }
    }

    /// An empty configuration that writes its debug log to `custom_log`.
    pub fn with_debug_log(custom_log: Box<dyn DebugLog>) -> Self {
        let mut rules = Self::new();
        rules.properties.debug_log = Logger::custom(custom_log);
        rules
    }

    /// The error of a failed load or merge: all the errors collected so
    /// far (as the C API reports them, see [`RulesBuilder::parser_error`]).
    fn failed<T>(&self) -> Result<T, LoadError> {
        Err(LoadError { message: self.errors.clone() })
    }

    /// Records `error` and fails.
    fn fail<T>(&mut self, error: &str) -> Result<T, LoadError> {
        self.errors.push_str(error);
        self.failed()
    }

    /// The parser errors collected so far (empty without errors).
    pub fn parser_error(&self) -> String {
        self.errors.clone()
    }

    /// Takes the parser errors collected so far.
    pub(crate) fn take_parser_error(&mut self) -> String {
        std::mem::take(&mut self.errors)
    }

    /// Adds what `parse` loads, when nothing of it is refused.
    fn add(&mut self, parse: impl FnOnce(&mut Driver) -> Res<()>) -> Result<usize, LoadError> {
        let mut driver = Driver::new();
        driver.rules.files = self.files.clone();
        driver.default_actions_taken = self.properties.default_actions.each_ref().map(|list| !list.is_empty());
        match parse(&mut driver) {
            Ok(()) => self.append(driver.rules),
            Err(failed) => self.fail(&failed.0),
        }
    }

    /// Gives a file in memory: what is loaded after it finds `name` as it
    /// finds a file on the disk, and before one. It is for a program that
    /// carries its rules, or has no disk (WebAssembly).
    ///
    /// [`RulesBuilder::load_file`], `Include` (also with one `*`),
    /// `@pmFromFile`, `@ipMatchFromFile`, `@fuzzyHash` and
    /// `SecUnicodeMapFile` read such files; scripts, databases, keys, DTDs
    /// and XML schemas are read from the disk only.
    ///
    /// ```
    /// let mut rules = modsecurity::RulesBuilder::new();
    /// rules.add_file("@my/bots.data", b"badbot\n");
    /// rules.add_file(
    ///     "@my/bots.conf",
    ///     b"SecRule REQUEST_HEADERS:User-Agent \"@pmFromFile bots.data\" \"id:1,phase:1,deny\"",
    /// );
    /// assert_eq!(rules.load("Include @my/*.conf"), Ok(1));
    /// ```
    pub fn add_file(&mut self, name: impl Into<String>, contents: impl Into<Cow<'static, [u8]>>) {
        Arc::make_mut(&mut self.files).add(name.into(), contents.into());
    }

    /// Loads the rules of the file at `path`, which need not be UTF-8 (the
    /// messages show it with its invalid bytes replaced). Returns the number
    /// of rules loaded.
    pub fn load_file(&mut self, path: &Path) -> Result<usize, LoadError> {
        self.add(|driver| driver.parse_file(path))
    }

    /// Loads rules from bytes, which need not be UTF-8: a rule can match
    /// any byte (`@rx \xe9` written in Latin-1, for example). `reference`
    /// names their origin in messages (a file name or URL). Returns the
    /// number of rules loaded.
    pub fn load_bytes(&mut self, rules: &[u8], reference: &str) -> Result<usize, LoadError> {
        self.add(|driver| driver.parse_bytes(rules, reference))
    }

    /// Loads a configuration written in JSON
    /// (`docs/json-configuration.md`), as a file named `*.json` is loaded;
    /// `reference` names its origin in messages (relative paths in it are
    /// looked for from there). Returns the number of rules loaded.
    pub fn load_json(&mut self, rules: &[u8], reference: &str) -> Result<usize, LoadError> {
        self.add(|driver| driver.parse_json(rules, reference))
    }

    /// Downloads rules from `uri`, sending `key` as `SecRemoteRules` does,
    /// and loads them. Returns the number of rules loaded.
    pub fn load_remote(&mut self, key: &str, uri: &str) -> Result<usize, LoadError> {
        match download_rules(key, uri) {
            Ok(rules) => self.load_bytes(&rules, uri),
            Err(error) => self.fail(&format!("{error}\n")),
        }
    }

    /// Loads rules from text. Returns the number of rules loaded.
    pub fn load(&mut self, plain_rules: &str) -> Result<usize, LoadError> {
        self.load_bytes(plain_rules.as_bytes(), "")
    }

    /// Appends the rules of `from` and merges its settings. Returns the
    /// number of rules appended. The settings are merged even when the
    /// rules could not be (a duplicated id), and a failure to merge them is
    /// only recorded in the parser errors.
    pub fn merge(&mut self, from: &Rules) -> Result<usize, LoadError> {
        let appended = self.by_phase.append(&from.by_phase);
        if let Err(e) = &appended {
            self.errors.push_str(e);
        }
        if let Err(e) = self.properties.merge(&from.properties) {
            self.errors.push_str(&e);
        }
        appended.or_else(|_| self.failed())
    }

    /// Appends what a load parsed: a later piece of this configuration.
    /// What it sets replaces what an earlier piece set. A piece whose
    /// rules cannot be appended (a duplicated id) sets nothing.
    fn append(&mut self, loaded: RulesBuilder) -> Result<usize, LoadError> {
        let appended = match self.by_phase.append(&loaded.by_phase) {
            Ok(appended) => appended,
            Err(e) => return self.fail(&e),
        };
        if let Err(e) = self.properties.extend(&loaded.properties) {
            self.errors.push_str(&e);
        }
        Ok(appended)
    }

    /// The rules, with their plan compiled.
    pub fn build(self) -> Rules {
        let plan = Plan::compile(&self);
        Rules { properties: self.properties, by_phase: self.by_phase, errors: self.errors, plan }
    }

    pub fn dump(&self) {
        self.by_phase.dump();
    }
}

impl Rules {
    /// A builder with these rules, to add more (the plan is compiled again
    /// by [`RulesBuilder::build`]). The files given in memory are not kept.
    pub fn into_builder(self) -> RulesBuilder {
        RulesBuilder {
            properties: self.properties,
            by_phase: self.by_phase,
            errors: self.errors,
            files: Arc::default(),
        }
    }

    /// The plan the rules are evaluated by.
    pub(crate) fn plan(&self) -> &Plan {
        &self.plan
    }

    pub fn dump(&self) {
        self.by_phase.dump();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use modsecurity_seclang::values::Phase;

    /// The plan of built rules has a step for each of their rules, also
    /// when more are loaded or merged into a builder made of them.
    #[test]
    fn the_plan_is_the_one_of_the_rules_built() {
        let steps = |rules: &Rules| rules.plan().for_phase(Phase::RequestHeaders).len();
        let mut rules = RulesBuilder::new();
        rules.load("SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n").unwrap();
        let rules = rules.build();
        assert_eq!(steps(&rules), 1);

        let mut rules = rules.into_builder();
        rules.load("SecAction \"id:2,phase:1,pass,nolog\"\n").unwrap();
        let mut other = RulesBuilder::new();
        other.load("SecAction \"id:3,phase:1,pass,nolog\"\n").unwrap();
        rules.merge(&other.build()).unwrap();
        assert_eq!(steps(&rules.build()), 3);
    }

    /// There are six phases, the ones a rule can be in. A marker is in
    /// each, and the number of rules a load returns counts it there.
    #[test]
    fn a_marker_is_in_every_phase() {
        let mut rules = RulesBuilder::new();
        assert_eq!(rules.load("SecMarker END\nSecAction \"id:1,phase:1,pass,nolog\"\n"), Ok(7));
        let entries = |phase| rules.by_phase.for_phase(phase).len();
        assert_eq!(Phase::ALL.map(entries), [1, 2, 1, 1, 1, 1]);
        assert_eq!(Phase::ALL.map(Phase::number), [0, 1, 2, 3, 4, 5]);
    }

    #[test]
    fn load_errors() {
        let mut rules = RulesBuilder::new();
        assert_eq!(rules.load("SecRuleEngine On\n"), Ok(0));

        let first = rules.load("SecRuleEngine Maybe\n").unwrap_err();
        assert!(first.message().starts_with("Rules error. "), "{first}");
        // Display leaves out the trailing whitespace.
        assert_eq!(first.to_string(), first.message().trim_end());
        assert_eq!(rules.parser_error(), first.message());

        // The errors accumulate, as with msc_rules_add.
        let second = rules.load("SecNoSuchDirective\n").unwrap_err();
        assert!(second.message().starts_with(first.message()));
        assert!(second.message().len() > first.message().len());

        let boxed: Box<dyn std::error::Error> = Box::new(second);
        assert!(!boxed.to_string().is_empty());
    }

    /// A remote load that fails says why. (The error used to be dropped:
    /// the `LoadError` could be empty.)
    #[test]
    fn a_failed_remote_load_says_why() {
        let mut rules = RulesBuilder::new();
        let error = rules.load_remote("key", "nosuchscheme://localhost/rules.conf").unwrap_err();
        assert!(error.message().starts_with("nosuchscheme://localhost/rules.conf - Failed to download: "), "{error}");
        assert!(
            error.message().len() > "nosuchscheme://localhost/rules.conf - Failed to download: \n".len(),
            "{error}"
        );
        assert_eq!(rules.parser_error(), error.message());
    }

    /// A rules file is whatever can be read: a pipe, a device. (It had to
    /// be a regular file, but an included one did not.)
    #[test]
    fn a_rules_file_that_is_not_a_regular_file() {
        assert_eq!(RulesBuilder::new().load_file("/dev/null".as_ref()), Ok(0));
        let error = RulesBuilder::new().load_file("/".as_ref()).unwrap_err();
        assert_eq!(error.message(), "Failed to open the file: /: Is a directory\n");
    }
}
