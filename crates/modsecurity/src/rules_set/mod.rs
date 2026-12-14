//! A loaded rule set: loading and merging. `crate::eval` runs it.

pub mod analysis;
pub mod entry;
pub mod exceptions;
pub mod marker;
pub mod phases;
pub mod plan;
pub mod properties;
#[cfg(test)]
mod score_removal_tests;

use crate::debug_log::DebugLog;
use crate::parser::driver::Driver;
use crate::rules_set::phases::RulesByPhase;
use crate::rules_set::plan::{Folding, Plan};
use crate::rules_set::properties::RulesSetProperties;
use crate::utils::https_client::{self, Request};
use std::sync::OnceLock;

/// Rules that could not be loaded or merged.
///
/// The message holds every parser error the rule set has collected so far,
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

/// A loaded configuration: the rules of every phase plus the configuration
/// properties.
pub struct RulesSet {
    pub(crate) properties: RulesSetProperties,
    pub(crate) by_phase: RulesByPhase,
    /// The errors of the loads and merges that failed, one after the
    /// other (what the C API reports).
    pub(crate) errors: String,
    /// See [`RulesSet::plan`].
    plan: OnceLock<Plan>,
    /// When the plan has folded steps.
    folding: Folding,
    /// The `TX` keys the connector sets before the rules run (in lower
    /// case), see [`RulesSet::declare_tx_vars`].
    pub(crate) declared_tx_vars: std::collections::BTreeSet<Vec<u8>>,
}

impl Default for RulesSet {
    fn default() -> Self {
        Self::new()
    }
}

impl RulesSet {
    pub fn new() -> Self {
        Self::with_properties(RulesSetProperties::new())
    }

    /// An empty rule set that writes its debug log to `custom_log`.
    pub fn with_debug_log(custom_log: Box<dyn DebugLog>) -> Self {
        Self::with_properties(RulesSetProperties::with_debug_log(custom_log))
    }

    fn with_properties(properties: RulesSetProperties) -> Self {
        // Before the server forks: its processes share the key.
        crate::challenge::make_process_key();
        RulesSet {
            properties,
            by_phase: RulesByPhase::default(),
            errors: String::new(),
            plan: OnceLock::new(),
            folding: Folding::default(),
            declared_tx_vars: std::collections::BTreeSet::new(),
        }
    }

    /// Declares the `TX` keys the connector sets in each transaction before
    /// the rules run ([`Transaction::set_tx_var`], nginx's
    /// `modsecurity_tx_var`). The plan folds the rules whose outcome no
    /// request changes (`rules_set::plan`): it takes a key a rule reads as
    /// absent until a rule writes it, unless the key is declared. A
    /// transaction whose connector sets a key that the rules refer to and
    /// that was not declared evaluates all the rules (right, and slower).
    /// Keys ignore case; the declarations of a merged rule set are added.
    ///
    /// [`Transaction::set_tx_var`]: crate::Transaction::set_tx_var
    pub fn declare_tx_vars<K: AsRef<[u8]>>(&mut self, keys: impl IntoIterator<Item = K>) {
        let before = self.declared_tx_vars.len();
        self.declared_tx_vars.extend(keys.into_iter().map(|key| key.as_ref().to_ascii_lowercase()));
        if self.declared_tx_vars.len() != before {
            self.plan = OnceLock::new();
        }
    }

    /// Sets when the plan has folded steps: for the tests, which compare
    /// the evaluation with and without them.
    pub(crate) fn set_folding(&mut self, folding: Folding) {
        self.folding = folding;
        self.plan = OnceLock::new();
    }

    /// The error of a failed load or merge: all the errors collected so
    /// far (as the C API reports them, see [`RulesSet::parser_error`]).
    fn failed<T>(&self) -> Result<T, LoadError> {
        Err(LoadError { message: self.errors.clone() })
    }

    /// Records `error` and fails.
    fn fail<T>(&mut self, error: &str) -> Result<T, LoadError> {
        self.errors.push_str(error);
        self.failed()
    }

    /// A driver to load rules into this rule set.
    fn driver(&self) -> Driver {
        let mut driver = Driver::new();
        driver.default_actions_taken = self.properties.default_actions.each_ref().map(|list| !list.is_empty());
        driver
    }

    /// Loads the rules of a file. Returns the number of rules loaded.
    pub fn load_from_uri(&mut self, uri: &str) -> Result<usize, LoadError> {
        let mut driver = self.driver();
        match driver.parse_file(uri) {
            Ok(()) => self.merge(&driver.rules),
            Err(error) => self.fail(&error),
        }
    }

    /// Loads the rules of the file at `path`, which need not be UTF-8 (the
    /// messages show it with its invalid bytes replaced). Returns the number
    /// of rules loaded.
    pub fn load_file(&mut self, path: &std::path::Path) -> Result<usize, LoadError> {
        if let Some(uri) = path.to_str() {
            return self.load_from_uri(uri);
        }
        let reference = path.to_string_lossy();
        let content = if path.is_file() { std::fs::read(path).ok() } else { None };
        let Some(content) = content else {
            return self.fail(&format!("Failed to open the file: {}\n", reference));
        };
        self.load_bytes(&content, &reference)
    }

    /// Loads rules from text; `reference` names their origin in messages
    /// (a file name or URL). Returns the number of rules loaded.
    pub fn load_with_ref(&mut self, rules: &str, reference: &str) -> Result<usize, LoadError> {
        self.load_bytes(rules.as_bytes(), reference)
    }

    /// Loads rules from bytes, which need not be UTF-8: a rule can match
    /// any byte (`@rx \xe9` written in Latin-1, for example). `reference`
    /// names their origin in messages (a file name or URL). Returns the
    /// number of rules loaded.
    pub fn load_bytes(&mut self, rules: &[u8], reference: &str) -> Result<usize, LoadError> {
        let mut driver = self.driver();
        match driver.parse_bytes(rules, reference) {
            Ok(()) => self.merge(&driver.rules),
            Err(error) => self.fail(&error),
        }
    }

    /// Downloads rules from `uri`, sending `key` as `SecRemoteRules` does,
    /// and loads them. Returns the number of rules loaded.
    pub fn load_remote(&mut self, key: &str, uri: &str) -> Result<usize, LoadError> {
        // An empty key is not sent.
        let key = Some(key).filter(|key| !key.is_empty());
        match https_client::fetch(uri, Request { key, body: None }) {
            Ok(rules) => self.load_bytes(&rules, uri),
            Err(error) => self.fail(&format!("{} - Failed to download: {}\n", uri, error)),
        }
    }

    /// Loads rules from text. Returns the number of rules loaded.
    pub fn load(&mut self, plain_rules: &str) -> Result<usize, LoadError> {
        self.load_with_ref(plain_rules, "")
    }

    /// The parser errors collected so far (empty without errors).
    pub fn parser_error(&self) -> String {
        self.errors.clone()
    }

    /// Compiles the plan of the rule set now, instead of when its first
    /// transaction evaluates a phase (working out what the rules do for
    /// every transaction takes some milliseconds for a large rule set).
    /// For a server to call once the rules are complete; loading or
    /// merging more rules afterwards discards the plan.
    pub fn prepare(&self) {
        self.plan();
    }

    /// The plan of the rule set, compiled the first time it is needed
    /// after the rules changed.
    pub(crate) fn plan(&self) -> &Plan {
        self.plan.get_or_init(|| Plan::compile(self))
    }

    /// Appends the rules of `from` and merges its properties. Returns the
    /// number of rules appended. The properties are merged even when the
    /// rules could not be (a duplicated id), and a failure to merge them is
    /// only recorded in the parser errors.
    pub fn merge(&mut self, from: &RulesSet) -> Result<usize, LoadError> {
        // The rules change: so does the plan.
        self.plan = OnceLock::new();
        self.declared_tx_vars.extend(from.declared_tx_vars.iter().cloned());
        let appended = self.by_phase.append(&from.by_phase);
        if let Err(e) = &appended {
            self.errors.push_str(e);
        }
        if let Err(e) = RulesSetProperties::merge_properties(&from.properties, &mut self.properties) {
            self.errors.push_str(&e);
        }
        appended.or_else(|_| self.failed())
    }

    /// Writes `msg` to the debug log for the transaction `id` handling
    /// `uri`.
    pub(crate) fn debug(&self, level: u8, id: &str, uri: &str, msg: &str) {
        self.properties.debug_log.write(level, id, uri, msg);
    }

    pub fn dump(&self) {
        self.by_phase.dump();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::phases::Phase;
    use crate::transaction::Transaction;

    /// `prepare` compiles the plan; more rules discard it.
    #[test]
    fn prepare_compiles_the_plan() {
        let mut rules = RulesSet::new();
        rules.load("SecAction \"id:1,phase:1,pass,nolog,setvar:tx.a=1\"\n").unwrap();
        assert!(rules.plan.get().is_none());
        rules.prepare();
        assert!(rules.plan.get().is_some());
        rules.load("SecAction \"id:2,phase:1,pass,nolog\"\n").unwrap();
        assert!(rules.plan.get().is_none());
        let mut other = RulesSet::new();
        other.load("SecAction \"id:3,phase:1,pass,nolog\"\n").unwrap();
        rules.prepare();
        rules.merge(&other).unwrap();
        assert!(rules.plan.get().is_none());
    }

    #[test]
    fn load_errors() {
        let mut rules = RulesSet::new();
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
        let mut rules = RulesSet::new();
        let error = rules.load_remote("key", "nosuchscheme://localhost/rules.conf").unwrap_err();
        assert!(error.message().starts_with("nosuchscheme://localhost/rules.conf - Failed to download: "), "{error}");
        assert!(
            error.message().len() > "nosuchscheme://localhost/rules.conf - Failed to download: \n".len(),
            "{error}"
        );
        assert_eq!(rules.parser_error(), error.message());
    }

    /// A Latin-1 rule: `@rx \xe9t\xe9` ("été" in Latin-1).
    const LATIN1_RULES: &[u8] = b"SecRuleEngine On\nSecRule ARGS \"@rx \xe9t\xe9\" \"id:1,phase:1,deny,status:403\"\n";

    /// The status a `GET` of `uri` is denied with.
    fn denied(rules: &RulesSet, uri: &[u8]) -> Option<u16> {
        let ms = crate::ModSecurity::new();
        let mut t = Transaction::new(&ms, rules, None);
        t.process_connection("127.0.0.1", 1, "127.0.0.1", 80);
        t.process_uri(uri, b"GET", b"1.1");
        t.process_request_headers();
        t.intervention().map(|it| it.status)
    }

    #[test]
    fn rules_that_are_not_utf8_load_and_match_their_bytes() {
        let mut rules = RulesSet::new();
        assert_eq!(rules.load_bytes(LATIN1_RULES, "latin1.conf"), Ok(1));
        assert_eq!(denied(&rules, b"/?a=%E9t%E9"), Some(403));
        assert_eq!(denied(&rules, b"/?a=%C3%A9t%C3%A9"), None);
    }

    #[test]
    fn a_file_of_rules_that_are_not_utf8_at_a_path_that_is_not_utf8() {
        use std::os::unix::ffi::OsStrExt;
        let dir = std::env::temp_dir().join(format!("modsec-latin1-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join(std::ffi::OsStr::from_bytes(b"r\xe8gles.conf"));
        std::fs::write(&path, LATIN1_RULES).unwrap();

        let mut rules = RulesSet::new();
        let loaded = rules.load_file(&path);
        let missing = RulesSet::new().load_file(&dir.join(std::ffi::OsStr::from_bytes(b"absent\xe8.conf")));
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(loaded, Ok(1));
        assert_eq!(denied(&rules, b"/?a=%E9t%E9"), Some(403));
        let missing = missing.unwrap_err();
        assert!(missing.message().starts_with("Failed to open the file: "), "{missing}");
        assert!(missing.message().ends_with("absent\u{fffd}.conf\n"), "{missing}");
    }

    /// The status of the intervention after phase 2 for `/?a=x`.
    fn status_of(rules: &RulesSet) -> Option<u16> {
        let ms = crate::ModSecurity::new();
        let mut t = Transaction::new(&ms, rules, None);
        t.process_uri(b"/?a=x", b"GET", b"1.1");
        t.process_request_headers();
        t.process_request_body();
        t.intervention().map(|it| it.status)
    }

    /// A `skipAfter` whose marker is not found skips the rest of its phase
    /// only.
    #[test]
    fn a_skip_after_without_its_marker_ends_with_the_phase() {
        let mut rules = RulesSet::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,skipAfter:NOWHERE\"\n\
                 SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:401\"\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n",
            )
            .unwrap();
        // Rule 2 is skipped; rule 3, in the next phase, is not.
        assert_eq!(status_of(&rules), Some(403));
    }

    /// `ctl:ruleRemoveById` removes rules as `SecRuleRemoveById` does: the
    /// first rule of a chain with the chain, any kind of rule. The id of a
    /// rule inside a chain removes nothing (it made the chain match).
    #[test]
    fn ctl_rule_remove_by_id_removes_what_sec_rule_remove_by_id_removes() {
        let load = |rules_text: &str| {
            let mut rules = RulesSet::new();
            rules.load(&format!("SecRuleEngine On\n{rules_text}")).unwrap();
            status_of(&rules)
        };
        let chain = "SecRule ARGS \"@rx x\" \"id:10,phase:2,deny,status:403,chain\"\n\
                     SecRule ARGS \"@rx nomatch\" \"id:11\"\n";
        assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11\"\n{chain}")), None);
        let chain_matches = chain.replace("nomatch", "x");
        assert_eq!(
            load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=11\"\n{chain_matches}")),
            Some(403)
        );
        assert_eq!(
            load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=10\"\n{chain_matches}")),
            None
        );
        let action = "SecAction \"id:2,phase:1,deny,status:403\"\n";
        assert_eq!(load(action), Some(403));
        assert_eq!(load(&format!("SecAction \"id:1,phase:1,pass,nolog,ctl:ruleRemoveById=2\"\n{action}")), None);
    }

    /// A `skip` that goes beyond the end of its phase does not skip rules
    /// of the next phase.
    #[test]
    fn a_skip_ends_with_its_phase() {
        let mut rules = RulesSet::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecAction \"id:1,phase:1,pass,nolog,skip:5\"\n\
                 SecRule ARGS \"@rx x\" \"id:2,phase:1,deny,status:401\"\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n",
            )
            .unwrap();
        // Rule 2 is skipped; rule 3, in the next phase, is not.
        assert_eq!(status_of(&rules), Some(403));
    }

    #[test]
    fn a_skip_after_goes_on_to_its_marker_in_a_later_phase() {
        // The marker is before the skipping rule: in phase 2 it comes after
        // rule 3, which is skipped.
        let mut rules = RulesSet::new();
        rules
            .load(
                "SecRuleEngine On\n\
                 SecRule ARGS \"@rx x\" \"id:3,phase:2,deny,status:403\"\n\
                 SecMarker END\n\
                 SecAction \"id:1,phase:1,pass,nolog,skipAfter:END\"\n",
            )
            .unwrap();
        assert_eq!(status_of(&rules), None);
    }

    /// A merged rule set keeps the `SecDefaultAction` of the configuration
    /// it is merged into for a phase that has one, and takes the other's
    /// for the other phases.
    #[test]
    fn merged_default_actions_come_from_one_configuration() {
        let rule = "SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,block\"\n";
        let mut child = RulesSet::new();
        child.load(&format!("SecDefaultAction \"phase:2,log,deny,status:403\"\n{rule}")).unwrap();
        let mut parent = RulesSet::new();
        parent.load("SecDefaultAction \"phase:2,log,pass\"\n").unwrap();
        child.merge(&parent).unwrap();
        assert_eq!(status_of(&child), Some(403));
        assert_eq!(child.properties.default_actions[Phase::RequestBody.index()].actions.len(), 3, "log, deny, status");

        // Without one of its own, the child takes the parent's.
        let mut child = RulesSet::new();
        child.load(rule).unwrap();
        let mut parent = RulesSet::new();
        parent.load("SecDefaultAction \"phase:2,log,deny,status:401\"\n").unwrap();
        child.merge(&parent).unwrap();
        assert_eq!(status_of(&child), Some(401));
    }

    /// A second `SecDefaultAction` for a phase is refused in a later load
    /// into the same rule set as it is within one load.
    #[test]
    fn default_actions_once_per_phase_across_loads() {
        let mut rules = RulesSet::new();
        rules.load("SecDefaultAction \"phase:2,log,deny,status:403\"\n").unwrap();
        // Another phase is fine.
        rules.load("SecDefaultAction \"phase:1,log,pass\"\n").unwrap();
        let error = rules.load("SecDefaultAction \"phase:2,log,pass\"\n").unwrap_err();
        assert!(
            error.message().contains(
                "SecDefaultActions can only be placed once per phase and configuration context. Phase 2 was informed already."
            ),
            "{error}"
        );
        // The first one stays.
        rules.load("SecRuleEngine On\nSecRule ARGS \"@rx x\" \"id:1,phase:2,block\"\n").unwrap();
        assert_eq!(status_of(&rules), Some(403));
    }
}
