//! Helpers shared by the unit tests of the crate: a debug log kept in
//! memory, rule sets that write to one, and variables built in code.

use crate::instance::{ModSecurity, ServerLogEntry, ServerLogFormat};
use crate::rule::{Rule, RuleKind, WrittenActions};
use crate::rule_set::{Rules, RulesBuilder};
use crate::transaction::Transaction;
use crate::variables::variable::Variable;
use crate::variables::{Selector, VariableName, new_variable};
use modsecurity_log::{DebugLog, DebugLogOutput};
use std::sync::{Arc, Mutex};

/// The messages of a debug log kept in memory, with their levels.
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

impl DebugLogOutput for Captured {
    fn write(&self, level: u8, _id: &str, _uri: &str, message: &str) {
        self.0.lock().unwrap().push((level, message.to_string()));
    }
}

/// A configuration whose debug log (level 9) is kept in memory, and the
/// messages of that log.
pub fn rules_with_log() -> (RulesBuilder, Captured) {
    let captured = Captured::default();
    let mut rules = RulesBuilder::new();
    let mut log = DebugLog::to(Box::new(captured.clone()));
    log.set_level(9);
    rules.properties.debug_log = log;
    rules.properties.captured_log = Some(captured.clone());
    (rules, captured)
}

/// The messages so far of the log of `rules` ([`rules_with_log`]).
pub fn log(rules: &Rules) -> Vec<String> {
    rules.properties.captured_log.as_ref().expect("a captured log").messages()
}

pub fn rules() -> RulesBuilder {
    rules_with_log().0
}

/// The debug messages logged so far.
pub fn logs(t: &Transaction<'_>) -> Vec<String> {
    log(t.rules)
}

pub fn has_log(t: &Transaction<'_>, msg: &str) -> bool {
    logs(t).iter().any(|l| l == msg)
}

/// The lines of text `ms` writes to its server log from now on, with a
/// callback that takes `format`.
pub fn server_log(ms: &mut ModSecurity, format: ServerLogFormat) -> Arc<Mutex<Vec<String>>> {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let sink = lines.clone();
    ms.set_server_log_cb(
        format,
        Box::new(move |_, entry| {
            if let ServerLogEntry::Text(text) = entry {
                sink.lock().unwrap().push(text.to_string());
            }
        }),
    );
    lines
}

/// A rule with nothing in it, for what is evaluated in a rule.
pub fn rule() -> Rule {
    Rule::new(WrittenActions::default(), "test.conf", 1, RuleKind::SecAction)
}

/// The status a `GET` of `uri` is answered with under `rules`, once the
/// request headers were processed; `None` when no rule intervened.
pub fn status_under(rules: &Rules, uri: impl AsRef<[u8]>) -> Option<u16> {
    let ms = ModSecurity::new();
    let mut t = Transaction::new(&ms, rules, None);
    t.process_uri(uri.as_ref(), b"GET", b"1.1");
    t.process_request_headers();
    t.intervention().map(|it| it.status)
}

/// The same under the configuration `conf`, with the rule engine on.
pub fn status_of(conf: &str, uri: impl AsRef<[u8]>) -> Option<u16> {
    let mut rules = RulesBuilder::new();
    rules.load(&format!("SecRuleEngine On\n{conf}")).unwrap_or_else(|e| panic!("{conf}: {e}"));
    let rules = rules.build();
    status_under(&rules, uri)
}

/// The variable a rule writes as `name`, with `selector`.
pub fn variable(name: &str, selector: Selector) -> Variable {
    let name = VariableName::from_name(name).unwrap_or_else(|| panic!("no variable {name}"));
    new_variable(name, selector).unwrap()
}

/// Writes `code` to a temporary `.lua` file.
#[cfg(feature = "lua")]
pub fn temp_script(name: &str, code: &str) -> String {
    let dir = std::env::temp_dir().join(format!("msrs-lua-tests-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join(name);
    std::fs::write(&p, code).unwrap();
    p.to_string_lossy().into_owned()
}

/// What the tests of the challenge share: keys, a client, and the work of
/// the browser.
pub mod challenge {
    use crate::challenge::token::{ChallengeKeys, Client, leading_zero_bits};
    use sha2::{Digest, Sha256};

    pub fn keys(key: &[u8]) -> ChallengeKeys {
        ChallengeKeys::with(None, key.to_vec())
    }

    pub fn client<'a>(address: &'a str, user_agent: &str) -> Client<'a> {
        Client { address, user_agent: user_agent.as_bytes().to_vec() }
    }

    pub const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) Firefox/140.0";

    /// `<token>.<nonce>` with the first nonce (0, 1, 2, ... in decimal) that
    /// does the work, as `rules/challenge/challenge.js` looks for it.
    pub fn solve(token: &str) -> String {
        let difficulty: u32 = token.split('.').nth(2).unwrap().parse().unwrap();
        (0u64..)
            .map(|nonce| format!("{token}.{nonce}"))
            .find(|value| leading_zero_bits(&Sha256::digest(value.as_bytes())) >= difficulty)
            .unwrap()
    }

    /// A value whose work is not done: a nonce whose hash starts with a one.
    pub fn unsolved(token: &str) -> String {
        (0u64..)
            .map(|nonce| format!("{token}.{nonce}"))
            .find(|value| leading_zero_bits(&Sha256::digest(value.as_bytes())) == 0)
            .unwrap()
    }

    /// A key file in a new directory.
    pub fn key_file(content: &[u8]) -> String {
        static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("msc-challenge-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("challenge.key");
        std::fs::write(&file, content).unwrap();
        file.to_str().unwrap().to_string()
    }
}
