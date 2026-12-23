//! `setvar:tx.name=value`, `setvar:tx.name=+N`, `setvar:tx.name=-N`,
//! `setvar:tx.name`, `setvar:!tx.name` — creates, updates or removes a
//! variable of the TX or of a persistent collection.

use std::borrow::Cow;

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::collection::Persistent;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;
use modsecurity_codec::cnum::atoll;

/// What a `setvar` does to its variable, with the operand it needs:
/// `=value`, `=+N`, `=-N`, the name alone (sets 1), and `!` (removes).
#[derive(Debug)]
pub enum SetVarOperation {
    Set(RunTimeString),
    Add(RunTimeString),
    Subtract(RunTimeString),
    SetToOne,
    Unset,
}

/// Where a `setvar` writes: `TX` or a persistent collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Tx,
    Persistent(Persistent),
}

impl Destination {
    /// The collection named `name` (`tx`, `ip`, ..., in any case).
    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("TX") {
            return Some(Destination::Tx);
        }
        Persistent::parse(name.as_bytes()).map(Destination::Persistent)
    }

    fn name(self) -> &'static str {
        match self {
            Destination::Tx => "TX",
            Destination::Persistent(collection) => collection.name(),
        }
    }

    pub(crate) fn store(self, t: &mut Transaction<'_>, key: &[u8], value: &[u8]) {
        match self {
            Destination::Tx => t.collections.tx.set(key, value),
            Destination::Persistent(collection) => {
                let stored = t.collections.persistent(collection).set(key, t.rules.properties.web_app_id(), value);
                t.stored(stored);
            }
        }
    }

    pub(crate) fn remove(self, t: &mut Transaction<'_>, key: &[u8]) {
        match self {
            Destination::Tx => t.collections.tx.remove(key),
            Destination::Persistent(collection) => {
                let removed = t.collections.persistent(collection).remove(key, t.rules.properties.web_app_id());
                t.stored(removed);
            }
        }
    }
}

/// `setvar`: the collection, the key (which may hold macros) and what is
/// done to its value.
#[derive(Debug)]
pub struct SetVar {
    destination: Destination,
    key: RunTimeString,
    operation: SetVarOperation,
    /// Whether it sets a score (see [`SetVar::sets_a_score`]).
    score: bool,
}

impl SetVar {
    pub fn new(destination: Destination, key: RunTimeString, operation: SetVarOperation) -> Self {
        let score = key.text().to_ascii_lowercase().windows(5).any(|w| w == b"score");
        Self { destination, key, operation, score }
    }

    /// Whether it sets a score, which `SecRemoveScoreById`,
    /// `SecRemoveScoreByTag` and `ctl:removeScoreById` remove: its key, as
    /// written without its macros, has `score` in it, in any case
    /// (`tx.inbound_anomaly_score_pl1`, `tx.xss_score`).
    pub(crate) fn sets_a_score(&self) -> bool {
        self.score
    }

    /// The key it writes, as written (it may hold macros).
    pub(crate) fn key(&self) -> &RunTimeString {
        &self.key
    }
}

impl Action for SetVar {
    fn name(&self) -> &'static str {
        "setvar"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        // Part of the engine: resolves and writes any variable.
        let (t, rule) = cx.engine();
        let key = self.key.expand_in_rule(t, rule);
        let value = match &self.operation {
            SetVarOperation::Set(value) => value.expand_in_rule(t, rule),
            SetVarOperation::SetToOne => Cow::Borrowed(&b"1"[..]),
            SetVarOperation::Unset => return self.destination.remove(t, &key),
            // The result stops at the ends of the 64 bit range.
            SetVarOperation::Add(amount) => {
                let amount = atoll(&amount.expand_in_rule(t, rule));
                return self.update(t, &key, |value| value.saturating_add(amount));
            }
            SetVarOperation::Subtract(amount) => {
                let amount = atoll(&amount.expand_in_rule(t, rule));
                return self.update(t, &key, |value| value.saturating_sub(amount));
            }
        };
        self.log_saved(t, &key, &value);
        self.destination.store(t, &key, &value);
    }
}

impl SetVar {
    /// Sets the variable to what `change` makes of its value, which counts
    /// as the integer it starts with, 0 when it starts with none.
    fn update(&self, t: &mut Transaction<'_>, key: &[u8], change: impl Fn(i64) -> i64) {
        let changed = |value: Option<&[u8]>| change(value.map_or(0, atoll)).to_string().into_bytes();
        match self.destination {
            Destination::Tx => {
                let value = changed(t.collections.tx.get(key));
                self.log_saved(t, key, &value);
                self.destination.store(t, key, &value);
            }
            // A persistent collection is shared with the other
            // transactions, threads and processes: it reads and writes the
            // value in one step, so that no other one's change in between
            // is lost.
            Destination::Persistent(collection) => {
                let app = t.rules.properties.web_app_id();
                let updated = t.collections.persistent(collection).update(key, app, &mut |value| changed(value));
                if let Some(value) = t.stored(updated.map(Some)) {
                    self.log_saved(t, key, &value);
                }
            }
        }
    }

    fn log_saved(&self, t: &Transaction<'_>, key: &[u8], value: &[u8]) {
        crate::ms_dbg!(
            t,
            8,
            "Saving variable: {}:{} with value: {}",
            self.destination.name(),
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn destinations() {
        assert_eq!(Destination::parse("tx"), Some(Destination::Tx));
        assert_eq!(Destination::parse("Tx"), Some(Destination::Tx));
        assert_eq!(Destination::parse("IP"), Some(Destination::Persistent(Persistent::Ip)));
        assert_eq!(Destination::parse("args"), None);
    }

    #[test]
    fn scores() {
        let sets_a_score =
            |key| SetVar::new(Destination::Tx, RunTimeString::from_text(key), SetVarOperation::SetToOne).sets_a_score();
        assert!(sets_a_score("inbound_anomaly_score_pl1"));
        assert!(sets_a_score("XSS_Score"));
        assert!(!sets_a_score("blocking_paranoia_level"));
    }
}
