//! `setvar:tx.name=value`, `setvar:tx.name=+N`, `setvar:tx.name=-N`,
//! `setvar:tx.name`, `setvar:!tx.name` — creates, updates or removes a
//! variable of the TX or of a persistent collection.

use std::borrow::Cow;

use crate::rule::Rule;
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

use crate::collection::Persistent;
use modsecurity_seclang::values as syntax;

/// Where a `setvar` writes: `TX` or a persistent collection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Collection {
    Tx,
    Persistent(Persistent),
}

impl Collection {
    /// The collection named `name` (`tx`, `ip`, ..., in any case).
    pub fn from_name(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("tx") {
            return Some(Collection::Tx);
        }
        Persistent::parse(name.as_bytes()).map(Collection::Persistent)
    }
}

/// The collection a rule names.
impl From<syntax::Collection> for Collection {
    fn from(collection: syntax::Collection) -> Self {
        match collection {
            syntax::Collection::Tx => Collection::Tx,
            syntax::Collection::Persistent(collection) => Collection::Persistent(persistent(collection)),
        }
    }
}

/// The storage of the persistent collection a rule names.
pub(crate) fn persistent(collection: syntax::Persistent) -> Persistent {
    match collection {
        syntax::Persistent::Global => Persistent::Global,
        syntax::Persistent::Ip => Persistent::Ip,
        syntax::Persistent::Resource => Persistent::Resource,
        syntax::Persistent::Session => Persistent::Session,
        syntax::Persistent::User => Persistent::User,
    }
}

/// Sets `key` of `collection` to `value`.
pub(crate) fn store(collection: Collection, t: &mut Transaction<'_>, key: &[u8], value: &[u8]) {
    match collection {
        Collection::Tx => t.collections.tx.set(key, value),
        Collection::Persistent(collection) => {
            t.stored(t.collections.persistent(collection).set(key, value));
        }
    }
}

/// Removes `key` of `collection`.
pub(crate) fn remove(collection: Collection, t: &mut Transaction<'_>, key: &[u8]) {
    match collection {
        Collection::Tx => t.collections.tx.remove(key),
        Collection::Persistent(collection) => {
            t.stored(t.collections.persistent(collection).remove(key));
        }
    }
}

/// `setvar`: the collection, the key (which may hold macros) and what is
/// done to its value.
#[derive(Debug)]
pub struct SetVar {
    collection: Collection,
    key: RunTimeString,
    operation: SetVarOperation,
    /// Whether it sets a score (see [`SetVar::sets_a_score`]).
    score: bool,
}

impl SetVar {
    pub fn new(collection: Collection, key: RunTimeString, operation: SetVarOperation) -> Self {
        let score = key.text().to_ascii_lowercase().windows(5).any(|w| w == b"score");
        Self { collection, key, operation, score }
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

    /// Runs it for `rule`, which matched in `t`.
    pub(crate) fn run(&self, t: &mut Transaction<'_>, rule: &Rule) {
        let key = self.key.expand_in_rule(t, rule);
        let value = match &self.operation {
            SetVarOperation::Set(value) => value.expand_in_rule(t, rule),
            SetVarOperation::SetToOne => Cow::Borrowed(&b"1"[..]),
            SetVarOperation::Unset => return remove(self.collection, t, &key),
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
        store(self.collection, t, &key, &value);
    }

    /// Sets the variable to what `change` makes of its value, which counts
    /// as the integer it starts with, 0 when it starts with none.
    fn update(&self, t: &mut Transaction<'_>, key: &[u8], change: impl Fn(i64) -> i64) {
        let changed = |value: Option<&[u8]>| change(value.map_or(0, atoll)).to_string().into_bytes();
        match self.collection {
            Collection::Tx => {
                let value = changed(t.collections.tx.get(key));
                self.log_saved(t, key, &value);
                store(Collection::Tx, t, key, &value);
            }
            // A persistent collection is shared with the other
            // transactions, threads and processes: it reads and writes the
            // value in one step, so that no other one's change in between
            // is lost.
            Collection::Persistent(collection) => {
                let updated = t.collections.persistent(collection).update(key, &mut |value| changed(value));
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
            match self.collection {
                Collection::Tx => "TX",
                Collection::Persistent(collection) => collection.name(),
            },
            String::from_utf8_lossy(key),
            String::from_utf8_lossy(value)
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scores() {
        let sets_a_score =
            |key| SetVar::new(Collection::Tx, RunTimeString::from_text(key), SetVarOperation::SetToOne).sets_a_score();
        assert!(sets_a_score("inbound_anomaly_score_pl1"));
        assert!(sets_a_score("XSS_Score"));
        assert!(!sets_a_score("blocking_paranoia_level"));
    }
}
