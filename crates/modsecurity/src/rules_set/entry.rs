//! An entry of a rule set: a chain of rules, or a `SecMarker` (a position
//! in the list that `skipAfter` jumps to).

use crate::rule::{Chain, Id, RuleKind};

#[derive(Debug, Clone)]
pub enum Entry {
    /// The name of the marker. Each phase has it at its place among the
    /// rules of that phase.
    Marker(String),
    /// A rule, with the ones chained to it.
    Chain(Chain),
}

impl Entry {
    /// How a dump of the rules names the entry: a rule as the logs do,
    /// a marker by its name.
    pub fn reference(&self) -> String {
        match self {
            Entry::Marker(name) => format!("SecMarker {name}"),
            Entry::Chain(chain) => chain.first().reference(),
        }
    }

    /// The name of the marker, unless this is a rule.
    #[cfg(test)]
    pub fn as_marker(&self) -> Option<&str> {
        match self {
            Entry::Marker(name) => Some(name),
            Entry::Chain(_) => None,
        }
    }

    /// The (first) rule, unless this is a marker.
    #[cfg(test)]
    pub fn as_rule(&self) -> Option<&crate::rule::Rule> {
        match self {
            Entry::Chain(chain) => Some(chain.first()),
            Entry::Marker(_) => None,
        }
    }

    /// The id of a `SecRule` or `SecRuleScript`, which no other of these
    /// may have; `None` for a `SecAction` (whose id is not checked, as in
    /// C++) and a marker.
    pub fn unique_id(&self) -> Option<Id> {
        match self {
            Entry::Chain(chain) if !matches!(chain.first().kind(), RuleKind::SecAction) => chain.first().id(),
            _ => None,
        }
    }
}
