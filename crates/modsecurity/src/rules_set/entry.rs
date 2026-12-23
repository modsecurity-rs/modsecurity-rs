//! An entry of a rule set: a rule, or a `SecMarker` (a position in the
//! list that `skipAfter` jumps to).

use std::sync::Arc;

use crate::rule::Rule;

/// A rule is shared by the rule sets it was merged into and by their
/// plans.
#[derive(Debug, Clone)]
pub enum Entry {
    /// The name of the marker. Each phase has it at its place among the
    /// rules of that phase.
    Marker(String),
    Rule(Arc<Rule>),
}

impl Entry {
    /// How a dump of the rules names the entry: a rule as the logs do,
    /// a marker by its name.
    pub fn reference(&self) -> String {
        match self {
            Entry::Marker(name) => format!("SecMarker {name}"),
            Entry::Rule(r) => r.reference(),
        }
    }

    /// The name of the marker, unless this is a rule.
    #[cfg(test)]
    pub fn as_marker(&self) -> Option<&str> {
        match self {
            Entry::Marker(name) => Some(name),
            Entry::Rule(_) => None,
        }
    }

    /// The rule, unless this is a marker.
    #[cfg(test)]
    pub fn as_rule(&self) -> Option<&Rule> {
        match self {
            Entry::Rule(r) => Some(r),
            Entry::Marker(_) => None,
        }
    }

    /// The id of a `SecRule` or `SecRuleScript`, which no other of these
    /// may have; `None` for a `SecAction` (whose id is not checked, as in
    /// C++) and a marker.
    pub fn unique_id(&self) -> Option<crate::rule::Id> {
        match self {
            Entry::Rule(r) if !matches!(r.kind(), crate::rule::RuleKind::SecAction) => r.id(),
            _ => None,
        }
    }
}
