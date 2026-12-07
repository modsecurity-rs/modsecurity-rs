//! The [`Action`] trait implemented by every SecLang action, and the
//! splitting of an action's text into its name and payload.
//!
//! Actions share no base data: an action keeps what it parsed from its
//! payload.

use crate::actions::context::ActionContext;

/// Splits the text of an action into its name and payload
/// (`name:payload`; a `t:` prefix is part of the name), stripping single
/// quotes around the payload.
pub fn name_and_payload(data: &str) -> (&str, &str) {
    let pos = match data.strip_prefix("t:") {
        Some(rest) => rest.find(':').map(|p| p + 2),
        None => data.find(':'),
    };
    let Some(pos) = pos else {
        return (data, "");
    };
    let payload = &data[pos + 1..];
    let payload = if payload.starts_with('\'') && payload.len() > 2 {
        // The last character goes with the opening quote, whatever it is.
        let end = payload.char_indices().next_back().map_or(1, |(i, _)| i);
        &payload[1..end]
    } else {
        payload
    };
    (&data[..pos], payload)
}

/// A SecLang action (`phase:2`, `deny`, `setvar:...`, `t:lowercase`, ...).
///
/// Actions are built from their rule text by constructors that parse and
/// validate the payload. A transformation rewrites a target value before
/// the operator runs; every other action is evaluated when the rule matches
/// ([`Action::evaluate`]). (What an action says about its rule, `id`,
/// `phase` and the like, is a [`RuleProperty`](crate::rule::RuleProperty),
/// not an action.)
///
/// Every action type is also a variant of
/// [`RuleAction`](crate::actions::rule_action::RuleAction), the closed set
/// rules store; code that needs a particular action matches on it.
pub trait Action: Send + Sync + std::fmt::Debug {
    /// The action name, as the reference manual spells it (`deny`,
    /// `skipAfter`): what the debug log prints.
    fn name(&self) -> &'static str;

    fn is_disruptive(&self) -> bool {
        false
    }

    /// Run time evaluation: what the action does to the transaction, the
    /// rule message and the intervention, through `cx`.
    fn evaluate(&self, _cx: &mut ActionContext<'_, '_, '_>) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_and_payload_split() {
        assert_eq!(name_and_payload("phase:2"), ("phase", "2"));
        assert_eq!(name_and_payload("t:lowercase"), ("t:lowercase", ""));
        assert_eq!(name_and_payload("t:foo:bar"), ("t:foo", "bar"));
        assert_eq!(name_and_payload("msg:'hello'"), ("msg", "hello"));
        assert_eq!(name_and_payload("deny"), ("deny", ""));
        assert_eq!(name_and_payload("ctl:ruleRemoveById=1"), ("ctl", "ruleRemoveById=1"));
        // Quotes are only stripped from payloads longer than two bytes,
        // and the last character goes whatever it is.
        assert_eq!(name_and_payload("a:''"), ("a", "''"));
        assert_eq!(name_and_payload("a:'x'"), ("a", "x"));
        assert_eq!(name_and_payload("a:'xy"), ("a", "x"));
    }
}
