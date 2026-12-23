//! The rules that only test a `TX` variable.

use crate::rule::sec_rule::SecRule;
use crate::variables::variable::{TxRead, Variable};
use modsecurity_collections::tx::TxVariables;

/// A rule that tests one `TX` variable: `SecRule TX:key "@lt 2"` or
/// `SecRule &TX:key "@eq 0"`, as the paranoia checks and the defaults of
/// OWASP CRS. The variable is the only thing the rule reads, as it is
/// stored (no transformation), and the operator gives its result alone
/// (`RuleOperator::evaluate_alone`). So the variable says whether the rule
/// matches, and one that does not match is not evaluated
/// (`RuleRun::sec_rule`): it would do nothing.
#[derive(Debug)]
pub(crate) struct TxTest {
    /// The key, in lower case: a lookup does not have to lower it.
    key: Vec<u8>,
    /// `&TX:key`: the rule tests how many values the key has, 0 or 1.
    counted: bool,
}

impl TxTest {
    /// The test `variable` is, when it is `TX:key` or `&TX:key`.
    pub(super) fn of(variable: &Variable) -> Option<TxTest> {
        if variable.has_key_exclusions() {
            return None;
        }
        let (key, counted) = match variable.tx_read()? {
            TxRead::Value(key) => (key, false),
            TxRead::Count(key) => (key, true),
        };
        Some(TxTest { key: key.to_ascii_lowercase().into_bytes(), counted })
    }

    /// Whether the rule `sec_rule` of this test matches with the
    /// variables `tx`. (What a transaction removed from the rule's targets
    /// is not looked at: a rule said to match is evaluated.)
    pub(crate) fn matches(&self, sec_rule: &SecRule, tx: &TxVariables) -> bool {
        let input: &[u8] = match (self.counted, tx.get(&self.key)) {
            (true, Some(_)) => b"1",
            (true, None) => b"0",
            (false, Some(value)) => value,
            // Without a value the operator is not asked.
            (false, None) => return false,
        };
        sec_rule.operator.evaluate_alone(input).unwrap_or(true)
    }
}
