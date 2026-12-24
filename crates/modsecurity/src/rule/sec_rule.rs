//! What only a `SecRule` has: its targets and its operator (evaluated by
//! `crate::eval`).

use crate::operators::operator::RuleOperator;
use crate::variables::variable::Targets;

/// The `SecRule` specific part of a rule: its targets and its operator.
#[derive(Debug)]
pub struct SecRule {
    /// As the rule is written: what it inspects in its rule set is in its
    /// plan ([`Link::targets`](crate::rules_set::plan::Link)).
    pub targets: Targets,
    pub operator: RuleOperator,
}

impl SecRule {
    /// The operator name (`rx`, `pm`, ...).
    pub fn operator_name(&self) -> &str {
        self.operator.op.name()
    }
}
