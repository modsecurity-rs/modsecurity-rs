//! `block`: does what the `SecDefaultAction` of the rule's phase says to
//! do with a request (`deny`, `pass`, ...). What that is belongs to the
//! rule set, so the action has no behavior of its own: the evaluation runs
//! the `block` of the rule's `MatchActions` (`crate::eval`).

use crate::actions::action::Action;

#[derive(Debug)]
pub struct Block;

impl Action for Block {
    fn name(&self) -> &'static str {
        "block"
    }
}
