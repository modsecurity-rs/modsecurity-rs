//! `multiMatch` — a marker: `Rule` records its presence, and the
//! evaluation then runs the operator on the original value and on every
//! value a transformation changed.

use crate::actions::action::Action;

#[derive(Debug)]
pub struct MultiMatch;

impl Action for MultiMatch {
    fn name(&self) -> &'static str {
        "multiMatch"
    }
}
