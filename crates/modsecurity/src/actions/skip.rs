//! `skip:N` — skips the next N rules (or chains) when the rule matches.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

/// How many rules.
#[derive(Debug)]
pub struct Skip(pub usize);

impl Action for Skip {
    fn name(&self) -> &'static str {
        "skip"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 5, "Skipping the next {} rules.", self.0);
        cx.skip_next(self.0);
    }
}
