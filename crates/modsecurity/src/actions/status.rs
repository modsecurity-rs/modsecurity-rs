//! `status:N` — the HTTP status code used by the disruptive actions.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct Status(pub u16);

impl Action for Status {
    fn name(&self) -> &'static str {
        "status"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        cx.set_intervention_status(self.0);
    }
}
