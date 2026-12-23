//! `deny` — stops the transaction with the configured status (403 by
//! default).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct Deny;

impl Action for Deny {
    fn name(&self) -> &'static str {
        "deny"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running action deny");
        cx.deny();
    }
}
