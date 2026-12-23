//! `allow`, `allow:phase`, `allow:request` — stops the evaluation of the
//! rules (from now on, for the current phase, or for the request phases).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use modsecurity_seclang::values::Allow as Allowed;

#[derive(Debug)]
pub struct Allow(pub Allowed);

impl Action for Allow {
    fn name(&self) -> &'static str {
        "allow"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(
            cx,
            4,
            "Dropping the evaluation of upcoming rules in favor of an `allow' action of type: {:?}",
            self.0
        );
        cx.allow(self.0);
    }
}
