//! `severity:N` or `severity:'CRITICAL'` — the severity of the rule match.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

/// 0 (emergency) to 7 (debug).
#[derive(Debug)]
pub struct Severity(pub u8);

impl Action for Severity {
    fn name(&self) -> &'static str {
        "severity"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 9, "This rule severity is: {} current transaction is: {}", self.0, cx.highest_severity());
        cx.set_severity(self.0);
        cx.raise_highest_severity(self.0);
    }
}
