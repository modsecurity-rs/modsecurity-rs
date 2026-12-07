//! `noauditlog` — the rule match is not kept for the audit log: it is not
//! written there and does not make the transaction relevant for it. It
//! says nothing about the server log.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct NoAuditLog;

impl Action for NoAuditLog {
    fn name(&self) -> &'static str {
        "noauditlog"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        cx.set_audit_log(false);
    }
}
