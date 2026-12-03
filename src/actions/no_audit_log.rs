//! `noauditlog` — the rule match is not kept for the audit log: it is not
//! written there and does not make the transaction relevant for it. It
//! says nothing about the server log.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct NoAuditLog {
    name: String,
}

impl NoAuditLog {
    pub fn new(name: &str) -> Self {
        NoAuditLog { name: name.to_string() }
    }
}

impl Action for NoAuditLog {
    fn name(&self) -> &str {
        &self.name
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        cx.set_audit_log(false);
    }
}
