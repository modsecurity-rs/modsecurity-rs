//! `setsid:'...'`, `setuid:'...'` and `setrsc:'...'`: who or what the
//! transaction is for. Each sets its variable (`SESSIONID`, `USERID`,
//! `RESOURCE`) and the record of its persistent collection (`SESSION`,
//! `USER`, `RESOURCE`).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

/// What a [`SetIdentifier`] identifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Identifier {
    Session,
    User,
    Resource,
}

#[derive(Debug)]
pub struct SetIdentifier {
    identifier: Identifier,
    pub string: RunTimeString,
}

impl SetIdentifier {
    pub fn new(identifier: Identifier, string: RunTimeString) -> Self {
        SetIdentifier { identifier, string }
    }
}

impl Action for SetIdentifier {
    fn name(&self) -> &'static str {
        match self.identifier {
            Identifier::Session => "setsid",
            Identifier::User => "setuid",
            Identifier::Resource => "setrsc",
        }
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let value = cx.expand(&self.string);
        let what = match self.identifier {
            Identifier::Session => "Session ID",
            Identifier::User => "User collection",
            Identifier::Resource => "RESOURCE",
        };
        crate::ms_dbg!(cx, 8, "{} initiated with value: '{}'.", what, String::from_utf8_lossy(&value));
        cx.set_identifier(self.identifier, value);
    }
}
