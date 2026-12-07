//! `setuid:'...'` — sets the user id (USER collection key and USERID).

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct SetUid {
    pub string: RunTimeString,
}

impl SetUid {
    pub fn with_rts(z: RunTimeString) -> Self {
        SetUid { string: z }
    }
}

impl Action for SetUid {
    fn name(&self) -> &'static str {
        "setuid"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let user_id = cx.expand(&self.string);
        crate::ms_dbg!(cx, 8, "User collection initiated with value: '{}'.", String::from_utf8_lossy(&user_id));
        cx.set_user_id(user_id);
    }
}
