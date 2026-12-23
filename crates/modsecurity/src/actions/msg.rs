//! `msg:'...'` — the message (with macro expansion) logged with the rule
//! match.
//!
//! The message of a rule or a chain goes to the error and audit logs; it
//! is never sent to the client. A rule may have several `msg` actions: the
//! last one counts. For instance:
//!
//! ```text
//! SecRule &REQUEST_HEADERS:Host "@eq 0" "id:60008,log,msg:'Request Missing a Host Header'"
//! ```

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct Msg {
    pub string: RunTimeString,
}

impl Msg {
    pub fn new(string: RunTimeString) -> Self {
        Msg { string }
    }
}

impl Action for Msg {
    fn name(&self) -> &'static str {
        "msg"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let (msg, expanded) = cx.expand_marked(&self.string);
        crate::ms_dbg!(cx, 9, "Saving msg: {}", String::from_utf8_lossy(&msg));
        cx.set_message(msg, expanded);
    }
}
