//! `redirect:URL` — redirects the client (302 unless a 301..307 status was
//! already set), with macro expansion of the URL.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct Redirect {
    string: RunTimeString,
}

impl Redirect {
    /// The status sent with the redirection, unless a 301..307 one was set
    /// before.
    const STATUS: u16 = 302;

    pub fn new(string: RunTimeString) -> Self {
        Redirect { string }
    }
}

impl Action for Redirect {
    fn name(&self) -> &'static str {
        "redirect"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let url_expanded = cx.expand(&self.string);
        // A redirection status set before (by `status`) is kept.
        let status = match cx.intervention_status() {
            Some(status @ 301..=307) => status,
            _ => Self::STATUS,
        };
        cx.disrupt(status, Some(url_expanded));
    }
}
