//! `challenge` — lets a client with a solved challenge (the cookie
//! `msc_pass`) go on, shows the challenge page to a page load without one,
//! and denies anything else (`crate::challenge::challenge`). For phases 1
//! and 2: the challenge page answers the request.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;

#[derive(Debug)]
pub struct Challenge;

impl Action for Challenge {
    fn name(&self) -> &'static str {
        "challenge"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running action challenge");
        cx.challenge();
    }
}
