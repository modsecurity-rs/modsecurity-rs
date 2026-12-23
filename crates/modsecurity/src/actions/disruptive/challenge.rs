//! `challenge`, `challenge:pow`, `challenge:interactive` — lets a client
//! that passed a challenge of the level asked for (the cookie `msc_pass`)
//! go on, shows the challenge page to a page load without one, and denies
//! anything else (`crate::challenge::challenge`). Without a level, the
//! connector's: interactive when it has a challenge provider. For phases 1
//! and 2: the challenge page answers the request.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::challenge::Level;

/// The level it asks for, if it names one.
#[derive(Debug)]
pub struct Challenge(pub Option<Level>);

impl Action for Challenge {
    fn name(&self) -> &'static str {
        "challenge"
    }

    fn is_disruptive(&self) -> bool {
        true
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 8, "Running action challenge");
        cx.challenge(self.0);
    }
}
