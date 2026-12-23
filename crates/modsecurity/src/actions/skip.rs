//! `skip:N` — skips the next N rules (or chains) when the rule matches.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::utils::string::parse_digits;

#[derive(Debug)]
pub struct Skip {
    skip_next: usize,
}

impl Skip {
    pub fn new(payload: &str) -> Result<Self, String> {
        let skip_next =
            parse_digits(payload).ok_or_else(|| format!("Skip: The input \"{}\" is not a number.", payload))?;
        Ok(Skip { skip_next })
    }
}

impl Action for Skip {
    fn name(&self) -> &'static str {
        "skip"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        crate::ms_dbg!(cx, 5, "Skipping the next {} rules.", self.skip_next);
        cx.skip_next(self.skip_next);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_of_rules() {
        assert_eq!(Skip::new("2").unwrap().skip_next, 2);
        assert_eq!(Skip::new("a").unwrap_err(), "Skip: The input \"a\" is not a number.");
    }
}
