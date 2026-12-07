//! `logdata:'...'` — data (with macro expansion) logged with the rule
//! match.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::rule::Rule;
use crate::run_time_string::RunTimeString;
use crate::transaction::Transaction;

#[derive(Debug)]
pub struct LogData {
    pub string: RunTimeString,
}

impl LogData {
    pub fn with_rts(z: RunTimeString) -> Self {
        LogData { string: z }
    }

    /// The text, expanded for `t` as a string of `rule`.
    pub fn data(&self, t: &Transaction<'_>, rule: &Rule) -> Vec<u8> {
        self.string.expand_in_rule(t, rule).into_owned()
    }
}

impl Action for LogData {
    fn name(&self) -> &'static str {
        "logdata"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        cx.set_log_data(cx.expand(&self.string));
    }
}
