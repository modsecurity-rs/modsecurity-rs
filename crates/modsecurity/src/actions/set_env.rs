//! `setenv:name=value` — sets a variable of the transaction's `ENV`.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;
use crate::utils::string::ssplit_pair;

#[derive(Debug)]
pub struct SetEnv {
    pub string: RunTimeString,
}

impl SetEnv {
    pub fn new(string: RunTimeString) -> Self {
        SetEnv { string }
    }
}

impl Action for SetEnv {
    fn name(&self) -> &'static str {
        "setenv"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let assignment = cx.expand(&self.string);
        let (name, value) = ssplit_pair(&assignment, b'=');
        crate::ms_dbg!(
            cx,
            8,
            "Setting environment variable: {} to {}",
            String::from_utf8_lossy(&name),
            String::from_utf8_lossy(&value)
        );

        // The transaction's own environment: what the `ENV` variable shows
        // and what a program run by `@inspectFile` gets. The environment
        // of the process is not touched.
        cx.set_env(name, value);
    }
}
