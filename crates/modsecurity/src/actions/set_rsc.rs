//! `setrsc:'...'` — sets the key of the RESOURCE collection.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct SetRsc {
    pub string: RunTimeString,
}

impl SetRsc {
    pub fn with_rts(z: RunTimeString) -> Self {
        SetRsc { string: z }
    }
}

impl Action for SetRsc {
    fn name(&self) -> &'static str {
        "setrsc"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let resource = cx.expand(&self.string);
        crate::ms_dbg!(cx, 8, "RESOURCE initiated with value: '{}'.", String::from_utf8_lossy(&resource));
        cx.set_resource(resource);
    }
}
