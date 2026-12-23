//! `initcol:ip=%{REMOTE_ADDR}` — selects the record (key) of a persistent
//! collection for this transaction.

use crate::actions::action::Action;
use crate::actions::context::ActionContext;
use crate::collection::Persistent;
use crate::run_time_string::RunTimeString;

#[derive(Debug)]
pub struct InitCol {
    collection: Persistent,
    pub string: RunTimeString,
}

impl InitCol {
    pub fn new(collection: Persistent, key: RunTimeString) -> Self {
        InitCol { collection, string: key }
    }
}

impl Action for InitCol {
    fn name(&self) -> &'static str {
        "initcol"
    }

    fn evaluate(&self, cx: &mut ActionContext<'_, '_, '_>) {
        let collection_name = cx.expand(&self.string);
        cx.init_collection(self.collection, collection_name);
        crate::ms_dbg!(
            cx,
            5,
            "Collection `{}' initialized with value: {}",
            self.collection.name().to_ascii_lowercase(),
            String::from_utf8_lossy(cx.collection_key(self.collection))
        );
    }
}
