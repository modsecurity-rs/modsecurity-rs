//! The Lua engine of a build without the `lua` feature: no script can be
//! compiled, so there is none to run.

use crate::transaction::Transaction;

/// A compiled Lua script: there is none in this build.
#[derive(Debug)]
pub enum Script {}

impl Script {
    /// Fails: Lua support is not enabled.
    pub fn compile(_path: &str) -> Result<Self, String> {
        Err("Lua support was not enabled.".to_string())
    }

    pub fn path(&self) -> &str {
        match *self {}
    }

    pub fn run(&self, _t: &mut Transaction<'_>, _argument: Option<&[u8]>) -> bool {
        match *self {}
    }
}

/// A `t:lua:` transformation: there is none in this build.
#[derive(Debug, Clone)]
pub enum ScriptTransformation {}

impl ScriptTransformation {
    /// Fails: Lua support is not enabled.
    pub fn load(script: &str) -> Result<Self, String> {
        Script::from_lua_file(script).map(|lua| match lua {})
    }

    pub fn apply(&self, _value: &mut Vec<u8>) -> Result<(), String> {
        match *self {}
    }
}

#[cfg(test)]
mod tests {
    use super::Script;

    #[test]
    fn lua_disabled() {
        let not_enabled = "Lua support was not enabled.";
        assert_eq!(Script::from_lua_file("test/test-cases/data/match.lua").unwrap_err(), not_enabled);
        assert_eq!(Script::compile("x.lua").unwrap_err(), not_enabled);
    }

    #[test]
    fn a_lua_transformation_is_refused() {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/match.lua");
        let mut rules = crate::rule_set::RulesBuilder::new();
        let error = rules.load(&format!("SecRule ARGS \"@rx a\" \"id:1,t:lua:{script}\"")).unwrap_err();
        assert!(error.message().contains("t:lua: Lua support was not enabled."), "{}", error.message());
    }
}
