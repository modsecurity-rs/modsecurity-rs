//! The Lua engine of a build without the `lua` feature.

use crate::transaction::Transaction;

/// The Lua engine of a build without the `lua` feature: no script can
/// be loaded.
#[derive(Debug, Default)]
pub struct Lua {
    pub script_name: String,
}

impl Lua {
    pub fn new() -> Self {
        Self::default()
    }

    /// Fails: Lua support is not enabled.
    pub fn load(&mut self, _script: &str) -> Result<(), String> {
        Err("Lua support was not enabled.".to_string())
    }

    /// Logs that Lua support is not enabled and returns `false`.
    pub fn run(&self, t: &mut Transaction<'_>, _s: &[u8]) -> bool {
        crate::ms_dbg!(t, 9, "Lua support was not enabled.");
        false
    }
}

/// A `t:lua:` transformation of a build without the `lua` feature: none
/// can be loaded.
#[derive(Debug, Clone)]
pub struct LuaTransformation(());

impl LuaTransformation {
    /// Fails: Lua support is not enabled.
    pub fn load(script: &str) -> Result<Self, String> {
        Lua::from_script(script).map(|_| LuaTransformation(()))
    }

    pub fn apply(&self, _value: &mut Vec<u8>) -> Result<(), String> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::Lua;
    use crate::instance::ModSecurity;
    use crate::test_support::rules_with_log;
    use crate::transaction::Transaction;

    #[test]
    fn lua_disabled() {
        assert_eq!(Lua::from_script("test/test-cases/data/match.lua").unwrap_err(), "Lua support was not enabled.");
        let mut l = Lua::new();
        assert_eq!(l.load("x.lua"), Err("Lua support was not enabled.".to_string()));
        let ms = ModSecurity::new();
        let (rules, log) = rules_with_log();
        let mut t = Transaction::new(&ms, &rules, None);
        assert!(!l.run(&mut t, b""));
        assert!(log.text().contains("[9] Lua support was not enabled.\n"));
    }

    #[test]
    fn a_lua_transformation_is_refused() {
        let script = concat!(env!("CARGO_MANIFEST_DIR"), "/../../test/test-cases/data/match.lua");
        let mut rules = crate::rules_set::RulesSet::new();
        let error = rules.load(&format!("SecRule ARGS \"@rx a\" \"id:1,t:lua:{script}\"")).unwrap_err();
        assert!(error.message().contains("t:lua: Lua support was not enabled."), "{}", error.message());
    }
}
