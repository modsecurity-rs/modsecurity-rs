//! Lua states (through `mlua`, which is safe apart from this constructor).

/// A Lua state with all the standard libraries (`luaL_newstate` +
/// `luaL_openlibs`).
pub fn new_state() -> mlua::Lua {
    // SAFETY: `unsafe_new` loads every standard library, including `debug`
    // (as `luaL_openlibs` does), and allows loading binary chunks. Lua
    // does not verify those: a malformed one is undefined behavior. A
    // script comes from the configuration, which is trusted as the code of
    // the server is (a script may load C libraries too); no part of a
    // request is ever loaded as one.
    unsafe { mlua::Lua::unsafe_new() }
}
