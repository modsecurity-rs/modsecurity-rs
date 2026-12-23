//! The two lookups of a variable by its name: SecLang and Lua.

use crate::instance::ModSecurity;
use crate::lua::lookup::{first_value, values};
use crate::rules_set::RulesBuilder;
use crate::transaction::Transaction;
use crate::variables::{WrittenKey, new_variable};

#[test]
fn seclang_and_lua_lookups_differ_as_in_cxx() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.vars.resource.set(b"setrsc-value", 0);
    t.vars.multipart_lf_line.set(b"1", 0);
    t.vars.unique_id.set(b"uid", 0);
    t.vars.args.set(b"k", b"v", 0);
    t.vars.request_headers_names.set(b"k", b"Host", 0);

    let seclang = |n: &str| new_variable(n, WrittenKey::None).ok().map(|v| v.full_name().to_string());
    // RESOURCE: the persistent collection in SecLang, `setrsc`'s value
    // in Lua.
    assert_eq!(seclang("RESOURCE").as_deref(), Some("RESOURCE"));
    assert_eq!(first_value(&t, "RESOURCE").unwrap(), b"setrsc-value");
    // Six MULTIPART_* flags and STATUS are SecLang only.
    assert_eq!(seclang("multipart_lf_line").as_deref(), Some("MULTIPART_LF_LINE"));
    assert!(first_value(&t, "MULTIPART_LF_LINE").is_err());
    assert_eq!(seclang("STATUS_LINE").as_deref(), Some("STATUS"));
    assert!(first_value(&t, "STATUS").is_err());
    // Named as written; before, `UNIQUEID` and `PROCESSOR_ERROR_MSG`.
    assert_eq!(seclang("UNIQUE_ID").as_deref(), Some("UNIQUE_ID"));
    assert_eq!(seclang("REQBODY_PROCESSOR_ERROR_MSG").as_deref(), Some("REQBODY_PROCESSOR_ERROR_MSG"));
    assert_eq!(first_value(&t, "unique_id").unwrap(), b"uid");
    // Lua compares REQUEST_HEADERS_NAMES with the whole name, key
    // included: found without a key only.
    assert_eq!(values(&t, "REQUEST_HEADERS_NAMES").unwrap().len(), 1);
    assert!(values(&t, "REQUEST_HEADERS_NAMES:k").is_err());
    // ARGS_NAMES: found with a key by the multi-value lookup, never by
    // the single-value one.
    assert_eq!(values(&t, "ARGS_NAMES:k").unwrap()[0].value(), b"k");
    assert!(first_value(&t, "ARGS_NAMES:k").is_err());
    assert!(first_value(&t, "ARGS_NAMES").is_err());
}
