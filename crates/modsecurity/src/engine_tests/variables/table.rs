//! The two lookups of a variable by its name: SecLang and Lua.

use crate::instance::ModSecurity;
use crate::lua::lookup::{first_value, values};
use crate::rules_set::RulesBuilder;
use crate::transaction::Transaction;
use crate::variables::VariableName;

/// Lua's lookup by name finds what SecLang's finds, with the values a
/// rule gets, but `RESOURCE` without a key, which is `setrsc`'s value.
#[test]
fn lua_finds_what_seclang_finds() {
    let ms = ModSecurity::new();
    let rules = RulesBuilder::new();
    let rules = rules.build();
    let mut t = Transaction::new(&ms, &rules, None);
    t.vars.resource.set(b"setrsc-value", 0);
    t.vars.multipart_lf_line.set(b"1", 0);
    t.vars.response_status.set(b"403", 0);
    t.vars.unique_id.set(b"uid", 0);
    t.vars.args.set(b"k", b"v", 0);
    t.vars.request_headers_names.set(b"k", b"Host", 0);

    let seclang = |n: &str| VariableName::from_name(n).map(VariableName::name);
    // RESOURCE: the persistent collection in SecLang, `setrsc`'s value
    // in Lua.
    assert_eq!(seclang("RESOURCE"), Some("RESOURCE"));
    assert_eq!(first_value(&t, "RESOURCE").unwrap(), b"setrsc-value");
    // The MULTIPART_* flags and STATUS. (C++'s Lua did not know these.)
    assert_eq!(seclang("multipart_lf_line"), Some("MULTIPART_LF_LINE"));
    assert_eq!(first_value(&t, "MULTIPART_LF_LINE").unwrap(), b"1");
    assert_eq!(seclang("STATUS_LINE"), Some("STATUS"));
    assert_eq!(first_value(&t, "STATUS").unwrap(), b"403");
    // Named as written; before, `UNIQUEID` and `PROCESSOR_ERROR_MSG`.
    assert_eq!(seclang("UNIQUE_ID"), Some("UNIQUE_ID"));
    assert_eq!(seclang("REQBODY_PROCESSOR_ERROR_MSG"), Some("REQBODY_PROCESSOR_ERROR_MSG"));
    assert_eq!(first_value(&t, "unique_id").unwrap(), b"uid");
    // The names variables, with and without a key, in both lookups.
    // (C++'s Lua compared REQUEST_HEADERS_NAMES with the whole name, key
    // included, and its `m.getvar` did not find `ARGS_NAMES:k`.)
    assert_eq!(values(&t, "REQUEST_HEADERS_NAMES").unwrap().len(), 1);
    assert_eq!(values(&t, "REQUEST_HEADERS_NAMES:k").unwrap()[0].value(), b"Host");
    assert_eq!(first_value(&t, "REQUEST_HEADERS_NAMES:k").unwrap(), b"Host");
    assert_eq!(values(&t, "ARGS_NAMES:k").unwrap()[0].value(), b"k");
    assert_eq!(first_value(&t, "ARGS_NAMES:k").unwrap(), b"k");
    // Without a key, a collection of several values is not one value.
    assert!(first_value(&t, "ARGS_NAMES").is_none());
}
