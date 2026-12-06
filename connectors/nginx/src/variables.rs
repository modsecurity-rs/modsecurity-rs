//! The nginx variables of the module: what ModSecurity did with the request,
//! for `log_format` and everything else that takes variables.
//!
//! | variable | value |
//! |---|---|
//! | `$modsecurity_intervention` | `1` when ModSecurity interrupted the request with a disruptive action (`deny`, `drop`, `redirect`, a `block` that is one of those, a body limit that rejects), else `0` |
//! | `$modsecurity_deny` | as `$modsecurity_intervention`, without `redirect` |
//! | `$modsecurity_triggered_rules` | the ids of the rules that matched and were logged, in the order they first matched, separated by commas; `-` when there are none |
//!
//! A request ModSecurity does not inspect (`modsecurity off`, a
//! subrequest) has `0`, `0` and `-`. The values are what ModSecurity did so
//! far: evaluated before the end of the request (in `add_header`, say), they
//! do not have what comes later.

use core::fmt::Write;
use std::collections::HashSet;

use nginx_sys::{
    NGX_ERROR, NGX_HTTP_VAR_NOCACHEABLE, NGX_OK, ngx_conf_t, ngx_http_add_variable, ngx_http_request_t,
    ngx_http_variable_value_t, ngx_int_t, ngx_str_t, ngx_uint_t,
};

use crate::context::Ctx;
use crate::nginx::{Request, catch_panic};

/// A variable handler, as nginx calls it.
type Handler = unsafe extern "C" fn(*mut ngx_http_request_t, *mut ngx_http_variable_value_t, usize) -> ngx_int_t;

/// The variables, by name.
const VARIABLES: [(&str, Handler); 3] = [
    ("modsecurity_intervention", intervention),
    ("modsecurity_deny", deny),
    ("modsecurity_triggered_rules", triggered_rules),
];

/// Adds the variables to nginx's (the module's `preconfiguration`).
///
/// # Safety
/// `cf` must be the http configuration.
pub unsafe fn add_variables(cf: *mut ngx_conf_t) -> ngx_int_t {
    for (name, handler) in VARIABLES {
        let mut name = ngx_str_t { len: name.len(), data: name.as_ptr() as *mut u8 };
        // SAFETY: per the contract. nginx copies the name; it only reads it.
        // Not cacheable: the values change while the request goes on.
        let v = unsafe { ngx_http_add_variable(cf, &mut name, NGX_HTTP_VAR_NOCACHEABLE as ngx_uint_t) };
        if v.is_null() {
            return NGX_ERROR as ngx_int_t;
        }
        // SAFETY: the variable nginx just made.
        unsafe { (*v).get_handler = Some(handler) };
    }
    NGX_OK as ngx_int_t
}

/// Gives nginx the value `value` computes from the request's context (none
/// when ModSecurity does not inspect the request).
///
/// # Safety
/// Called by nginx, from a variable handler, with its arguments.
unsafe fn get(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    name: &str,
    value: impl FnOnce(Option<&Ctx>) -> Vec<u8>,
) -> ngx_int_t {
    // SAFETY: nginx calls a variable handler with a valid request.
    let Some(request) = (unsafe { Request::new(r) }) else {
        return NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        request.log(),
        name,
        || NGX_ERROR as ngx_int_t,
        || {
            // SAFETY: the context lives until the request pool is
            // destroyed. Nothing holds a mutable reference to it while
            // nginx evaluates a variable: the handlers of this module let
            // theirs go before they hand nginx the request (to the next
            // filter, to read the body, to finalize it), and the complex
            // values of the configuration are evaluated before the context
            // exists (`Ctx::create`).
            let ctx = unsafe { Ctx::find(&request).as_ref() };
            let value = value(ctx);
            // SAFETY: the value nginx called the handler with.
            if unsafe { request.set_variable(v, &value) } { NGX_OK as ngx_int_t } else { NGX_ERROR as ngx_int_t }
        },
    )
}

fn flag(set: bool) -> Vec<u8> {
    if set { b"1".to_vec() } else { b"0".to_vec() }
}

/// `$modsecurity_intervention`
unsafe extern "C" fn intervention(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    _: usize,
) -> ngx_int_t {
    // SAFETY: called by nginx.
    unsafe { get(r, v, "$modsecurity_intervention", |ctx| flag(ctx.is_some_and(|ctx| ctx.disrupted))) }
}

/// `$modsecurity_deny`
unsafe extern "C" fn deny(r: *mut ngx_http_request_t, v: *mut ngx_http_variable_value_t, _: usize) -> ngx_int_t {
    // SAFETY: called by nginx.
    unsafe { get(r, v, "$modsecurity_deny", |ctx| flag(ctx.is_some_and(|ctx| ctx.denied))) }
}

/// `$modsecurity_triggered_rules`
unsafe extern "C" fn triggered_rules(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    _: usize,
) -> ngx_int_t {
    // SAFETY: called by nginx.
    unsafe { get(r, v, "$modsecurity_triggered_rules", |ctx| ctx.map_or_else(|| b"-".to_vec(), rule_ids)) }
}

/// The ids of the rules whose messages the transaction kept, each once, in
/// the order of their first message, separated by commas; `-` for none.
///
/// The messages are those of the rules that matched and are logged (to the
/// server log or the audit log): a rule with `nolog,noauditlog` (CRS's
/// initialisation and paranoia level rules) has none. A rule with
/// `multiMatch` has one per match, hence the deduplication.
fn rule_ids(ctx: &Ctx) -> Vec<u8> {
    let mut seen = HashSet::new();
    let mut ids = String::new();
    let messages = ctx.modsec_transaction.rule_messages();
    for id in messages.iter().filter_map(|m| m.rule_id()).filter(|&id| seen.insert(id)) {
        if !ids.is_empty() {
            ids.push(',');
        }
        let _ = write!(ids, "{id}");
    }
    if ids.is_empty() { b"-".to_vec() } else { ids.into_bytes() }
}
