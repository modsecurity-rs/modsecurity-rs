//! The nginx variables of the module: what ModSecurity did with the request,
//! for `log_format` and everything else that takes variables.
//!
//! | variable | value |
//! |---|---|
//! | `$modsecurity_intervention` | `1` when ModSecurity interrupted the request with a disruptive action (`deny`, `drop`, `redirect`, a `block` that is one of those, a body limit that rejects), else `0` |
//! | `$modsecurity_deny` | as `$modsecurity_intervention`, without a `redirect` that was sent |
//! | `$modsecurity_triggered_rules` | the ids of the rules that matched and were logged, in the order they first matched, separated by commas; `-` when there are none |
//! | `$modsecurity_triggered_tags` | the tags of those rules (macros expanded), each once, in the order they first come, separated by commas; `-` when there are none |
//! | `$modsecurity_tx_<key>` | the value of `TX:<key>` (keys ignore case); not found (`-` in a log) when it is not set |
//! | `$modsecurity_time` | the time ModSecurity spent on the request, in seconds with six decimals; not found for a request it does not inspect |
//! | `$modsecurity_challenge_provider`, `$modsecurity_challenge_site_key` | the challenge provider of the location and its site key (`modsecurity_challenge_provider`); empty without one |
//!
//! A request ModSecurity does not inspect (`modsecurity off`, a
//! subrequest) has `0`, `0`, `-` and `-`, no `TX` and no time. The values are what ModSecurity did so
//! far: evaluated before the end of the request (in `add_header`, say), they
//! do not have what comes later.

use core::hash::Hash;
use std::collections::HashSet;

use nginx_sys::{
    NGX_ERROR, NGX_HTTP_VAR_NOCACHEABLE, NGX_HTTP_VAR_PREFIX, NGX_OK, ngx_conf_t, ngx_http_add_variable,
    ngx_http_request_t, ngx_http_variable_value_t, ngx_int_t, ngx_str_t, ngx_uint_t,
};

use crate::context::{Ctx, Ended, loc_conf};
use crate::nginx::{Request, catch_panic};

/// A variable of the module, but `$modsecurity_tx_<key>`.
#[derive(Clone, Copy)]
enum Variable {
    Intervention,
    Deny,
    TriggeredRules,
    TriggeredTags,
    Time,
    ChallengeProvider,
    ChallengeSiteKey,
}

/// The variables by name. nginx gives the handler the place of a variable
/// in this table (the `data` of the variable).
const VARIABLES: [(&str, Variable); 7] = [
    ("modsecurity_intervention", Variable::Intervention),
    ("modsecurity_deny", Variable::Deny),
    ("modsecurity_triggered_rules", Variable::TriggeredRules),
    ("modsecurity_triggered_tags", Variable::TriggeredTags),
    ("modsecurity_time", Variable::Time),
    ("modsecurity_challenge_provider", Variable::ChallengeProvider),
    ("modsecurity_challenge_site_key", Variable::ChallengeSiteKey),
];

/// The prefix of `$modsecurity_tx_<key>`.
const TX_PREFIX: &str = "modsecurity_tx_";

/// A variable handler, as nginx calls it.
type Handler = unsafe extern "C" fn(*mut ngx_http_request_t, *mut ngx_http_variable_value_t, usize) -> ngx_int_t;

/// Adds the variables to nginx's (the module's `preconfiguration`).
///
/// # Safety
/// `cf` must be the http configuration.
pub unsafe fn add_variables(cf: *mut ngx_conf_t) -> ngx_int_t {
    let named = VARIABLES.iter().enumerate().map(|(index, (name, _))| (*name, variable as Handler, index, 0));
    for (name, handler, data, flags) in named.chain([(TX_PREFIX, tx as Handler, 0, NGX_HTTP_VAR_PREFIX)]) {
        let mut name = ngx_str_t { len: name.len(), data: name.as_ptr() as *mut u8 };
        // Not cacheable: the values change while the request goes on.
        let flags = (NGX_HTTP_VAR_NOCACHEABLE | flags) as ngx_uint_t;
        // SAFETY: per the contract. nginx copies the name; it only reads it.
        let v = unsafe { ngx_http_add_variable(cf, &mut name, flags) };
        if v.is_null() {
            return NGX_ERROR as ngx_int_t;
        }
        // SAFETY: the variable nginx just made.
        unsafe {
            (*v).get_handler = Some(handler);
            (*v).data = data;
        }
    }
    NGX_OK as ngx_int_t
}

/// Gives nginx the value of the variable `name` that `value` computes
/// for the request; `None` is a variable that is not found (`-` in a log).
///
/// # Safety
/// Called by nginx, from a variable handler, with its arguments.
unsafe fn give(
    r: *mut ngx_http_request_t,
    v: *mut ngx_http_variable_value_t,
    name: &str,
    value: impl FnOnce(&mut Request<'_>) -> Option<Vec<u8>>,
) -> ngx_int_t {
    // SAFETY: nginx calls a variable handler with a valid request.
    let Some(mut request) = (unsafe { Request::new(r) }) else {
        return NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        &mut request,
        &format!("${name}"),
        |_| NGX_ERROR as ngx_int_t,
        |request| {
            let value = value(request);
            // SAFETY: the value nginx called the handler with.
            if unsafe { request.set_variable(v, value.as_deref()) } {
                NGX_OK as ngx_int_t
            } else {
                NGX_ERROR as ngx_int_t
            }
        },
    )
}

/// The handler of the variables of [`VARIABLES`].
unsafe extern "C" fn variable(r: *mut ngx_http_request_t, v: *mut ngx_http_variable_value_t, data: usize) -> ngx_int_t {
    let Some(&(name, variable)) = VARIABLES.get(data) else {
        return NGX_ERROR as ngx_int_t;
    };
    // SAFETY: called by nginx.
    unsafe { give(r, v, name, |request| variable.value(request)) }
}

impl Variable {
    /// The value for `request`; `None` when the variable has none.
    fn value(self, request: &mut Request<'_>) -> Option<Vec<u8>> {
        // The provider of the location; its variables are empty without
        // one, not "not found".
        let provider = loc_conf(request).and_then(|conf| conf.challenge.as_deref());
        // What ModSecurity did with the request: nothing when it does not
        // inspect it. Whoever had nginx evaluate the variable holds no
        // reference to the context (`Ctx::of`).
        let ctx = Ctx::of(request).map(|(ctx, _)| &*ctx);
        let flag = |set: bool| if set { b"1".to_vec() } else { b"0".to_vec() };
        Some(match self {
            Variable::Intervention => flag(ctx.is_some_and(|ctx| ctx.ended.is_some())),
            Variable::Deny => flag(ctx.is_some_and(|ctx| ctx.ended == Some(Ended::Denied))),
            Variable::TriggeredRules => ctx.map_or_else(|| b"-".to_vec(), rule_ids),
            Variable::TriggeredTags => ctx.map_or_else(|| b"-".to_vec(), rule_tags),
            // As `$request_time` is written, with microseconds (the rules
            // of a request take a tenth of a millisecond).
            Variable::Time => {
                let spent = ctx?.spent;
                format!("{}.{:06}", spent.as_secs(), spent.subsec_micros()).into_bytes()
            }
            Variable::ChallengeProvider => provider.map_or_else(Vec::new, |p| p.provider.name().as_bytes().to_vec()),
            Variable::ChallengeSiteKey => provider.map_or_else(Vec::new, |p| p.site_key.clone()),
        })
    }
}

/// `$modsecurity_tx_<key>`: nginx gives a prefix variable's handler the
/// name it was asked for, as an `ngx_str_t *` in `data`.
unsafe extern "C" fn tx(r: *mut ngx_http_request_t, v: *mut ngx_http_variable_value_t, data: usize) -> ngx_int_t {
    // SAFETY: nginx calls the handler of a prefix variable with the name of
    // the variable, which lives at least as long as the call.
    let name = unsafe { (data as *const ngx_str_t).as_ref() };
    let name: &[u8] = match name {
        // SAFETY: an nginx string: `len` bytes at `data`.
        Some(name) if !name.data.is_null() => unsafe { core::slice::from_raw_parts(name.data, name.len) },
        _ => &[],
    };
    let key = name.get(TX_PREFIX.len()..).unwrap_or_default();
    // SAFETY: called by nginx.
    unsafe {
        give(r, v, TX_PREFIX, |request| {
            Ctx::of(request).and_then(|(ctx, _)| ctx.transaction.tx_var(key)).map(<[u8]>::to_vec)
        })
    }
}

/// The ids of the rules whose messages the transaction kept, each once, in
/// the order of their first message, separated by commas; `-` for none.
///
/// The messages are those of the rules that matched and are logged (to the
/// server log or the audit log): a rule with `nolog,noauditlog` (CRS's
/// initialisation and paranoia level rules) has none. A rule with
/// `multiMatch` has one per match, hence the deduplication.
fn rule_ids(ctx: &Ctx) -> Vec<u8> {
    let messages = ctx.transaction.rule_messages();
    each_once(messages.iter().filter_map(|m| m.rule_id()), |out, id| out.extend_from_slice(id.to_string().as_bytes()))
}

/// The tags of the rules of [`rule_ids`], as their messages have them
/// (macros expanded), each once, in the order they first come, separated by
/// commas; `-` for none. An empty tag is left out; a tag with a comma is
/// written as it is.
fn rule_tags(ctx: &Ctx) -> Vec<u8> {
    let messages = ctx.transaction.rule_messages();
    let tags = messages.iter().flat_map(|m| m.tags()).filter(|tag| !tag.is_empty());
    each_once(tags, |out, tag| out.extend_from_slice(tag))
}

/// `items`, each written once by `write`, in the order they first come,
/// separated by commas; `-` when there are none.
fn each_once<T: Eq + Hash>(items: impl Iterator<Item = T>, mut write: impl FnMut(&mut Vec<u8>, &T)) -> Vec<u8> {
    let mut seen = HashSet::new();
    let mut list = Vec::new();
    for item in items {
        if seen.contains(&item) {
            continue;
        }
        if !list.is_empty() {
            list.push(b',');
        }
        write(&mut list, &item);
        seen.insert(item);
    }
    if list.is_empty() { b"-".to_vec() } else { list }
}
