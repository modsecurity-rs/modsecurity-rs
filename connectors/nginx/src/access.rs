//! The access phase handler, which feeds the connection, the request line,
//! the request headers and the request body to ModSecurity, and the
//! precontent phase handler that does it when the access phase ended
//! before the first could run.

use core::ops::ControlFlow;

use nginx_sys::{
    NGX_AGAIN, NGX_DECLINED, NGX_DONE, NGX_ERROR, NGX_HTTP_FORBIDDEN, NGX_HTTP_INTERNAL_SERVER_ERROR,
    NGX_HTTP_SPECIAL_RESPONSE, NGX_LOG_ERR, ngx_http_request_t, ngx_int_t, ngx_uint_t,
};

use crate::context::{Ctx, RequestBody, loc_conf};
use crate::intervention::process_intervention;
use crate::nginx::{Request, catch_panic};

/// Post handler of `ngx_http_read_client_request_body`; resumes the phases
/// once the body is read (`ngx_http_modsecurity_request_read`).
///
/// # Safety
/// Called by nginx with a valid request.
pub unsafe extern "C" fn ngx_http_modsecurity_request_read(r: *mut ngx_http_request_t) {
    // SAFETY: nginx calls the handler with a valid request.
    let Some(request) = (unsafe { Request::new(r) }) else {
        return;
    };
    catch_panic(
        request.log(),
        "the request body handler",
        // SAFETY: the last thing done with the request.
        || unsafe { request.finalize(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t) },
        || request_read(&request),
    );
}

fn request_read(request: &Request<'_>) {
    let ctx = Ctx::find(request);

    // SAFETY: the context lives until the request pool is destroyed. No
    // reference to it is held here: the access handler may be the caller
    // (when the body was already read), and it is the next one to run.
    unsafe {
        if !ctx.is_null() && (*ctx).body == RequestBody::Reading {
            (*ctx).body = RequestBody::Read;
            request.run_phases_on_write();
            // The last thing done with the request.
            request.run_phases();
        }
    }
}

/// Applies a pending intervention ([`process_intervention`]): the status
/// it ends the access phase with, if any, which the context then records.
fn intervene(ctx: &mut Ctx, request: &Request<'_>, early_log: bool) -> Option<ngx_int_t> {
    let intervention = process_intervention(ctx, request, early_log);
    ctx.triggered(intervention)
}

/// Connection, URI and request header processing (done once, when the
/// context is created). Returns `Some(status)` when the handler must
/// return immediately.
fn process_request_line_and_headers(request: &Request<'_>, ctx: &mut Ctx) -> Option<ngx_int_t> {
    let client_port = request.client_port();
    let server_port = request.server_port();
    let client_addr = String::from_utf8_lossy(request.client_addr());

    if let Some(hostname) = request.host_name() {
        ctx.transaction.set_request_host_name(&String::from_utf8_lossy(hostname));
    }

    let Some(server_addr) = request.server_addr() else {
        return Some(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
    };

    ctx.transaction.process_connection(&client_addr, client_port, &String::from_utf8_lossy(&server_addr), server_port);
    if let Some(status) = intervene(ctx, request, true) {
        return Some(status);
    }

    let uri = request.unparsed_uri();
    if uri.is_empty() {
        return Some(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
    }
    ctx.transaction.process_uri(uri, request.method_name(), request.http_version());
    if let Some(status) = intervene(ctx, request, true) {
        return Some(status);
    }

    // The rules see the `:authority` of HTTP/3 as the `Host` header it
    // stands for, as nginx shows the one of HTTP/2. (Without it, a rule on
    // a missing `Host` matched every HTTP/3 request, and `SERVER_NAME` was
    // empty.)
    if let Some(authority) = request.http3_authority_without_host() {
        ctx.transaction.add_request_header(b"Host", authority);
    }
    request.for_each_header_in(|name, value| ctx.transaction.add_request_header(name, value));

    ctx.transaction.process_request_headers();
    // Also while nginx serves an `error_page`: the page of an error nginx
    // answered with before this handler ran (a `return`, a location with
    // `modsecurity off`) is a request to its location like any other. The
    // page of an intervention does not come here again: its transaction
    // has `intervention_triggered`.
    intervene(ctx, request, true)
}

/// What the access handler does next for a request.
enum Next {
    Return(ngx_int_t),
    /// Ask nginx for the request body.
    ReadBody,
    /// Give ModSecurity the body nginx has read.
    InspectBody,
}

fn next_step(ctx: &Ctx) -> Next {
    match ctx.body {
        RequestBody::Unreadable => Next::Return(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t),
        RequestBody::Inspected => Next::Return(NGX_DECLINED as ngx_int_t),
        _ if ctx.intervention_triggered => Next::Return(NGX_DECLINED as ngx_int_t),
        // While nginx reads the body, only the handler it calls at the end
        // of the body runs the phases again, and that handler says `Read`
        // first. Here with `Reading`, or after `Failed`, nginx has given
        // up on the body and sends the request somewhere else: to the
        // `error_page` of the error (400, 413), or, when the client left,
        // to the location of `post_action`. No more of the body will
        // come, and that location may pass what was read on to a backend:
        // the rules are given it, and what they say holds there too.
        // (Before, nothing was inspected and phase 2 did not run: with
        // `error_page 413 = @backend`, a chunked body over
        // `client_max_body_size` took a request past every rule of phase
        // 2.)
        RequestBody::Reading | RequestBody::Failed | RequestBody::Read => Next::InspectBody,
        RequestBody::NotRequested => Next::ReadBody,
    }
}

/// Gives the request body to ModSecurity and runs its request body phase.
fn inspect_body(request: &Request<'_>, ctx: &mut Ctx) -> ngx_int_t {
    request.run_phases_on_write();

    // TODO: ModSecurity gets the body only once nginx has read all of it;
    // it could be given each part as it arrives.
    if ctx.transaction.request_body_is_inspected() {
        let given = request.for_each_body_piece(|piece| {
            // `false`: ModSecurity keeps no more of the body
            // (`SecRequestBodyLimitAction ProcessPartial`).
            if !ctx.transaction.append_request_body(piece) {
                return ControlFlow::Break(None);
            }
            // ModSecurity may inspect this piece as it arrives and ask for
            // an intervention (the body limit). It is recorded, so that the
            // `error_page` request that may follow is not given the body
            // again and its response is not inspected.
            match intervene(ctx, request, false) {
                Some(status) => ControlFlow::Break(Some(status)),
                None => ControlFlow::Continue(()),
            }
        });
        match given {
            Ok(ControlFlow::Break(Some(status))) => return status,
            Ok(_) => {}
            Err(error) => {
                // A body the rules have not seen all of is not passed on:
                // not now, and not by the `error_page` of this 500 either.
                let message = format!("ModSecurity: the request body nginx saved to a file cannot be read: {error}");
                request.log().error(NGX_LOG_ERR as ngx_uint_t, message.as_bytes());
                ctx.body = RequestBody::Unreadable;
                return NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t;
            }
        }
    }

    ctx.transaction.process_request_body();
    ctx.body = RequestBody::Inspected;

    intervene(ctx, request, false).unwrap_or(NGX_DECLINED as ngx_int_t)
}

/// The access phase handler.
///
/// # Safety
/// Called by nginx (access phase) with a valid request.
pub unsafe extern "C" fn ngx_http_modsecurity_access_handler(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the handler with a valid request.
    let Some(request) = (unsafe { Request::new(r) }) else {
        return NGX_DECLINED as ngx_int_t;
    };
    catch_panic(
        request.log(),
        "the access handler",
        || NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t,
        || access_handler(&request),
    )
}

fn access_handler(request: &Request<'_>) -> ngx_int_t {
    let rc = request_phases(request, false);
    // With `satisfy any` the access phase takes a 401 or 403 as the vote of
    // one handler, and serves the request when another (`allow`,
    // `auth_basic`, `auth_request`) admits the client: the intervention
    // would be logged and not applied. The request is ended here instead.
    if rc >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t && request.satisfies_any() {
        // SAFETY: the last thing done with the request: `NGX_DONE` tells
        // nginx it has nothing more to do with it.
        unsafe { request.finalize(rc) };
        return NGX_DONE as ngx_int_t;
    }
    rc
}

/// The precontent phase handler.
///
/// With `satisfy any`, the access phase ends at the first handler that
/// admits the client. When that is a handler nginx runs before this
/// module's (one of a module loaded after it), the request phases did not
/// run: they run here, before the content handler.
///
/// # Safety
/// Called by nginx (precontent phase) with a valid request.
pub unsafe extern "C" fn ngx_http_modsecurity_precontent_handler(r: *mut ngx_http_request_t) -> ngx_int_t {
    // SAFETY: nginx calls the handler with a valid request.
    let Some(request) = (unsafe { Request::new(r) }) else {
        return NGX_DECLINED as ngx_int_t;
    };
    catch_panic(
        request.log(),
        "the precontent handler",
        || NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t,
        || {
            // A subrequest has no access phase, and no transaction. A
            // request whose phases the access handler ran, or runs (it
            // made the context), is not this handler's; one that came
            // with its transaction to a location with other rules is,
            // when the access handler did not run here.
            // SAFETY: the context lives until the request pool is destroyed.
            let by_access_handler = unsafe { Ctx::find(&request).as_ref() }
                .is_some_and(|ctx| !ctx.access_fallback && !ctx.has_other_rules(&request));
            if request.is_subrequest() || by_access_handler {
                return NGX_DECLINED as ngx_int_t;
            }
            request_phases(&request, true)
        },
    )
}

/// Runs the request phases of ModSecurity as far as nginx has the request:
/// what a phase handler returns. `fallback` says the caller is the
/// precontent handler.
fn request_phases(request: &Request<'_>, fallback: bool) -> ngx_int_t {
    if loc_conf(request).is_none_or(|conf| conf.enable != 1) {
        return NGX_DECLINED as ngx_int_t;
    }

    let mut ctx = Ctx::find(request);
    // An internal redirect (`try_files`, `error_page`, `X-Accel-Redirect`,
    // a named location) took the request to a location with rules of its
    // own: the request is inspected again, with those. (It was not: the
    // rules of the location that serves a request did not apply to one
    // that came to it from a location with other rules.) The rules both
    // locations inherit run in each transaction, and each is logged.
    // SAFETY: the context lives until the request pool is destroyed, and
    // only this handler has it now.
    let again = unsafe { ctx.as_mut() }.filter(|ctx| ctx.has_other_rules(request));
    let new = match again {
        Some(ctx) => {
            if !ctx.start_again(request) {
                return NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t;
            }
            Some(ctx)
        }
        None if ctx.is_null() => {
            ctx = Ctx::create(request);
            // SAFETY: the context just made, which only this handler has.
            let Some(new) = (unsafe { ctx.as_mut() }) else {
                return NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t;
            };
            Some(new)
        }
        None => None,
    };
    if let Some(new) = new {
        new.access_fallback = fallback;
        if let Some(rc) = process_request_line_and_headers(request, new) {
            return rc;
        }
    }

    // `post_action` sends the request again, after its response, to a
    // location of its own (to count it, to log it). A request ModSecurity
    // disrupted does not go there: that location's backend would get the
    // headers and the body the rules refused. nginx writes nothing for
    // the status (the response is over).
    // SAFETY: the context lives until the request pool is destroyed.
    if request.post_action() && unsafe { (*ctx).disrupted } {
        return NGX_HTTP_FORBIDDEN as ngx_int_t;
    }

    // SAFETY: the context lives until the request pool is destroyed. Each
    // reference to it below ends before nginx is asked for the body: that
    // can call `ngx_http_modsecurity_request_read`, which reads the context.
    match next_step(unsafe { &*ctx }) {
        Next::Return(rc) => return rc,
        // A body nginx refused before this handler ran is not read by the
        // length nginx did not accept: phase 2 runs without it.
        Next::ReadBody if request.drop_refused_body() => {}
        Next::ReadBody => {
            // SAFETY: the access phase; only `rc` and the context, which
            // the pool keeps, are used after the call.
            let rc = unsafe { request.read_body(Some(ngx_http_modsecurity_request_read)) };
            if rc == NGX_ERROR as ngx_int_t || rc >= NGX_HTTP_SPECIAL_RESPONSE as ngx_int_t {
                // SAFETY: as above; nginx is done with the call.
                unsafe { (*ctx).body = RequestBody::Failed };
                return rc;
            }
            // The reference to the request that the read took is given
            // back here, as `ngx_http_finalize_request(r, NGX_DONE)` does
            // for a content handler, and not once the body is read: nginx
            // does not call the handler when it refuses the body while it
            // reads it (a chunked or HTTP/2 body over
            // `client_max_body_size`, an invalid chunk), and a request that
            // ends with a reference nobody gives back is never freed, nor
            // its connection.
            // SAFETY: the reference of the read above, which nginx still
            // holds for these results.
            unsafe { request.release_body_reference() };
            if rc == NGX_AGAIN as ngx_int_t {
                // SAFETY: as above; nginx is done with the call.
                unsafe { (*ctx).body = RequestBody::Reading };
                return NGX_DONE as ngx_int_t;
            }
            // nginx has the whole body.
        }
        Next::InspectBody => {}
    }

    // SAFETY: as above.
    inspect_body(request, unsafe { &mut *ctx })
}
