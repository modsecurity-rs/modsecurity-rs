//! The body filter, which feeds the response body to ModSecurity.

use nginx_sys::{
    NGX_HTTP_INTERNAL_SERVER_ERROR, ngx_chain_t, ngx_http_output_body_filter_pt, ngx_http_request_t,
    ngx_http_top_body_filter, ngx_int_t,
};

use crate::context::{Ctx, finalize_from_filter};
use crate::intervention::{Intervention, process_intervention};
use crate::nginx::{Buffers, Request, catch_panic};

static mut NGX_HTTP_NEXT_BODY_FILTER: ngx_http_output_body_filter_pt = None;

/// Puts this module's body filter at the top of nginx's chain.
///
/// # Safety
/// Called once from postconfiguration.
pub unsafe fn ngx_http_modsecurity_body_filter_init() -> ngx_int_t {
    // SAFETY: nginx configures filters single-threaded.
    unsafe {
        NGX_HTTP_NEXT_BODY_FILTER = ngx_http_top_body_filter;
        ngx_http_top_body_filter = Some(ngx_http_modsecurity_body_filter);
    }
    nginx_sys::NGX_OK as ngx_int_t
}

/// What the filter does with the chain once ModSecurity has seen it.
enum Outcome {
    /// Pass it to the next filter.
    Pass,
    /// Return this to nginx.
    Return(ngx_int_t),
    /// End the request with this status.
    Finalize(ngx_int_t),
    /// End the request without a response: its head is out already, so
    /// nginx closes the connection and the client sees a body cut short.
    Abort,
}

/// Sanity checks (`MODSECURITY_SANITY_CHECKS`): the number of response
/// headers that were not inspected by ModSecurity.
#[cfg(feature = "sanity-checks")]
fn headers_not_inspected(request: &Request<'_>, ctx: &Ctx) -> usize {
    let mut worth_to_fail = 0;
    request.for_each_header_out(|name, value| {
        let found = ctx.sanity_headers_out.iter().any(|h| name == h.name.as_slice() && value == h.value.as_slice());
        if !found {
            worth_to_fail += 1;
        }
    });
    worth_to_fail
}

/// Gives the buffers of the response body to ModSecurity, and runs its
/// response body phase after the last one.
fn inspect_body(request: &Request<'_>, ctx: &mut Ctx, buffers: Buffers<'_>) -> Outcome {
    #[cfg(feature = "sanity-checks")]
    if headers_not_inspected(request, ctx) > 0 {
        return Outcome::Finalize(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
    }

    for buffer in buffers {
        ctx.modsec_transaction.append_response_body(buffer.data);
        // An intervention while the body goes out (the body limit) ends the
        // request; once the headers are sent, nginx closes the connection,
        // as for one after the last buffer below.
        match process_intervention(ctx, request, false) {
            Intervention::Status(status) => return Outcome::Finalize(status),
            Intervention::HeadersSent => return Outcome::Abort,
            Intervention::None => {}
        }

        // Only `last_buf` ends the body: `last_in_chain` ends the output of
        // a subrequest, which this filter passes on untouched.
        if buffer.last {
            ctx.modsec_transaction.process_response_body();
            ctx.response_body_processed = true;

            // The body is passed on as nginx produced it: it is not replaced
            // with ModSecurity's copy (nor its length adjusted, as
            // `xslt_body_filter()` would do).
            match process_intervention(ctx, request, false) {
                Intervention::Status(status) => return Outcome::Return(status),
                Intervention::HeadersSent => return Outcome::Abort,
                Intervention::None => {}
            }
            // A filter before this one may put buffers after the last one
            // of the response (`sub_filter`, gzip): the transaction has
            // its whole body.
            break;
        }
    }
    Outcome::Pass
}

/// The body filter.
///
/// # Safety
/// Called by nginx with a valid request and output chain.
pub unsafe extern "C" fn ngx_http_modsecurity_body_filter(
    r: *mut ngx_http_request_t,
    input: *mut ngx_chain_t,
) -> ngx_int_t {
    // SAFETY: nginx calls the filter with a valid request.
    let Some(request) = (unsafe { Request::new(r) }) else {
        return nginx_sys::NGX_ERROR as ngx_int_t;
    };
    catch_panic(
        request.log(),
        "the body filter",
        || finalize_from_filter(&request, NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t),
        // SAFETY: the chain nginx called the filter with.
        || unsafe { body_filter(&request, input) },
    )
}

/// # Safety
/// `input` must be null or the chain the filter was called with.
unsafe fn body_filter(request: &Request<'_>, input: *mut ngx_chain_t) -> ngx_int_t {
    let next = || {
        // SAFETY: the next filter was saved at init, and is given what
        // this filter was called with.
        unsafe {
            match NGX_HTTP_NEXT_BODY_FILTER {
                Some(f) => f(request.as_ptr(), input),
                None => nginx_sys::NGX_OK as ngx_int_t,
            }
        }
    };
    // The output of a subrequest (an SSI include, `add_after_body`) passes
    // untouched: the transaction is the main request's.
    if input.is_null() || request.is_subrequest() {
        return next();
    }
    // SAFETY: the context lives until the request pool is destroyed, and
    // nothing else uses it while this filter inspects the body.
    let ctx = match unsafe { Ctx::find(request).as_mut() } {
        Some(ctx) if !ctx.intervention_triggered && !ctx.response_body_processed => ctx,
        _ => return next(),
    };

    // SAFETY: nginx's chain, unchanged until it is passed on below.
    let buffers = unsafe { Buffers::new(input) };
    match inspect_body(request, ctx, buffers) {
        Outcome::Pass => next(),
        Outcome::Return(rc) => rc,
        Outcome::Finalize(rc) => finalize_from_filter(request, rc),
        // What `ngx_http_filter_finalize_request` comes to once the head
        // is sent, without its attempt at an error page (an "header
        // already sent" alert in the error log for every such request).
        Outcome::Abort => nginx_sys::NGX_ERROR as ngx_int_t,
    }
}
