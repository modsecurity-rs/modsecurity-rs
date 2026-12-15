//! Applying an intervention of ModSecurity to the request.

use nginx_sys::{NGX_HTTP_INTERNAL_SERVER_ERROR, NGX_LOG_ERR, ngx_int_t, ngx_uint_t};

use crate::context::{Ctx, loc_conf};
use crate::nginx::Request;

/// What a pending intervention of ModSecurity asks of the request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Intervention {
    /// Nothing to do.
    None,
    /// End the request with this HTTP status.
    Status(ngx_int_t),
    /// A status or a redirection, too late: the response headers were
    /// already sent.
    HeadersSent,
}

impl Intervention {
    /// The status to end the request with, if any.
    pub fn status(self) -> Option<ngx_int_t> {
        match self {
            Intervention::Status(status) => Some(status),
            _ => None,
        }
    }
}

/// The pending intervention of the transaction, if any: recorded for the
/// variables and written to the error log, whether or not it can still be
/// applied (the log phase takes it only for that).
pub fn take_intervention(ctx: &mut Ctx, request: &Request<'_>) -> Option<modsecurity::Intervention> {
    let it = ctx.transaction.intervention()?;
    ctx.disrupted = true;
    ctx.denied |= it.url.is_none();

    // `modsecurity_use_error_log off` keeps the intervention out of the
    // nginx error log, and so does `nolog` in the rule that interrupted:
    // its intervention has no log text.
    if loc_conf(request).is_some_and(|conf| conf.use_error_log != 0) && !it.log.is_empty() {
        request.log().error(NGX_LOG_ERR as ngx_uint_t, it.log.as_bytes());
    }
    Some(it)
}

/// Applies a pending intervention to the request
/// (`ngx_http_modsecurity_process_intervention`).
///
/// With `early_log`, the transaction is logged right away when the
/// intervention has a status other than 200 and no redirection: nginx may
/// not reach the log phase for it.
pub fn process_intervention(ctx: &mut Ctx, request: &Request<'_>, early_log: bool) -> Intervention {
    ctx.redirect = false;
    let Some(it) = take_intervention(ctx, request) else {
        return Intervention::None;
    };
    let Some(conf) = loc_conf(request) else {
        return Intervention::Status(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
    };

    // The C connector reads the url as a C string: up to its first NUL.
    let url = it.url.as_deref().map(modsecurity_compat::chars::c_str);
    let status = it.status;

    if let Some(url) = url {
        // nginx writes the `Location` as it is given: a line end in it
        // would be the end of the header, and what follows a header of the
        // client's making (`redirect:/login?next=%{ARGS.next}`).
        if url.iter().any(|&b| b == b'\r' || b == b'\n') {
            if conf.use_error_log != 0 {
                let message = b"ModSecurity: the redirect URL contains CR or LF, not redirecting";
                request.log().error(NGX_LOG_ERR as ngx_uint_t, message);
            }
            return match request.header_sent() {
                true => Intervention::HeadersSent,
                false => Intervention::Status(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t),
            };
        }
        if request.header_sent() {
            return Intervention::HeadersSent;
        }
        let Some(_location) = request.set_location(url) else {
            return Intervention::Status(NGX_HTTP_INTERNAL_SERVER_ERROR as ngx_int_t);
        };
        #[cfg(feature = "sanity-checks")]
        crate::header_filter::store_header(ctx, _location.0, _location.1);
        ctx.redirect = true;
        return Intervention::Status(status as ngx_int_t);
    }

    if status != 200 {
        // Records the status for the audit log, which would otherwise lack
        // it when, for example, an `error_page` redirect follows. The rest of
        // that response, such as its headers, still does not reach it.
        ctx.transaction.update_status_code(status);

        if early_log {
            ctx.transaction.process_logging();
            ctx.logged = true;
        }

        if request.header_sent() {
            return Intervention::HeadersSent;
        }
        return Intervention::Status(status as ngx_int_t);
    }
    Intervention::None
}
