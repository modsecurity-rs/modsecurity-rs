//! A tower middleware that inspects the requests and responses of an HTTP
//! service (the `tower` feature).
//!
//! [`ModSecurityLayer`] wraps a service of the Rust HTTP ecosystem (hyper,
//! axum, tonic, ...) and runs a [`Transaction`](crate::Transaction) around
//! each request, in the order the nginx connector does: the connection and
//! the request head (phases 0 and 1), the request body (phase 2), the inner
//! service, the response head (phase 3), the response body (phase 4) and
//! the logging (phase 5). When the rules intervene, the middleware answers with
//! [`Intervention::to_response`](crate::Intervention::to_response)
//! instead of calling the inner service (or instead of its response).
//!
//! ```no_run
//! use std::sync::Arc;
//! use modsecurity::middleware::ModSecurityLayer;
//! use modsecurity::{ModSecurity, RulesBuilder};
//!
//! let mut rules = RulesBuilder::new();
//! rules.load_from_uri("modsecurity.conf").expect("valid rules");
//! let layer = ModSecurityLayer::new(Arc::new(ModSecurity::new()), Arc::new(rules.build()));
//! // e.g. axum: Router::new().route(...).layer(layer)
//! ```
//!
//! `examples/axum` in the repository is a complete server.
//!
//! Bodies: the middleware reads a body frame by frame and gives each piece
//! to the transaction, up to the end of the body or until the body goes
//! past its limit (`SecRequestBodyLimit`, `SecResponseBodyLimit`): the
//! rules see no more of it then. A limit that rejects interrupts the
//! exchange there; otherwise the rules of the phase run, and the body goes
//! on as an [`InspectedBody`]: the frames read, then the rest, read as it
//! is polled. So the middleware holds at most the part of a body the rules
//! inspect (the whole body when no limit is set). The inner service gets
//! the request body as an `InspectedBody` of the request's body type (axum
//! routers accept any body). A request body that cannot be read before
//! phase 2 is answered with 400, a response body with 502; an error after
//! that reaches the reader of the body. The response body is inspected
//! only when `SecResponseBodyAccess` is `On` and the rule engine is not
//! off; otherwise it streams through.
//!
//! The middleware's error type is the inner service's: it adds no errors
//! of its own (axum requires infallible services).
//!
//! The addresses of the connection come from a [`Connection`] request
//! extension, which the server inserts.

use std::collections::VecDeque;
use std::future::Future;
use std::net::{Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use bytes::{Buf, Bytes};
use http::{Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Either, Full};
use tower_layer::Layer;
use tower_service::Service;

use crate::inspection::{self, Blocked, Inspection};
use crate::instance::ModSecurity;
use crate::rules_set::Rules;

/// The response body: the middleware's own responses, or the inner
/// service's body.
pub type ResponseBody<B> = Either<Full<Bytes>, InspectedBody<B>>;

/// A body passed on after inspection: the frames the middleware read, then
/// the rest of the body, which is read only as it is polled.
pub struct InspectedBody<B> {
    pub(crate) read: VecDeque<Frame<Bytes>>,
    /// The rest of the body; `None` once it ended.
    rest: Option<Pin<Box<B>>>,
}

impl<B> InspectedBody<B> {
    /// The body of the frames `read`, then of `rest`.
    fn new(read: VecDeque<Frame<Bytes>>, rest: Option<Pin<Box<B>>>) -> Self {
        InspectedBody { read, rest }
    }
}

impl<B: Body> Body for InspectedBody<B> {
    type Data = Bytes;
    type Error = B::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, B::Error>>> {
        let this = self.get_mut();
        if let Some(frame) = this.read.pop_front() {
            return Poll::Ready(Some(Ok(frame)));
        }
        let Some(rest) = this.rest.as_mut() else {
            return Poll::Ready(None);
        };
        match ready!(rest.as_mut().poll_frame(cx)) {
            Some(frame) => Poll::Ready(Some(frame.map(|f| f.map_data(|mut d| d.copy_to_bytes(d.remaining()))))),
            None => {
                this.rest = None;
                Poll::Ready(None)
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.read.is_empty() && self.rest.as_ref().is_none_or(|rest| rest.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        let read: u64 = self.read.iter().filter_map(Frame::data_ref).map(|d| d.len() as u64).sum();
        let rest = self.rest.as_ref().map_or_else(|| SizeHint::with_exact(0), |rest| rest.size_hint());
        let mut hint = SizeHint::new();
        if let Some(upper) = rest.upper() {
            hint.set_upper(upper.saturating_add(read));
        }
        hint.set_lower(rest.lower().saturating_add(read));
        hint
    }
}

/// The client and server addresses of a request, given to the middleware
/// as a request extension. Without it, the connection phase sees both
/// addresses as `0.0.0.0` port 0.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Connection {
    pub client: SocketAddr,
    pub server: SocketAddr,
}

/// The middleware's [`Layer`]: wraps services in [`ModSecurityService`].
#[derive(Clone)]
pub struct ModSecurityLayer {
    engine: Arc<ModSecurity>,
    rules: Arc<Rules>,
}

impl ModSecurityLayer {
    /// A layer that inspects with `rules`, on behalf of `engine`.
    pub fn new(engine: Arc<ModSecurity>, rules: Arc<Rules>) -> Self {
        ModSecurityLayer { engine, rules }
    }
}

impl<S> Layer<S> for ModSecurityLayer {
    type Service = ModSecurityService<S>;

    fn layer(&self, inner: S) -> Self::Service {
        ModSecurityService { inner, engine: self.engine.clone(), rules: self.rules.clone() }
    }
}

/// A service that runs a transaction around each request of `S`.
#[derive(Clone)]
pub struct ModSecurityService<S> {
    inner: S,
    engine: Arc<ModSecurity>,
    rules: Arc<Rules>,
}

impl<S, ReqBody, ResBody> Service<Request<ReqBody>> for ModSecurityService<S>
where
    S: Service<Request<InspectedBody<ReqBody>>, Response = Response<ResBody>> + Clone + Send + 'static,
    S::Future: Send,
    S::Error: Send + 'static,
    ReqBody: Body + Send + 'static,
    ReqBody::Data: Send,
    ResBody: Body + Send + 'static,
    ResBody::Data: Send,
{
    type Response = Response<ResponseBody<ResBody>>;
    type Error = S::Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, S::Error>> + Send>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), S::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: Request<ReqBody>) -> Self::Future {
        // The service that was polled ready handles this request; the clone
        // waits for the next one.
        let clone = self.inner.clone();
        let inner = std::mem::replace(&mut self.inner, clone);
        let (engine, rules) = (self.engine.clone(), self.rules.clone());
        Box::pin(async move { inspect(&engine, &rules, inner, request).await })
    }
}

/// The response that ends the exchange when the rules interrupt it: the
/// intervention's (the logging phase runs as `blocked` is dropped).
fn intercepted<B>(blocked: Blocked<'_>) -> Response<ResponseBody<B>> {
    let response = blocked.intervention().to_response::<Full<Bytes>>();
    // A `Blocked` always has something to send: `inspection` lets an
    // intervention with status 200 and no redirect go on.
    response.unwrap_or_default().map(Either::Left)
}

/// An empty response with `status`.
fn empty<B>(status: StatusCode) -> Response<ResponseBody<B>> {
    let mut response = Response::new(Either::Left(Full::default()));
    *response.status_mut() = status;
    response
}

/// The stage of an exchange that takes a body.
trait BodyStage<'a>: Sized {
    fn write(self, piece: &[u8]) -> Result<Self, Blocked<'a>>;
    fn limit_reached(&self) -> bool;
}

impl<'a> BodyStage<'a> for inspection::RequestBody<'a> {
    fn write(self, piece: &[u8]) -> Result<Self, Blocked<'a>> {
        inspection::RequestBody::write(self, piece)
    }

    fn limit_reached(&self) -> bool {
        inspection::RequestBody::limit_reached(self)
    }
}

impl<'a> BodyStage<'a> for inspection::ResponseBody<'a> {
    fn write(self, piece: &[u8]) -> Result<Self, Blocked<'a>> {
        inspection::ResponseBody::write(self, piece)
    }

    fn limit_reached(&self) -> bool {
        inspection::ResponseBody::limit_reached(self)
    }
}

/// Why a body was not read to its end or its limit.
enum Unread<'a, St> {
    /// The rules interrupted the exchange (a limit that rejects).
    Blocked(Blocked<'a>),
    /// The body failed.
    Failed(St),
}

/// What was read of a body: the stage after it, the frames read, and the
/// rest of the body (`None` when it ended).
type Read<St, B> = (St, VecDeque<Frame<Bytes>>, Option<Pin<Box<B>>>);

/// Gives `body` to `stage` frame by frame, until its end or until it goes
/// past its limit.
async fn read_body<'a, St: BodyStage<'a>, B: Body>(
    mut stage: St,
    mut body: Pin<Box<B>>,
) -> Result<Read<St, B>, Unread<'a, St>> {
    let mut read = VecDeque::new();
    while !stage.limit_reached() {
        let Some(frame) = body.frame().await else {
            return Ok((stage, read, None));
        };
        let Ok(frame) = frame else {
            return Err(Unread::Failed(stage));
        };
        let frame = frame.map_data(|mut d| d.copy_to_bytes(d.remaining()));
        if let Some(data) = frame.data_ref() {
            stage = stage.write(data).map_err(Unread::Blocked)?;
        }
        read.push_back(frame);
    }
    Ok((stage, read, Some(body)))
}

async fn inspect<S, ReqBody, ResBody>(
    engine: &ModSecurity,
    rules: &Rules,
    mut inner: S,
    request: Request<ReqBody>,
) -> Result<Response<ResponseBody<ResBody>>, S::Error>
where
    S: Service<Request<InspectedBody<ReqBody>>, Response = Response<ResBody>>,
    ReqBody: Body,
    ResBody: Body,
{
    let unknown = SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0));
    let c = request.extensions().get::<Connection>().copied();
    let head =
        Inspection::new(engine, rules).connection(c.map_or(unknown, |c| c.client), c.map_or(unknown, |c| c.server));
    let request_body = match head.and_then(|head| head.request(&request)) {
        Ok(stage) => stage,
        Err(blocked) => return Ok(intercepted(blocked)),
    };

    let (parts, body) = request.into_parts();
    let (request_body, read, rest) = match read_body(request_body, Box::pin(body)).await {
        Ok(read) => read,
        Err(Unread::Blocked(blocked)) => return Ok(intercepted(blocked)),
        Err(Unread::Failed(stage)) => {
            stage.abort(StatusCode::BAD_REQUEST.as_u16());
            return Ok(empty(StatusCode::BAD_REQUEST));
        }
    };
    let response_head = match request_body.finish() {
        Ok(stage) => stage,
        Err(blocked) => return Ok(intercepted(blocked)),
    };

    let response = inner.call(Request::from_parts(parts, InspectedBody::new(read, rest))).await?;
    let response_body = match response_head.response(&response) {
        Ok(stage) => stage,
        Err(blocked) => return Ok(intercepted(blocked)),
    };

    // An inspected body is read up to its limit; another one streams
    // through.
    let (parts, body) = response.into_parts();
    let (read, rest, verdict) = if response_body.is_inspected() {
        match read_body(response_body, Box::pin(body)).await {
            Ok((stage, read, rest)) => (read, rest, stage.finish()),
            Err(Unread::Blocked(blocked)) => return Ok(intercepted(blocked)),
            Err(Unread::Failed(stage)) => {
                stage.abort(StatusCode::BAD_GATEWAY.as_u16());
                return Ok(empty(StatusCode::BAD_GATEWAY));
            }
        }
    } else {
        (VecDeque::new(), Some(Box::pin(body)), response_body.finish())
    };
    match verdict {
        Ok(()) => Ok(Response::from_parts(parts, Either::Right(InspectedBody::new(read, rest)))),
        Err(blocked) => Ok(intercepted(blocked)),
    }
}
