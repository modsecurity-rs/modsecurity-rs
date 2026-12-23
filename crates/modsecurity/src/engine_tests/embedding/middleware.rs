//! The `tower` middleware.

use crate::instance::ModSecurity;
use crate::middleware::*;
use crate::rules_set::RulesBuilder;
use bytes::Bytes;
use http::{Request, Response};
use http_body::{Body, Frame};
use http_body_util::{BodyExt, Either, Full};
use std::collections::VecDeque;
use std::future::Future;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use tower_layer::Layer;
use tower_service::Service;

/// Runs a future that never waits (the services here are synchronous).
fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = std::pin::pin!(f);
    match f.as_mut().poll(&mut Context::from_waker(std::task::Waker::noop())) {
        Poll::Ready(v) => v,
        Poll::Pending => panic!("the future waits"),
    }
}

/// The inner service: echoes the request body, counts its calls.
#[derive(Clone)]
struct Echo {
    calls: Arc<AtomicUsize>,
    content_type: &'static str,
}

impl<B: Body<Error: std::fmt::Debug>> Service<Request<B>> for Echo {
    type Response = Response<Full<Bytes>>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request<B>) -> Self::Future {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let body = block_on(request.into_body().collect()).unwrap().to_bytes();
        let response = Response::builder().header("Content-Type", self.content_type).body(Full::new(body));
        std::future::ready(Ok(response.unwrap()))
    }
}

struct Setup {
    service: ModSecurityService<Echo>,
    calls: Arc<AtomicUsize>,
}

fn setup(conf: &str) -> Setup {
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain\n{conf}"
        ))
        .unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let echo = Echo { calls: calls.clone(), content_type: "text/plain" };
    let service = ModSecurityLayer::new(Arc::new(ModSecurity::new()), Arc::new(rules.build())).layer(echo);
    Setup { service, calls }
}

/// Sends `request` through the middleware: (status, location, body).
fn send(s: &mut Setup, request: Request<Full<Bytes>>) -> (u16, Option<String>, Vec<u8>) {
    block_on(std::future::poll_fn(|cx| Service::<Request<Full<Bytes>>>::poll_ready(&mut s.service, cx))).unwrap();
    let response = block_on(s.service.call(request)).unwrap();
    let location = response.headers().get("location").map(|l| l.to_str().unwrap().to_string());
    let status = response.status().as_u16();
    let body = block_on(response.into_body().collect()).unwrap().to_bytes().to_vec();
    (status, location, body)
}

fn post(uri: &str, body: &'static str) -> Request<Full<Bytes>> {
    Request::post(uri)
        .header("Host", "example.com")
        .header("Content-Type", "application/x-www-form-urlencoded")
        .body(Full::new(Bytes::from_static(body.as_bytes())))
        .unwrap()
}

#[test]
fn passes_requests_through() {
    let mut s = setup("SecRule ARGS \"@contains attack\" \"id:1,phase:2,deny,status:403\"\n");
    assert_eq!(send(&mut s, post("/?a=1", "b=2")), (200, None, b"b=2".to_vec()));
    assert_eq!(s.calls.load(Ordering::SeqCst), 1);
}

#[test]
fn denies_in_request_phases() {
    let mut s = setup(
        "SecRule ARGS_GET \"@contains attack\" \"id:1,phase:1,deny,status:403\"\n\
         SecRule ARGS_POST \"@contains attack\" \"id:2,phase:2,deny,status:406\"\n",
    );
    assert_eq!(send(&mut s, post("/?q=attack", "")).0, 403);
    assert_eq!(send(&mut s, post("/", "q=attack")).0, 406);
    // The inner service never saw them.
    assert_eq!(s.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn denies_in_response_phases() {
    let mut s = setup(
        "SecRule RESPONSE_STATUS \"@streq 200\" \"id:1,phase:3,chain,deny,status:502\"\n\
         SecRule REQUEST_URI \"@streq /head\" \"\"\n\
         SecRule RESPONSE_BODY \"@contains secret\" \"id:2,phase:4,deny,status:500\"\n",
    );
    assert_eq!(send(&mut s, post("/head", "")).0, 502);
    let (status, _, body) = send(&mut s, post("/", "the secret"));
    assert_eq!((status, body.is_empty()), (500, true));
    assert_eq!(s.calls.load(Ordering::SeqCst), 2);
    assert_eq!(send(&mut s, post("/", "public")), (200, None, b"public".to_vec()));
}

#[test]
fn redirects() {
    let mut s = setup("SecRule ARGS:go \"@streq away\" \"id:1,phase:1,redirect:https://example.com/elsewhere\"\n");
    let (status, location, _) = send(&mut s, post("/?go=away", ""));
    assert_eq!((status, location.as_deref()), (302, Some("https://example.com/elsewhere")));
}

#[test]
fn connection_addresses() {
    let mut s = setup(
        "SecRule REMOTE_ADDR \"@ipMatch 192.0.2.0/24\" \"id:1,phase:1,deny,status:403\"\n\
         SecRule SERVER_PORT \"@eq 0\" \"id:2,phase:1,deny,status:400\"\n",
    );
    let mut request = post("/", "");
    let server = SocketAddr::from(([127, 0, 0, 1], 8080));
    request.extensions_mut().insert(Connection { client: SocketAddr::from(([192, 0, 2, 7], 5000)), server });
    assert_eq!(send(&mut s, request).0, 403);
    let mut request = post("/", "");
    request.extensions_mut().insert(Connection { client: SocketAddr::from(([198, 51, 100, 1], 5000)), server });
    assert_eq!(send(&mut s, request).0, 200);
    // Without the extension.
    assert_eq!(send(&mut s, post("/", "")).0, 400);
}

#[test]
fn uninspected_response_bodies_stream_through() {
    let mut rules = RulesBuilder::new();
    rules.load("SecRuleEngine On\nSecResponseBodyAccess Off\n").unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let echo = Echo { calls, content_type: "text/plain" };
    let mut service = ModSecurityLayer::new(Arc::new(ModSecurity::new()), Arc::new(rules.build())).layer(echo);
    block_on(std::future::poll_fn(|cx| Service::<Request<Full<Bytes>>>::poll_ready(&mut service, cx))).unwrap();
    let response = block_on(service.call(post("/", "x"))).unwrap();
    assert!(matches!(response.body(), Either::Right(body) if body.read.is_empty()));
}

/// A body that yields its pieces, then fails or ends.
struct TestBody {
    pieces: VecDeque<&'static [u8]>,
    fails: bool,
}

impl TestBody {
    fn new(pieces: &[&'static [u8]], fails: bool) -> Self {
        TestBody { pieces: pieces.iter().copied().collect(), fails }
    }
}

impl Body for TestBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, std::io::Error>>> {
        Poll::Ready(match self.pieces.pop_front() {
            Some(piece) => Some(Ok(Frame::data(Bytes::from_static(piece)))),
            None if self.fails => Some(Err(std::io::Error::other("broken"))),
            None => None,
        })
    }
}

/// Answers with a body that fails.
#[derive(Clone)]
struct BrokenResponse(Arc<AtomicUsize>);

impl<B> Service<Request<B>> for BrokenResponse {
    type Response = Response<TestBody>;
    type Error = std::convert::Infallible;
    type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

    fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, _request: Request<B>) -> Self::Future {
        self.0.fetch_add(1, Ordering::SeqCst);
        let response = Response::builder().header("Content-Type", "text/plain").body(TestBody::new(&[], true));
        std::future::ready(Ok(response.unwrap()))
    }
}

#[test]
fn unreadable_bodies() {
    let mut rules = RulesBuilder::new();
    rules.load("SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n").unwrap();
    let calls = Arc::new(AtomicUsize::new(0));
    let layer = ModSecurityLayer::new(Arc::new(ModSecurity::new()), Arc::new(rules.build()));
    let mut service = layer.layer(BrokenResponse(calls.clone()));
    let mut status = |body| {
        block_on(std::future::poll_fn(|cx| Service::<Request<TestBody>>::poll_ready(&mut service, cx))).unwrap();
        block_on(service.call(Request::post("/").body(body).unwrap())).unwrap().status().as_u16()
    };
    // The request body: 400, without calling the service.
    assert_eq!(status(TestBody::new(&[b"x"], true)), 400);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    // The response body: 502.
    assert_eq!(status(TestBody::new(&[b"x"], false)), 502);
    assert_eq!(calls.load(Ordering::SeqCst), 1);
}

/// Sends a request with `body` through `rules`: the status, and the
/// body the inner service answered (it echoes the request body).
fn send_body(conf: &str, body: TestBody) -> (u16, Vec<u8>) {
    let mut rules = RulesBuilder::new();
    rules
        .load(&format!(
            "SecRuleEngine On\nSecRequestBodyAccess On\nSecResponseBodyAccess On\n\
             SecResponseBodyMimeType text/plain\n{conf}"
        ))
        .unwrap();
    let echo = Echo { calls: Arc::new(AtomicUsize::new(0)), content_type: "text/plain" };
    let mut service = ModSecurityLayer::new(Arc::new(ModSecurity::new()), Arc::new(rules.build())).layer(echo);
    block_on(std::future::poll_fn(|cx| Service::<Request<TestBody>>::poll_ready(&mut service, cx))).unwrap();
    let response = block_on(service.call(Request::post("/").body(body).unwrap())).unwrap();
    let status = response.status().as_u16();
    (status, block_on(response.into_body().collect()).unwrap().to_bytes().to_vec())
}

/// A body past a limit that rejects is not read further: the request
/// is answered before the rest (here, a failure) is read.
#[test]
fn a_body_over_a_rejecting_limit_is_not_read_further() {
    let conf = "SecRequestBodyLimit 5\nSecRequestBodyLimitAction Reject\n";
    assert_eq!(send_body(conf, TestBody::new(&[b"abc", b"defgh"], true)).0, 403);
    // Within the limit, the failure is read: 400.
    assert_eq!(send_body(conf, TestBody::new(&[b"abc"], true)).0, 400);
}

/// Past a limit that processes partially, the rules see the body up to
/// the limit and the whole body goes on, to the service and back.
#[test]
fn a_body_over_a_partial_limit_goes_through_whole() {
    let conf = "SecRequestBodyLimit 5\nSecRequestBodyLimitAction ProcessPartial\n\
                SecResponseBodyLimit 5\nSecResponseBodyLimitAction ProcessPartial\n\
                SecRule REQUEST_BODY \"!@streq abcde\" \"id:1,phase:2,deny,status:401\"\n\
                SecRule RESPONSE_BODY \"!@streq abcde\" \"id:2,phase:4,deny,status:500\"\n";
    let body = TestBody::new(&[b"abc", b"defgh", b"ij"], false);
    assert_eq!(send_body(conf, body), (200, b"abcdefghij".to_vec()));
}
