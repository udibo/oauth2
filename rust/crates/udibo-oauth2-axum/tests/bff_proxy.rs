//! The axum BFF proxy's streaming and redirect behavior, which the
//! framework-free cases in `udibo-oauth2-testing/tests/bff/proxy.rs` cannot
//! see: "forwards the request body as a stream", "streams the response body
//! back without buffering it" and "does not follow upstream redirects" from
//! `proxy.test.ts`.
#![cfg(feature = "bff")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests fail by panicking"
)]

use std::convert::Infallible;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use axum::body::Body;
use bytes::Bytes;
use futures_util::StreamExt as _;
use http::{Method, StatusCode};
use http_body_util::BodyExt as _;
use tokio::sync::{mpsc, oneshot};
use tower::ServiceExt as _;
use udibo_oauth2::bff::{
    Bff, CsrfOptions, MemoryAuthRequestStorageFactory, MemorySessionStore, ProxyOptions,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle,
};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2_axum::bff::{BffRoutes, BoxError, ProxyClient, tokio_spawn};
use udibo_oauth2_testing::bff::{TestSession, create_test_session};

const UPSTREAM: &str = "https://api.example.test/v1";
const WAIT: Duration = Duration::from_secs(5);

struct NoIdp;

#[udibo_oauth2::services::async_trait]
impl HttpClient for NoIdp {
    async fn send(
        &self,
        _request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        Err(HttpError::Timeout)
    }
}

async fn bff() -> (Bff, String) {
    let client = DirectClient::new(
        DirectClientOptions::new("bff-client", Arc::new(NoIdp))
            .with_redirect_uri("http://localhost/auth/callback")
            .with_allow_insecure_endpoints(true)
            .with_endpoints(
                AuthorizationServerEndpoints::new()
                    .with_authorization("http://localhost/authorize")
                    .with_token("http://localhost/token")
                    .with_jwks("http://localhost/jwks"),
            )
            .with_expected_issuer("http://localhost"),
    )
    .unwrap();
    let bff = Bff::builder(
        Arc::new(client),
        Arc::new(MemorySessionStore::new()),
        Arc::new(MemoryAuthRequestStorageFactory::new()),
    )
    .spawn(tokio_spawn())
    .csrf(CsrfOptions::disabled())
    .build()
    .unwrap();
    let mut tokens = TokenBundle::new("access-1");
    tokens.access_token_expires_at = Some(SystemTime::now() + Duration::from_secs(3600));
    let cookie = create_test_session(&bff, TestSession::new().with_tokens(tokens))
        .await
        .unwrap();
    (bff, cookie)
}

fn proxied(bff: &Bff, client: impl ProxyClient) -> axum::Router {
    let handler = BffRoutes::new(bff.clone())
        .proxy(
            UPSTREAM,
            ProxyOptions::new().strip_prefix("/api"),
            Arc::new(client),
        )
        .unwrap();
    axum::Router::new().fallback_service(handler)
}

fn request(method: Method, cookie: &str, body: Body) -> http::Request<Body> {
    http::Request::builder()
        .method(method)
        .uri("http://localhost/api/items")
        .header("host", "localhost")
        .header("cookie", cookie)
        .body(body)
        .unwrap()
}

#[tokio::test]
async fn forwards_the_request_body_as_a_stream() {
    let (bff, cookie) = bff().await;
    let (first_arrived, first_seen) = oneshot::channel::<Bytes>();
    let first_arrived = Arc::new(std::sync::Mutex::new(Some(first_arrived)));
    let client = move |request: http::Request<Body>| {
        let first_arrived = first_arrived.clone();
        async move {
            assert_eq!(
                request.headers().get("authorization").unwrap(),
                "Bearer access-1"
            );
            let mut body = request.into_body();
            let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
            if let Some(sender) = first_arrived.lock().unwrap().take() {
                sender.send(first.clone()).unwrap();
            }
            let rest = body.collect().await.unwrap().to_bytes();
            let mut all = first.to_vec();
            all.extend_from_slice(&rest);
            Ok::<_, Infallible>(http::Response::new(Body::from(all)))
        }
    };
    let (inbound, chunks) = mpsc::channel::<Result<Bytes, Infallible>>(1);
    let body = Body::from_stream(tokio_stream(chunks));
    let router = proxied(&bff, client);
    let answer = tokio::spawn(router.oneshot(request(Method::POST, &cookie, body)));
    inbound
        .send(Ok(Bytes::from_static(b"first ")))
        .await
        .unwrap();
    let first = tokio::time::timeout(WAIT, first_seen)
        .await
        .expect("the upstream saw the first chunk before the inbound body ended")
        .unwrap();
    assert_eq!(first, "first ");
    inbound
        .send(Ok(Bytes::from_static(b"second")))
        .await
        .unwrap();
    drop(inbound);
    let response = answer.await.unwrap().unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "first second");
}

#[tokio::test]
async fn streams_the_response_body_back_without_buffering_it() {
    let (bff, cookie) = bff().await;
    let (upstream, chunks) = mpsc::channel::<Result<Bytes, Infallible>>(1);
    let chunks = Arc::new(std::sync::Mutex::new(Some(chunks)));
    let client = move |_request: http::Request<Body>| {
        let chunks = chunks.lock().unwrap().take().unwrap();
        async move { Ok::<_, Infallible>(http::Response::new(Body::from_stream(tokio_stream(chunks)))) }
    };
    let router = proxied(&bff, client);
    upstream
        .send(Ok(Bytes::from_static(b"first ")))
        .await
        .unwrap();
    let response = tokio::time::timeout(
        WAIT,
        router.oneshot(request(Method::GET, &cookie, Body::empty())),
    )
    .await
    .expect("the head arrives before the upstream body ends")
    .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let mut body = response.into_body();
    let first = tokio::time::timeout(WAIT, body.frame())
        .await
        .expect("the first chunk arrives before the upstream body ends")
        .unwrap()
        .unwrap()
        .into_data()
        .unwrap();
    assert_eq!(first, "first ");
    upstream
        .send(Ok(Bytes::from_static(b"second")))
        .await
        .unwrap();
    drop(upstream);
    let rest = body.collect().await.unwrap().to_bytes();
    assert_eq!(rest, "second");
}

#[tokio::test]
async fn answers_502_when_the_upstream_cannot_be_reached() {
    let (bff, cookie) = bff().await;
    let client = |_request: http::Request<Body>| async {
        Err::<http::Response<Body>, BoxError>("connection refused".into())
    };
    let response = proxied(&bff, client)
        .oneshot(request(Method::GET, &cookie, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn runs_a_spawned_refresh_on_the_tokio_runtime() {
    let (ran, done) = oneshot::channel();
    tokio_spawn()(Box::pin(async move {
        ran.send(()).unwrap();
    }));
    tokio::time::timeout(WAIT, done).await.unwrap().unwrap();
}

fn tokio_stream(
    mut chunks: mpsc::Receiver<Result<Bytes, Infallible>>,
) -> impl futures_util::Stream<Item = Result<Bytes, Infallible>> + Send + 'static {
    futures_util::stream::poll_fn(move |context| chunks.poll_recv(context)).boxed()
}

/// `{"ok":true}` gzip-coded.
#[cfg(feature = "reqwest")]
const GZIPPED: &str = "1f8b08000000000002ffab56cacf56b22a292a4dad0500905fd4a70b000000";

/// Serves `upstream` on a local port and answers its `/v1` base URL.
#[cfg(feature = "reqwest")]
async fn serve(upstream: axum::Router) -> (String, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    (format!("http://{address}/v1"), server)
}

#[cfg(feature = "reqwest")]
async fn through_reqwest(
    bff: Bff,
    base: &str,
    request: http::Request<Body>,
) -> http::Response<Body> {
    let handler = BffRoutes::new(bff)
        .proxy(
            base,
            ProxyOptions::new().strip_prefix("/api"),
            Arc::new(udibo_oauth2_axum::bff::ReqwestProxyClient::new().unwrap()),
        )
        .unwrap();
    axum::Router::new()
        .fallback_service(handler)
        .oneshot(request)
        .await
        .unwrap()
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn decodes_a_gzip_body_whose_coding_the_bff_drops() {
    let upstream = axum::Router::new().route(
        "/v1/items",
        axum::routing::get(|| async {
            let body: Vec<u8> = (0..GZIPPED.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&GZIPPED[at..at + 2], 16).unwrap())
                .collect();
            (
                [
                    ("content-encoding", "gzip"),
                    ("content-type", "application/json"),
                ],
                body,
            )
        }),
    );
    let (base, server) = serve(upstream).await;
    let (bff, cookie) = bff().await;
    let response = through_reqwest(bff, &base, request(Method::GET, &cookie, Body::empty())).await;
    server.abort();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(response.headers().get("content-encoding").is_none());
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, r#"{"ok":true}"#);
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn answers_502_for_a_coding_it_cannot_decode() {
    let upstream = axum::Router::new().route(
        "/v1/items",
        axum::routing::get(|| async { ([("content-encoding", "br")], "coded bytes") }),
    );
    let (base, server) = serve(upstream).await;
    let (bff, cookie) = bff().await;
    let response = through_reqwest(bff, &base, request(Method::GET, &cookie, Body::empty())).await;
    server.abort();
    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn keeps_content_length_on_a_head_response() {
    let upstream =
        axum::Router::new().route("/v1/items", axum::routing::get(|| async { "twelve bytes" }));
    let (base, server) = serve(upstream).await;
    let (bff, cookie) = bff().await;
    let response = through_reqwest(bff, &base, request(Method::HEAD, &cookie, Body::empty())).await;
    server.abort();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers().get("content-length").unwrap(), "12");
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn sends_the_request_body_upstream() {
    let upstream = axum::Router::new().route(
        "/v1/items",
        axum::routing::post(|body: Bytes| async move { body }),
    );
    let (base, server) = serve(upstream).await;
    let (bff, cookie) = bff().await;
    let response = through_reqwest(
        bff,
        &base,
        request(Method::POST, &cookie, Body::from("the payload")),
    )
    .await;
    server.abort();
    assert_eq!(response.status(), StatusCode::OK);
    let body = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(body, "the payload");
}

#[cfg(feature = "reqwest")]
#[tokio::test]
async fn does_not_follow_upstream_redirects() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use udibo_oauth2_axum::bff::ReqwestProxyClient;

    let followed = Arc::new(AtomicUsize::new(0));
    let hits = followed.clone();
    let upstream = axum::Router::new()
        .route(
            "/v1/items",
            axum::routing::get(|| async { (StatusCode::FOUND, [("location", "/v1/elsewhere")]) }),
        )
        .route(
            "/v1/elsewhere",
            axum::routing::get(move || {
                hits.fetch_add(1, Ordering::SeqCst);
                async { "followed" }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, upstream).await });
    let (bff, cookie) = bff().await;
    let handler = BffRoutes::new(bff)
        .proxy(
            &format!("http://{address}/v1"),
            ProxyOptions::new().strip_prefix("/api"),
            Arc::new(ReqwestProxyClient::new().unwrap()),
        )
        .unwrap();
    let response = axum::Router::new()
        .fallback_service(handler)
        .oneshot(request(Method::GET, &cookie, Body::empty()))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get("location").unwrap(),
        "/api/elsewhere"
    );
    assert_eq!(followed.load(Ordering::SeqCst), 0);
    server.abort();
}
