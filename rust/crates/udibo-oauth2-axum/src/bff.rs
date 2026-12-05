//! axum routes and middleware for a backend-for-frontend [`Bff`].
//!
//! [`BffRoutes`] mounts the sign-in, callback, logout, session and
//! back-channel logout routes, and makes the middleware and handlers that
//! use the session: [`attach_token`](BffRoutes::attach_token),
//! `protect` (with the `resource` feature) and
//! [`proxy`](BffRoutes::proxy).
//!
//! ```
//! use std::sync::Arc;
//!
//! use udibo_oauth2::bff::{Bff, ProxyOptions};
//! use udibo_oauth2_axum::bff::{BffRoutes, ProxyClient};
//!
//! fn app(bff: Bff, upstream: Arc<dyn ProxyClient>) -> axum::Router {
//!     let routes = BffRoutes::new(bff);
//!     let api = routes
//!         .proxy(
//!             "https://api.example.com/v1",
//!             ProxyOptions::new().strip_prefix("/api"),
//!             upstream,
//!         )
//!         .expect("a valid proxy target");
//!     routes.mount(axum::Router::new().route("/api/{*rest}", api))
//! }
//! ```
//!
//! [`Bff`] needs a [`Spawn`](udibo_oauth2::bff::Spawn) to run each token
//! refresh detached from the request; under Tokio pass [`tokio_spawn`].

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::middleware::Next;
use axum::routing::{MethodRouter, any, get, post};
use bytes::{Bytes, BytesMut};
use http::header::SET_COOKIE;
use http::{HeaderValue, StatusCode};
use http_body_util::BodyExt as _;
#[cfg(feature = "resource")]
use udibo_oauth2::OAuth2Types;
#[cfg(feature = "resource")]
use udibo_oauth2::bff::Protected as Outcome;
use udibo_oauth2::bff::{
    AttachToken, Bff, BffConfigError, BffProxy, ProxyAnswer, ProxyOptions, ProxyRequest, ProxyStep,
};
use udibo_oauth2::error::{OAuth2Error, error_response};
#[cfg(feature = "resource")]
use udibo_oauth2::resource::ResourceServer;

#[cfg(feature = "resource")]
use crate::resource::Protected;
#[cfg(feature = "resource")]
use udibo_oauth2::services::{Resolver, ResourceContext};

use crate::body::{into_axum, restore_target};

/// A boxed error from a [`ProxyClient`].
pub type BoxError = Box<dyn std::error::Error + Send + Sync>;

/// A boxed future answering an axum response.
pub type BoxResponse = Pin<Box<dyn Future<Output = axum::response::Response> + Send>>;

type ErrorHook = Arc<dyn Fn(&OAuth2Error) + Send + Sync>;

/// Sends a proxied request upstream and answers its response, streaming
/// both bodies.
///
/// It must not follow redirects, so the session's token is never replayed
/// to a `Location` the BFF did not vet, and it must answer the body with
/// its content coding removed, as `fetch` does: the BFF drops the upstream's
/// `Content-Encoding` and `Content-Length`. An upstream that cannot be
/// reached, or a coding the client cannot decode, is an `Err`, answered
/// `502 temporarily_unavailable`. A closure from
/// `http::Request<Body>` to a future of `Result<http::Response<Body>, E>`
/// is a client, which suits tests and `tower` services. With the `reqwest`
/// feature, [`ReqwestProxyClient`] is one.
pub trait ProxyClient: Send + Sync + 'static {
    /// Sends `request` and answers the upstream response.
    fn send(
        &self,
        request: http::Request<Body>,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Body>, BoxError>> + Send>>;
}

impl<F, Fut, E> ProxyClient for F
where
    F: Fn(http::Request<Body>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<http::Response<Body>, E>> + Send + 'static,
    E: Into<BoxError>,
{
    fn send(
        &self,
        request: http::Request<Body>,
    ) -> Pin<Box<dyn Future<Output = Result<http::Response<Body>, BoxError>> + Send>> {
        let sent = self(request);
        Box::pin(async move { sent.await.map_err(Into::into) })
    }
}

/// A [`Spawn`](udibo_oauth2::bff::Spawn) that runs each refresh on the
/// current Tokio runtime with `tokio::spawn`.
pub fn tokio_spawn() -> udibo_oauth2::bff::Spawn {
    Arc::new(|refresh| {
        drop(tokio::spawn(refresh));
    })
}

/// The routes and middleware of a [`Bff`].
///
/// [`router`](Self::router) serves each [`BffPaths`](udibo_oauth2::bff::BffPaths)
/// route relative to its `base_path`, as `Router::nest` expects, and
/// [`mount`](Self::mount) nests it there (or merges it when `base_path` is
/// empty). Like the rest of this crate, every route first refuses a target
/// naming another host than `Host` with 400 `invalid_request`.
///
/// A handler that fails with a store error answers `500 Internal Server
/// Error`, after handing the error to the [`on_error`](Self::on_error)
/// hook, or logging it with `tracing` when none is set.
#[derive(Clone)]
pub struct BffRoutes {
    bff: Bff,
    on_error: Option<ErrorHook>,
}

impl fmt::Debug for BffRoutes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BffRoutes")
            .field("bff", &self.bff)
            .field("on_error", &self.on_error.is_some())
            .finish()
    }
}

impl BffRoutes {
    /// The routes of `bff`.
    pub fn new(bff: Bff) -> Self {
        Self {
            bff,
            on_error: None,
        }
    }

    /// Hands every error a handler or middleware fails with to `hook`
    /// before answering `500`, in place of logging it.
    #[must_use]
    pub fn on_error(mut self, hook: impl Fn(&OAuth2Error) + Send + Sync + 'static) -> Self {
        self.on_error = Some(Arc::new(hook));
        self
    }

    /// The BFF these routes answer with.
    pub fn bff(&self) -> &Bff {
        &self.bff
    }

    /// The login (`GET`, `POST`), callback (`GET`), logout (`GET`, `POST`)
    /// and session (`GET`) routes, plus the back-channel logout receiver
    /// (`POST`) when it is configured, at their paths relative to
    /// `base_path`. Nest the router at `base_path`, or use
    /// [`mount`](Self::mount).
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        let paths = self.bff.paths();
        let base = paths
            .base_path
            .strip_suffix('/')
            .unwrap_or(&paths.base_path);
        let relative = |path: &str| -> String {
            match path.strip_prefix(base) {
                Some(rest) if !base.is_empty() && rest.starts_with('/') => rest.to_owned(),
                _ => path.to_owned(),
            }
        };
        let routes = self.clone();
        let handle = move |route: Route| {
            let routes = routes.clone();
            move |request: axum::extract::Request| {
                let routes = routes.clone();
                async move { routes.answer(route, request).await }
            }
        };
        let mut router = Router::new()
            .route(
                &relative(&paths.login),
                get(handle(Route::Login)).post(handle(Route::Login)),
            )
            .route(&relative(&paths.callback), get(handle(Route::Callback)))
            .route(
                &relative(&paths.logout),
                get(handle(Route::Logout)).post(handle(Route::Logout)),
            )
            .route(&relative(&paths.session), get(handle(Route::Session)));
        if self.bff.has_backchannel_logout() {
            router = router.route(
                &relative(&paths.backchannel),
                post(handle(Route::Backchannel)),
            );
        }
        router
    }

    /// `app` with [`router`](Self::router) nested at `base_path`, or
    /// merged into it when `base_path` is empty.
    pub fn mount<S: Clone + Send + Sync + 'static>(&self, app: Router<S>) -> Router<S> {
        let base_path = &self.bff.paths().base_path;
        let base = base_path.strip_suffix('/').unwrap_or(base_path);
        if base.is_empty() {
            app.merge(self.router())
        } else {
            app.nest(base, self.router())
        }
    }

    /// Middleware, for [`axum::middleware::from_fn`], that attaches the
    /// session's access token to the request as `Authorization: Bearer`
    /// ([`Bff::attach_token`]), so a co-located resource server validates
    /// it as usual. A request with a bearer token passes untouched, one
    /// with no session passes without a header, and a session cookie
    /// without the CSRF header is refused. A cookie the refresh rotated is
    /// added to the response.
    pub fn attach_token(
        &self,
    ) -> impl Fn(axum::extract::Request, Next) -> BoxResponse + Clone + Send + Sync + 'static {
        let routes = self.clone();
        move |request, next| {
            let routes = routes.clone();
            Box::pin(async move {
                let (mut parts, body) = request.into_parts();
                match routes.bff.attach_token(&mut parts).await {
                    Ok(AttachToken::Continue { set_cookies }) => {
                        let response = next.run(axum::extract::Request::from_parts(parts, body));
                        with_cookies(response.await, set_cookies)
                    }
                    Ok(AttachToken::Respond(response)) => into_axum(response),
                    Ok(_) => routes.failed(&unknown("unknown attach outcome")),
                    Err(error) => routes.failed(&error),
                }
            })
        }
    }

    /// Middleware, for [`axum::middleware::from_fn`], that authenticates
    /// the request against `resource` with either an inbound bearer token
    /// or the session's ([`Bff::protect`]), refusing one without
    /// `required_scope`. The request goes on with the accepted token in
    /// its extensions, where the [`Protected`] extractor and the
    /// [`Require`](crate::resource::Require) layer read it, as behind
    /// [`Protect`](crate::resource::Protect); a refusal answers with the
    /// resource server's challenge. Needs the `resource` feature.
    #[cfg(feature = "resource")]
    #[cfg_attr(docsrs, doc(cfg(feature = "resource")))]
    pub fn protect<T, R>(
        &self,
        resource: Arc<ResourceServer<T, R>>,
        required_scope: Option<T::Scope>,
    ) -> impl Fn(axum::extract::Request, Next) -> BoxResponse + Clone + Send + Sync + 'static
    where
        T: OAuth2Types,
        R: Resolver<T> + Send + Sync + 'static,
        R::Context: ResourceContext<T>,
    {
        let routes = self.clone();
        let required_scope = required_scope.map(Arc::new);
        move |request, next| {
            let routes = routes.clone();
            let resource = resource.clone();
            let required_scope = required_scope.clone();
            Box::pin(async move {
                let (mut parts, body) = request.into_parts();
                let routed_uri = parts.uri.clone();
                if let Err(response) = restore_target(&mut parts) {
                    return *response;
                }
                let protected = routes
                    .bff
                    .protect(&resource, &parts, required_scope.as_deref())
                    .await;
                match protected {
                    Ok(Outcome::Authenticated {
                        authenticated,
                        set_cookies,
                    }) => {
                        parts.uri = routed_uri;
                        parts.extensions.insert(Protected(*authenticated));
                        let request = axum::extract::Request::from_parts(parts, body);
                        with_cookies(next.run(request).await, set_cookies)
                    }
                    Ok(Outcome::Respond(response)) => into_axum(response),
                    Ok(_) => routes.failed_json(&unknown("unknown protect outcome")),
                    Err(error) => routes.failed_json(&error),
                }
            })
        }
    }

    /// A handler, to mount on a catch-all route, that forwards each
    /// request to `target` through `client` with the session's access
    /// token and streams the response back ([`Bff::proxy`]): the full-proxy
    /// BFF. An upstream `401 invalid_token` to a body-less request is
    /// retried once after a refresh; a request with a body is sent once,
    /// since its body was streamed. Mount it before anything that reads
    /// the request body.
    ///
    /// # Errors
    ///
    /// [`BffConfigError`] for a `target` that is not an absolute URL or a
    /// `forward_headers` entry that is not a header name.
    pub fn proxy<S: Clone + Send + Sync + 'static>(
        &self,
        target: &str,
        options: ProxyOptions,
        client: Arc<dyn ProxyClient>,
    ) -> Result<MethodRouter<S>, BffConfigError> {
        let proxy = self.bff.proxy(target, options)?;
        let routes = self.clone();
        Ok(any(move |request: axum::extract::Request| {
            let routes = routes.clone();
            let proxy = proxy.clone();
            let client = client.clone();
            async move { routes.forward(&proxy, &*client, request).await }
        }))
    }

    async fn forward(
        &self,
        proxy: &BffProxy,
        client: &dyn ProxyClient,
        request: axum::extract::Request,
    ) -> axum::response::Response {
        let (mut parts, body) = request.into_parts();
        if let Err(response) = restore_target(&mut parts) {
            return *response;
        }
        let has_body = !axum::body::HttpBody::is_end_stream(&body);
        let mut upstream = match proxy.begin(&parts, has_body).await {
            Ok(ProxyStep::Forward(upstream)) => upstream,
            Ok(ProxyStep::Respond(response)) => return into_axum(response),
            Ok(_) => return self.failed(&unknown("unknown proxy step")),
            Err(error) => return self.failed(&error),
        };
        let mut body = Some(body);
        loop {
            let outbound = body.take().unwrap_or_else(Body::empty);
            let response = match upstream.to_request(outbound) {
                Ok(outbound) => client.send(outbound).await,
                Err(error) => return self.failed(&error),
            };
            let Ok(response) = response else {
                return into_axum(proxy.unreachable(&upstream));
            };
            let (head, response_body) = response.into_parts();
            match proxy.answered(upstream, head.status, &head.headers).await {
                Ok(ProxyAnswer::Deliver(delivered)) => {
                    return deliver(proxy, &delivered, head, response_body);
                }
                Ok(ProxyAnswer::Retry(retry)) => upstream = retry,
                Ok(ProxyAnswer::Respond(response)) => return into_axum(response),
                Ok(_) => return self.failed(&unknown("unknown proxy answer")),
                Err(error) => return self.failed(&error),
            }
        }
    }

    async fn answer(
        &self,
        route: Route,
        request: axum::extract::Request,
    ) -> axum::response::Response {
        let request = match self.read(route, request).await {
            Ok(request) => request,
            Err(response) => return response,
        };
        let bff = &self.bff;
        let answered = match route {
            Route::Login => bff.handle_login(&request).await,
            Route::Callback => Ok(bff.handle_callback(&request).await),
            Route::Logout => bff.handle_logout(&request).await,
            Route::Session => bff.handle_session(&request).await,
            Route::Backchannel => bff.handle_backchannel(&request).await,
        };
        match answered {
            Ok(response) => into_axum(response),
            Err(error) => self.failed(&error),
        }
    }

    /// The request as the BFF reads it: the URI as sent, the authority
    /// checked, and a body only for the back-channel receiver, read to one
    /// byte past its limit so the receiver refuses a longer one itself.
    async fn read(
        &self,
        route: Route,
        request: axum::extract::Request,
    ) -> Result<udibo_oauth2::Request, axum::response::Response> {
        let (mut parts, body) = request.into_parts();
        restore_target(&mut parts).map_err(|response| *response)?;
        let bytes = match (route, self.bff.backchannel_max_body_bytes()) {
            (Route::Backchannel, Some(max)) if !declares_more_than(&parts, max) => {
                read_capped(body, max.saturating_add(1))
                    .await
                    .map_err(|()| into_axum(error_response(&unreadable_body())))?
            }
            _ => Bytes::new(),
        };
        Ok(udibo_oauth2::Request::from_parts(parts, bytes))
    }

    /// Reports `error` and answers it as the resource server would, as
    /// TypeScript's `protect` answers through `handleAuthError`.
    #[cfg(feature = "resource")]
    fn failed_json(&self, error: &OAuth2Error) -> axum::response::Response {
        self.report(error);
        into_axum(error_response(error))
    }

    fn report(&self, error: &OAuth2Error) {
        match &self.on_error {
            Some(hook) => hook(error),
            None => tracing::error!(error = %error, "[@udibo/oauth2] BFF request failed"),
        }
    }

    fn failed(&self, error: &OAuth2Error) -> axum::response::Response {
        self.report(error);
        let mut response = axum::response::Response::new(Body::from("Internal Server Error"));
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("text/plain; charset=UTF-8"),
        );
        response
    }
}

#[derive(Clone, Copy, Debug)]
enum Route {
    Login,
    Callback,
    Logout,
    Session,
    Backchannel,
}

fn unreadable_body() -> OAuth2Error {
    OAuth2Error::new(
        udibo_oauth2::error::ErrorCode::InvalidRequest,
        "could not read the request body",
    )
}

/// Whether the request's `Content-Length` declares more than `max` bytes,
/// which the receiver refuses from the header alone.
fn declares_more_than(parts: &http::request::Parts, max: usize) -> bool {
    parts
        .headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|length| usize::try_from(length).map_or(true, |length| length > max))
}

/// Reads at most `cap` bytes of `body`, stopping there.
async fn read_capped(mut body: Body, cap: usize) -> Result<Bytes, ()> {
    let mut read = BytesMut::new();
    while read.len() < cap {
        let Some(frame) = body.frame().await else {
            break;
        };
        let frame = frame.map_err(drop)?;
        if let Ok(data) = frame.into_data() {
            let room = cap.saturating_sub(read.len());
            read.extend_from_slice(data.get(..room.min(data.len())).unwrap_or(&data));
        }
    }
    Ok(read.freeze())
}

fn with_cookies(
    mut response: axum::response::Response,
    set_cookies: Vec<HeaderValue>,
) -> axum::response::Response {
    for cookie in set_cookies {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

fn deliver(
    proxy: &BffProxy,
    request: &ProxyRequest,
    head: http::response::Parts,
    body: Body,
) -> axum::response::Response {
    let has_body = !axum::body::HttpBody::is_end_stream(&body);
    let headers = proxy.downstream_headers(request, &head.headers, has_body);
    let mut response = axum::response::Response::new(if has_body { body } else { Body::empty() });
    *response.status_mut() = head.status;
    *response.headers_mut() = headers;
    response
}

#[cfg(feature = "reqwest")]
pub use self::reqwest_client::ReqwestProxyClient;

#[cfg(feature = "reqwest")]
mod reqwest_client {
    use std::future::Future;
    use std::pin::Pin;

    use axum::body::Body;
    use futures_util::TryStreamExt as _;

    use super::{BoxError, ProxyClient};

    /// A [`ProxyClient`] over [reqwest](https://docs.rs/reqwest) with
    /// rustls that never follows a redirect and streams both bodies. It
    /// asks for and decodes `gzip` and `deflate` itself, and answers `Err`
    /// (so `502`) for a response in any other content coding rather than
    /// deliver coded bytes without their `Content-Encoding`. Use it inside
    /// a Tokio runtime.
    #[derive(Clone, Debug)]
    pub struct ReqwestProxyClient {
        client: reqwest::Client,
    }

    impl ReqwestProxyClient {
        /// A client with reqwest's defaults and redirects off.
        ///
        /// # Errors
        ///
        /// When reqwest cannot set up TLS.
        pub fn new() -> Result<Self, reqwest::Error> {
            Self::from_builder(reqwest::Client::builder())
        }

        /// A client from `builder`, with redirects turned off whatever it
        /// set, so the session's token is never replayed to a `Location`.
        ///
        /// # Errors
        ///
        /// When reqwest cannot build the client.
        pub fn from_builder(builder: reqwest::ClientBuilder) -> Result<Self, reqwest::Error> {
            Ok(Self {
                client: builder
                    .redirect(reqwest::redirect::Policy::none())
                    .build()?,
            })
        }
    }

    impl ProxyClient for ReqwestProxyClient {
        fn send(
            &self,
            request: http::Request<Body>,
        ) -> Pin<Box<dyn Future<Output = Result<http::Response<Body>, BoxError>> + Send>> {
            let client = self.client.clone();
            Box::pin(async move {
                let (mut parts, body) = request.into_parts();
                parts.headers.remove(http::header::ACCEPT_ENCODING);
                let head_request = parts.method == http::Method::HEAD;
                let mut outbound = client
                    .request(parts.method, parts.uri.to_string())
                    .headers(parts.headers);
                if !axum::body::HttpBody::is_end_stream(&body) {
                    outbound = outbound.body(reqwest::Body::wrap_stream(body.into_data_stream()));
                }
                let response = outbound.send().await?;
                if let Some(coding) = response.headers().get(http::header::CONTENT_ENCODING)
                    && !coding.as_bytes().eq_ignore_ascii_case(b"identity")
                {
                    return Err(BoxError::from(format!(
                        "the upstream answered in a content coding the proxy cannot decode: {}",
                        String::from_utf8_lossy(coding.as_bytes())
                    )));
                }
                let status = response.status();
                let empty = head_request
                    || status == http::StatusCode::NO_CONTENT
                    || status == http::StatusCode::NOT_MODIFIED
                    || response.content_length() == Some(0);
                let mut answer = http::Response::builder().status(status);
                if let Some(headers) = answer.headers_mut() {
                    *headers = response.headers().clone();
                }
                if empty {
                    return Ok(answer.body(Body::empty())?);
                }
                let stream = response.bytes_stream().map_err(BoxError::from);
                Ok(answer.body(Body::from_stream(stream))?)
            })
        }
    }
}

fn unknown(what: &'static str) -> OAuth2Error {
    OAuth2Error::new(udibo_oauth2::error::ErrorCode::Server, what)
}

#[cfg(test)]
mod tests {
    use std::convert::Infallible;

    use super::*;

    #[test]
    fn stops_reading_a_body_that_never_ends_at_the_cap() {
        let endless = futures_util::stream::repeat(Ok::<_, Infallible>(Bytes::from_static(b"abc")));
        let read = futures_executor::block_on(read_capped(Body::from_stream(endless), 7));
        assert_eq!(read.unwrap(), "abcabca");
    }

    #[test]
    fn reads_a_shorter_body_whole() {
        let read = futures_executor::block_on(read_capped(Body::from("abc"), 7));
        assert_eq!(read.unwrap(), "abc");
    }
}
