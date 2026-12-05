//! axum middleware and an extractor for a [`ResourceServer`].
//!
//! [`Protect`] is a layer that authenticates each request's access token
//! and stores the result for the [`Protected`] extractor. [`Require`] is a
//! layer that checks more scope, roles, permissions or an organization on a
//! request [`Protect`] already accepted, without reading the token again.
//!
//! ```
//! use std::sync::Arc;
//!
//! use axum::Router;
//! use axum::routing::{get, post};
//! use udibo_oauth2::OAuth2Types;
//! use udibo_oauth2::resource::ResourceServer;
//! use udibo_oauth2::services::{ResourceContext, Resolver};
//! use udibo_oauth2_axum::resource::{Protect, Protected, Require};
//!
//! async fn me<T: OAuth2Types>(Protected(authenticated): Protected<T>) -> String {
//!     authenticated.user().map(|user| format!("{user:?}")).unwrap_or_default()
//! }
//!
//! fn api<T, R>(server: Arc<ResourceServer<T, R>>) -> Result<Router, udibo_oauth2::error::OAuth2Error>
//! where
//!     T: OAuth2Types,
//!     T::User: std::fmt::Debug,
//!     R: Resolver<T> + Send + Sync + 'static,
//!     R::Context: ResourceContext<T> + Send + Sync,
//! {
//!     Ok(Router::new()
//!         .route("/me", get(me::<T>))
//!         .route(
//!             "/items",
//!             post(|| async { "created" }).layer(Require::scope(server.clone(), "write".parse()?)),
//!         )
//!         .layer(Protect::new(server)))
//! }
//! ```

use std::convert::Infallible;
use std::fmt;
use std::future::Future;
use std::ops::Deref;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use axum::body::Body;
use axum::extract::FromRequestParts;
use axum::response::IntoResponse as _;
use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::request::Parts;
use http::{Method, StatusCode};
use http_body_util::{BodyExt as _, Limited};
use tower::{Layer, Service};
use udibo_oauth2::error::OAuth2Error;
use udibo_oauth2::models::RequireConditions;
use udibo_oauth2::resource::{Authenticated, ResourceServer};
use udibo_oauth2::services::{Resolver, ResourceContext};
use udibo_oauth2::{OAuth2Types, Request};

use crate::body::{into_axum, restore_target};

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// The request [`Protect`] accepted: its token and what the token grants.
///
/// Extracting it from a request no [`Protect`] layer accepted answers 500,
/// since the route is mounted outside the layer.
#[derive(Clone, Debug)]
pub struct Protected<T: OAuth2Types>(pub Authenticated<T>);

impl<T: OAuth2Types> Deref for Protected<T> {
    type Target = Authenticated<T>;

    fn deref(&self) -> &Authenticated<T> {
        &self.0
    }
}

impl<T: OAuth2Types, S: Send + Sync> FromRequestParts<S> for Protected<T> {
    type Rejection = (StatusCode, &'static str);

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Protected<T>>()
            .cloned()
            .ok_or(NOT_PROTECTED)
    }
}

const NOT_PROTECTED: (StatusCode, &str) = (
    StatusCode::INTERNAL_SERVER_ERROR,
    "the route is not behind a Protect layer",
);

/// A layer that authenticates the access token of each request (RFC 6750),
/// the counterpart of TypeScript's `protect`.
///
/// It refuses a request whose target names another host than its `Host`
/// header with 400 `invalid_request` before the resolver runs. It reads the
/// body only for a token sent in a form (RFC 6750 section 2.2), up to the
/// server's [`max_token_body_bytes`](ResourceServer::with_max_token_body_bytes),
/// and passes it on unchanged. An accepted request reaches the inner service
/// with [`Protected`] in its extensions; a refused one is answered with the
/// server's error, a 401 or 403 carrying its `WWW-Authenticate` challenge.
pub struct Protect<T: OAuth2Types, R> {
    server: Arc<ResourceServer<T, R>>,
    required_scope: Option<T::Scope>,
}

impl<T: OAuth2Types, R> Clone for Protect<T, R> {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
            required_scope: self.required_scope.clone(),
        }
    }
}

impl<T: OAuth2Types, R> fmt::Debug for Protect<T, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Protect")
            .field("server", &self.server)
            .field("required_scope", &self.required_scope)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, R> Protect<T, R> {
    /// Authenticates with `server`, requiring no scope.
    pub fn new(server: Arc<ResourceServer<T, R>>) -> Self {
        Self {
            server,
            required_scope: None,
        }
    }

    /// Also requires the token to grant `scope`, refusing it with 403
    /// `insufficient_scope` otherwise.
    #[must_use]
    pub fn with_scope(mut self, scope: T::Scope) -> Self {
        self.required_scope = Some(scope);
        self
    }
}

impl<T: OAuth2Types, R, S> Layer<S> for Protect<T, R> {
    type Service = ProtectService<T, R, S>;

    fn layer(&self, inner: S) -> Self::Service {
        ProtectService {
            protect: self.clone(),
            inner,
        }
    }
}

/// The service a [`Protect`] layer wraps around its inner service.
pub struct ProtectService<T: OAuth2Types, R, S> {
    protect: Protect<T, R>,
    inner: S,
}

impl<T: OAuth2Types, R, S: Clone> Clone for ProtectService<T, R, S> {
    fn clone(&self) -> Self {
        Self {
            protect: self.protect.clone(),
            inner: self.inner.clone(),
        }
    }
}

impl<T: OAuth2Types, R, S> fmt::Debug for ProtectService<T, R, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProtectService")
            .field("protect", &self.protect)
            .finish_non_exhaustive()
    }
}

impl<T, R, S> Service<axum::extract::Request> for ProtectService<T, R, S>
where
    T: OAuth2Types,
    R: Resolver<T> + Send + Sync + 'static,
    R::Context: ResourceContext<T> + Send + Sync,
    S: Service<axum::extract::Request, Response = axum::response::Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    type Response = axum::response::Response;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: axum::extract::Request) -> Self::Future {
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        let protect = self.protect.clone();
        Box::pin(async move {
            match protect.authenticate(request).await {
                Ok(request) => inner.call(request).await,
                Err(response) => Ok(*response),
            }
        })
    }
}

impl<T, R> Protect<T, R>
where
    T: OAuth2Types,
    R: Resolver<T>,
    R::Context: ResourceContext<T>,
{
    async fn authenticate(
        &self,
        request: axum::extract::Request,
    ) -> Result<axum::extract::Request, Box<axum::response::Response>> {
        let (mut parts, body) = request.into_parts();
        let routed_uri = parts.uri.clone();
        restore_target(&mut parts)?;
        let mut presented = Request::from_parts(clone_head(&parts), Bytes::new());
        let body = if self.server.presented_token(&presented).is_none() && is_form_post(&parts) {
            let limit = self.server.max_token_body_bytes().saturating_add(1);
            let bytes = match Limited::new(body, limit).collect().await {
                Ok(collected) => collected.to_bytes(),
                Err(_) => Bytes::new(),
            };
            *presented.body_mut() = bytes.clone();
            Body::from(bytes)
        } else {
            body
        };
        let authenticated = self
            .server
            .authenticate(&presented, self.required_scope.as_ref())
            .await
            .map_err(|error| refusal(&self.server, &error))?;
        parts.uri = routed_uri;
        parts.extensions.insert(Protected(authenticated));
        Ok(axum::extract::Request::from_parts(parts, body))
    }
}

/// A layer that checks a request [`Protect`] already accepted against more
/// conditions, without reading its token again: the counterpart of
/// TypeScript's `requireScope` and `require`.
///
/// A missing scope answers 403 `insufficient_scope` with its challenge, as
/// [`Protect::with_scope`] does; an unmet role, permission or organization
/// answers 403 `insufficient_permissions`. A request no [`Protect`] layer
/// accepted answers 500, since the route is mounted outside one.
pub struct Require<T: OAuth2Types, R> {
    server: Arc<ResourceServer<T, R>>,
    check: Check<T>,
}

enum Check<T: OAuth2Types> {
    Scope(T::Scope),
    Conditions(Arc<RequireConditions>),
}

impl<T: OAuth2Types> Clone for Check<T> {
    fn clone(&self) -> Self {
        match self {
            Self::Scope(scope) => Self::Scope(scope.clone()),
            Self::Conditions(conditions) => Self::Conditions(conditions.clone()),
        }
    }
}

impl<T: OAuth2Types, R> Clone for Require<T, R> {
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
            check: self.check.clone(),
        }
    }
}

impl<T: OAuth2Types, R> fmt::Debug for Require<T, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut debug = f.debug_struct("Require");
        match &self.check {
            Check::Scope(scope) => debug.field("scope", scope),
            Check::Conditions(conditions) => debug.field("conditions", conditions),
        };
        debug.finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, R> Require<T, R> {
    /// Requires the accepted token to grant `scope`. `server` supplies the
    /// challenge's realm.
    pub fn scope(server: Arc<ResourceServer<T, R>>, scope: T::Scope) -> Self {
        Self {
            server,
            check: Check::Scope(scope),
        }
    }

    /// Requires every condition: the scope, then the organization, roles
    /// and permissions.
    ///
    /// # Errors
    ///
    /// `invalid_scope` when a required scope does not parse, so a
    /// misconfigured route fails when it is built rather than on each
    /// request.
    pub fn conditions(
        server: Arc<ResourceServer<T, R>>,
        conditions: RequireConditions,
    ) -> Result<Self, OAuth2Error> {
        if !conditions.scope.is_empty() {
            conditions.scope.join(" ").parse::<T::Scope>()?;
        }
        Ok(Self {
            server,
            check: Check::Conditions(Arc::new(conditions)),
        })
    }

    fn check(&self, authenticated: &Authenticated<T>) -> Result<(), OAuth2Error> {
        match &self.check {
            Check::Scope(scope) => self.server.assert_scope(authenticated.scope(), scope),
            Check::Conditions(conditions) => {
                self.server.assert_authorized(authenticated, conditions)
            }
        }
    }
}

impl<T: OAuth2Types, R, S> Layer<S> for Require<T, R> {
    type Service = RequireService<T, R, S>;

    fn layer(&self, inner: S) -> Self::Service {
        RequireService {
            require: self.clone(),
            inner,
        }
    }
}

/// The service a [`Require`] layer wraps around its inner service.
pub struct RequireService<T: OAuth2Types, R, S> {
    require: Require<T, R>,
    inner: S,
}

impl<T: OAuth2Types, R, S: Clone> Clone for RequireService<T, R, S> {
    fn clone(&self) -> Self {
        Self {
            require: self.require.clone(),
            inner: self.inner.clone(),
        }
    }
}

impl<T: OAuth2Types, R, S> fmt::Debug for RequireService<T, R, S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequireService")
            .field("require", &self.require)
            .finish_non_exhaustive()
    }
}

impl<T, R, S> Service<axum::extract::Request> for RequireService<T, R, S>
where
    T: OAuth2Types,
    R: Send + Sync + 'static,
    S: Service<axum::extract::Request, Response = axum::response::Response, Error = Infallible>
        + Clone
        + Send
        + 'static,
    S::Future: Send,
{
    type Response = axum::response::Response;
    type Error = Infallible;
    type Future = BoxFuture<Result<Self::Response, Infallible>>;

    fn poll_ready(&mut self, context: &mut Context<'_>) -> Poll<Result<(), Infallible>> {
        self.inner.poll_ready(context)
    }

    fn call(&mut self, request: axum::extract::Request) -> Self::Future {
        let outcome = match request.extensions().get::<Protected<T>>() {
            None => Err(NOT_PROTECTED.into_response()),
            Some(Protected(authenticated)) => self
                .require
                .check(authenticated)
                .map_err(|error| *refusal(&self.require.server, &error)),
        };
        let ready = self.inner.clone();
        let mut inner = std::mem::replace(&mut self.inner, ready);
        Box::pin(async move {
            match outcome {
                Ok(()) => inner.call(request).await,
                Err(response) => Ok(response),
            }
        })
    }
}

fn refusal<T: OAuth2Types, R>(
    server: &ResourceServer<T, R>,
    error: &OAuth2Error,
) -> Box<axum::response::Response> {
    Box::new(into_axum(server.error_response(error)))
}

fn is_form_post(parts: &Parts) -> bool {
    parts.method == Method::POST
        && parts
            .headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.contains("application/x-www-form-urlencoded"))
}

fn clone_head(parts: &Parts) -> Parts {
    let mut head = http::Request::new(());
    *head.method_mut() = parts.method.clone();
    *head.uri_mut() = parts.uri.clone();
    *head.version_mut() = parts.version;
    *head.headers_mut() = parts.headers.clone();
    *head.extensions_mut() = parts.extensions.clone();
    head.into_parts().0
}
