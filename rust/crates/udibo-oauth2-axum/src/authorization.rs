//! axum routes for an [`AuthorizationServer`].
//!
//! [`AuthorizationRoutes`] turns a server into a [`Router`] with every
//! endpoint at its conventional path ([`Endpoint::path`]) and methods
//! ([`Endpoint::methods`]), or into one [`MethodRouter`] per endpoint for an
//! application that mounts them at its own paths.
//!
//! ```
//! use std::sync::Arc;
//!
//! use udibo_oauth2::OAuth2Types;
//! use udibo_oauth2::authorization::{
//!     AuthenticateUser, AuthorizationCodeContext, AuthorizationServer, ServerContext,
//! };
//! use udibo_oauth2::services::{AuthorizationCodeTokenStore, Resolver};
//! use udibo_oauth2_axum::authorization::AuthorizationRoutes;
//!
//! fn app<T, R>(
//!     server: AuthorizationServer<T, R>,
//!     authenticate_user: impl AuthenticateUser<T, R::Context> + 'static,
//! ) -> axum::Router
//! where
//!     T: OAuth2Types,
//!     R: Resolver<T> + 'static,
//!     R::Context: AuthorizationCodeContext<T> + 'static,
//!     <R::Context as ServerContext<T>>::TokenStore: AuthorizationCodeTokenStore<T>,
//! {
//!     let routes = AuthorizationRoutes::new(Arc::new(server)).with_authorize(authenticate_user, None);
//!     axum::Router::new().nest("/oauth2", routes.router())
//! }
//! ```

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;

use axum::Router;
use axum::routing::{MethodFilter, MethodRouter, on};
use udibo_oauth2::authorization::{
    AuthenticateUser, AuthorizationCodeContext, AuthorizationServer, DeviceAuthorizationContext,
    Endpoint, HandleConsent, ServerContext,
};
use udibo_oauth2::services::{AuthorizationCodeTokenStore, Resolver};
use udibo_oauth2::{OAuth2Types, Request, Response};

use crate::body::{into_axum, read_request};

type Answer = Pin<Box<dyn Future<Output = Response> + Send>>;
type Handler = Arc<dyn Fn(Request) -> Answer + Send + Sync>;

/// The routes of an [`AuthorizationServer`]: its endpoints as axum handlers.
///
/// Each handler refuses a request whose target names another host than its
/// `Host` header, collects the body up to one byte past the server's
/// [`max_body_bytes`](AuthorizationServer::max_body_bytes), keeps the
/// request's extensions (so the authorize hooks can read what a session
/// layer stored there), and answers with the server's response.
///
/// Discovery advertises the URLs the resolved context's issuer and
/// [`Endpoints`](udibo_oauth2::authorization::Endpoints) name; they match
/// the mount only when the issuer points at where [`router`](Self::router)
/// is nested.
pub struct AuthorizationRoutes<T: OAuth2Types, R: Resolver<T>>
where
    R::Context: ServerContext<T>,
{
    server: Arc<AuthorizationServer<T, R>>,
    authorize: Option<Handler>,
    device_authorization: Option<Handler>,
}

impl<T: OAuth2Types, R: Resolver<T>> Clone for AuthorizationRoutes<T, R>
where
    R::Context: ServerContext<T>,
{
    fn clone(&self) -> Self {
        Self {
            server: self.server.clone(),
            authorize: self.authorize.clone(),
            device_authorization: self.device_authorization.clone(),
        }
    }
}

impl<T: OAuth2Types, R: Resolver<T>> fmt::Debug for AuthorizationRoutes<T, R>
where
    R::Context: ServerContext<T>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationRoutes")
            .field("server", &self.server)
            .field("authorize", &self.authorize.is_some())
            .field("device_authorization", &self.device_authorization.is_some())
            .finish_non_exhaustive()
    }
}

impl<T, R> AuthorizationRoutes<T, R>
where
    T: OAuth2Types,
    R: Resolver<T> + 'static,
    R::Context: ServerContext<T> + 'static,
{
    /// The routes of `server` with every endpoint but the authorization
    /// and device authorization endpoints, which
    /// [`with_authorize`](Self::with_authorize) and
    /// [`with_device_authorization`](Self::with_device_authorization) add.
    pub fn new(server: Arc<AuthorizationServer<T, R>>) -> Self {
        Self {
            server,
            authorize: None,
            device_authorization: None,
        }
    }

    /// Serves the authorization endpoint, authenticating users with
    /// `authenticate_user` and collecting consent with `handle_consent`
    /// (`None` consents automatically). The context must issue
    /// authorization codes.
    #[must_use]
    pub fn with_authorize(
        mut self,
        authenticate_user: impl AuthenticateUser<T, R::Context> + 'static,
        handle_consent: Option<Arc<dyn HandleConsent<T, R::Context>>>,
    ) -> Self
    where
        R::Context: AuthorizationCodeContext<T>,
        <R::Context as ServerContext<T>>::TokenStore: AuthorizationCodeTokenStore<T>,
    {
        let server = self.server.clone();
        let authenticate_user: Arc<dyn AuthenticateUser<T, R::Context>> =
            Arc::new(authenticate_user);
        self.authorize = Some(Arc::new(move |request: Request| {
            let server = server.clone();
            let authenticate_user = authenticate_user.clone();
            let handle_consent = handle_consent.clone();
            Box::pin(async move {
                server
                    .handle_authorize_request(
                        &request,
                        &*authenticate_user,
                        handle_consent.as_deref(),
                    )
                    .await
            })
        }));
        self
    }

    /// Serves the device authorization endpoint (RFC 8628). The context must
    /// issue device authorizations.
    #[must_use]
    pub fn with_device_authorization(mut self) -> Self
    where
        R::Context: DeviceAuthorizationContext<T>,
    {
        let server = self.server.clone();
        self.device_authorization = Some(Arc::new(move |request: Request| {
            let server = server.clone();
            Box::pin(async move { server.handle_device_authorization_request(&request).await })
        }));
        self
    }

    /// The server the routes answer with.
    pub fn server(&self) -> &Arc<AuthorizationServer<T, R>> {
        &self.server
    }

    /// Every endpoint these routes serve at its [`path`](Endpoint::path),
    /// answering its [`methods`](Endpoint::methods), relative to where the
    /// router is nested. An endpoint the server is not configured for
    /// answers as the server does, such as 404 for the JWKS without signing
    /// keys.
    pub fn router<S: Clone + Send + Sync + 'static>(&self) -> Router<S> {
        Endpoint::ALL
            .iter()
            .filter_map(|&endpoint| Some((endpoint, self.endpoint(endpoint)?)))
            .fold(Router::new(), |router, (endpoint, handler)| {
                router.route(endpoint.path(), handler)
            })
    }

    /// One endpoint's handler, answering its [`methods`](Endpoint::methods),
    /// to mount at a path of the application's choosing; `None` for the
    /// authorization or device authorization endpoint when
    /// [`with_authorize`](Self::with_authorize) or
    /// [`with_device_authorization`](Self::with_device_authorization) has not
    /// added it.
    pub fn endpoint<S: Clone + Send + Sync + 'static>(
        &self,
        endpoint: Endpoint,
    ) -> Option<MethodRouter<S>> {
        match endpoint {
            Endpoint::Authorization if self.authorize.is_none() => return None,
            Endpoint::DeviceAuthorization if self.device_authorization.is_none() => return None,
            _ => {}
        }
        let filter = endpoint
            .methods()
            .iter()
            .filter_map(|method| MethodFilter::try_from(method.clone()).ok())
            .reduce(MethodFilter::or)
            .unwrap_or(MethodFilter::GET);
        let routes = self.clone();
        Some(on(filter, move |request: axum::extract::Request| {
            let routes = routes.clone();
            async move {
                match read_request(request, routes.server.max_body_bytes()).await {
                    Ok(request) => into_axum(routes.answer(endpoint, request).await),
                    Err(response) => *response,
                }
            }
        }))
    }

    async fn answer(&self, endpoint: Endpoint, request: Request) -> Response {
        let handler = match endpoint {
            Endpoint::Authorization => &self.authorize,
            Endpoint::DeviceAuthorization => &self.device_authorization,
            _ => return self.answer_core(endpoint, &request).await,
        };
        match handler {
            Some(handler) => handler(request).await,
            None => not_found(),
        }
    }

    async fn answer_core(&self, endpoint: Endpoint, request: &Request) -> Response {
        let server = &self.server;
        match endpoint {
            Endpoint::Token => server.handle_token_request(request).await,
            Endpoint::Revocation => server.handle_revocation_request(request).await,
            Endpoint::Introspection => server.handle_introspection_request(request).await,
            Endpoint::Jwks => server.handle_jwks_request(request).await,
            Endpoint::Userinfo => server.handle_userinfo_request(request).await,
            Endpoint::EndSession => server.handle_end_session_request(request).await,
            Endpoint::OidcMetadata => server.handle_oidc_metadata_request(request).await,
            Endpoint::Metadata => server.handle_metadata_request(request).await,
            _ => not_found(),
        }
    }
}

fn not_found() -> Response {
    let mut response = Response::new(bytes::Bytes::new());
    *response.status_mut() = http::StatusCode::NOT_FOUND;
    response
}
