use std::sync::Arc;

use async_trait::async_trait;
use http::request::Parts;

use super::TokenReader;
use crate::OAuth2Types;
use crate::error::ServiceError;

/// Resolves the context a server handles one request with: the stores and
/// trusted settings for that request, so one server can serve every tenant
/// or origin an application runs. The servers call it once per request.
///
/// It sees the method, URI and headers, never the body. The URI's authority
/// comes from the request's `Host` header or its absolute-form target, both
/// chosen by the caller: check it against trusted configuration before
/// keying a tenant on it, and take public origins from configuration, never
/// from the request.
///
/// A single deployment uses [`StaticResolver`], which hands every request the
/// same context.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// only the outermost error is inspected. Answer an unknown tenant with a
/// deliberate [`OAuth2Error`](crate::error::OAuth2Error) carrying the status you
/// want, such as `OAuth2Error::new(ErrorCode::InvalidRequest, "unknown tenant")
/// .with_status(StatusCode::NOT_FOUND).into()`; a lookup that simply fails is
/// a `500 server_error` with nothing of it on the wire, and the request is
/// never served with default services.
#[async_trait]
pub trait Resolver<T: OAuth2Types>: Send + Sync {
    /// What a request resolves to.
    type Context: Send + Sync;

    /// The context for the request whose head is `request`.
    async fn resolve(&self, request: &Parts) -> Result<Self::Context, ServiceError>;
}

/// What the resource server needs from a resolved context.
pub trait ResourceContext<T: OAuth2Types>: Send + Sync {
    /// The token reader access tokens are resolved through.
    type TokenReader: TokenReader<T> + ?Sized;

    /// The token reader for this request.
    fn token_reader(&self) -> &Self::TokenReader;

    /// This resource's public origin, such as `https://api.example.com`,
    /// from trusted configuration. A DPoP proof's `htu` must name this origin
    /// plus the request's path; the request's own `Host` is never trusted for
    /// it. Defaults to `None`.
    fn origin(&self) -> Option<&str> {
        None
    }
}

impl<T: OAuth2Types, C: ResourceContext<T> + ?Sized> ResourceContext<T> for Arc<C> {
    type TokenReader = C::TokenReader;

    fn token_reader(&self) -> &Self::TokenReader {
        (**self).token_reader()
    }

    fn origin(&self) -> Option<&str> {
        (**self).origin()
    }
}

/// A [`Resolver`] that hands every request the same context, for a single
/// deployment.
///
/// ```
/// # use udibo_oauth2::services::{Resolver, StaticResolver};
/// # use udibo_oauth2::OAuth2Types;
/// struct Context;
/// let resolver = StaticResolver::new(Context);
/// # fn takes<T: OAuth2Types, R: Resolver<T>>(_: R) {}
/// ```
#[derive(Debug)]
pub struct StaticResolver<C> {
    context: Arc<C>,
}

impl<C> Clone for StaticResolver<C> {
    fn clone(&self) -> Self {
        Self {
            context: self.context.clone(),
        }
    }
}

impl<C> StaticResolver<C> {
    /// A resolver that answers every request with `context`.
    pub fn new(context: C) -> Self {
        Self {
            context: Arc::new(context),
        }
    }

    /// The context every request is handed, to reach its stores after the
    /// resolver is built into a server.
    pub fn context(&self) -> &Arc<C> {
        &self.context
    }
}

#[async_trait]
impl<T: OAuth2Types, C: Send + Sync + 'static> Resolver<T> for StaticResolver<C> {
    type Context = Arc<C>;

    async fn resolve(&self, _request: &Parts) -> Result<Arc<C>, ServiceError> {
        Ok(self.context.clone())
    }
}
