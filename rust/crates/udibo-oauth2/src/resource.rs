//! The resource server: protect an API with access tokens.
//!
//! A [`ResourceServer`] reads the access token a request presents (RFC 6750
//! sections 2.1 and 2.2), resolves it through the request's
//! [`ResourceContext`], refuses an unknown or expired token, and checks the
//! scope and authorization conditions a route needs. Every refusal it
//! returns as a 401 or 403 carries its `WWW-Authenticate` challenge (RFC
//! 6750 section 3).
//!
//! ```
//! # use std::sync::Arc;
//! # use udibo_oauth2::OAuth2Types;
//! # use udibo_oauth2::resource::ResourceServer;
//! # use udibo_oauth2::services::{ResourceContext, StaticResolver, TokenReader};
//! # fn build<T: OAuth2Types>(tokens: Arc<dyn TokenReader<T>>) {
//! struct Context<T: OAuth2Types> {
//!     tokens: Arc<dyn TokenReader<T>>,
//! }
//!
//! impl<T: OAuth2Types> ResourceContext<T> for Context<T> {
//!     type TokenReader = dyn TokenReader<T>;
//!
//!     fn token_reader(&self) -> &Self::TokenReader {
//!         &*self.tokens
//!     }
//! }
//!
//! let server = ResourceServer::<T, _>::new(StaticResolver::new(Context { tokens }));
//! # }
//! ```

use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_TYPE, WWW_AUTHENTICATE};
use http::{HeaderValue, Method};
use url::Url;

use crate::clock::{Clock, SystemClock, is_stored_expired};
use crate::dpop::{DPOP_SIGNING_ALGORITHMS, DpopOptions, DpopProofTarget, verify_with_clock};
use crate::error::{ErrorCode, ErrorFormat, OAuth2Error};
use crate::models::{
    ActorClaim, Authorization, AuthorizationFailure, OrganizationMatch, OrganizationRequirement,
    RequireConditions, Token, authorization_from_claims,
};
use crate::scope::Scope;
use crate::secret::SecretString;
use crate::services::{Resolver, ResourceContext, TokenReader};
use crate::{OAuth2Types, Request, Response};

mod claims;
mod combined;
mod introspection;
mod jwks;

pub use combined::CombinedTokenReader;
pub use introspection::{
    DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES, DEFAULT_INTROSPECTION_TIMEOUT,
    DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES, IntrospectionMapper, IntrospectionTokenReader,
    MAX_INTROSPECTION_CACHE_TTL,
};
pub use jwks::{
    DEFAULT_JWKS_CACHE_MAX_AGE, DEFAULT_JWKS_MAX_STALE, DEFAULT_JWKS_MIN_FETCH_INTERVAL,
    DEFAULT_JWKS_TIMEOUT, DEFAULT_JWT_CLOCK_SKEW, DEFAULT_MAX_KEY_SET_BYTES, JwksTokenReader,
    JwtAccessTokenClaims, JwtAccessTokenMapper,
};

/// The protection space challenges name by default.
pub const DEFAULT_REALM: &str = "Service";

/// The largest form body the server reads looking for an `access_token`
/// (RFC 6750 section 2.2) by default.
pub const DEFAULT_MAX_TOKEN_BODY_BYTES: usize = 16_384;

/// The leeway applied to an access token's expiry by default.
pub const DEFAULT_CLOCK_SKEW: Duration = Duration::ZERO;

/// How a request presented its access token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TokenScheme {
    /// A bearer token, in the `Authorization` header or the form body.
    Bearer,
    /// A DPoP-bound token under the `DPoP` authorization scheme (RFC 9449
    /// section 7.1), read only when the server accepts DPoP.
    Dpop,
}

/// The public URI a request's DPoP proof must name, from the request's head
/// and the context's [`origin`](ResourceContext::origin), or `None` when there
/// is none to check against.
pub type DpopUrl = Arc<dyn Fn(&http::request::Parts, Option<&str>) -> Option<Url> + Send + Sync>;

/// The access token a request presents.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct PresentedToken {
    /// How it was presented.
    pub scheme: TokenScheme,
    /// The token itself.
    pub access_token: SecretString,
}

/// A request whose access token the server accepted.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Authenticated<T: OAuth2Types> {
    /// The token, as its reader resolved it.
    pub token: Token<T>,
    /// The scope, roles, permissions and organization the token grants.
    pub authorization: Authorization,
}

impl<T: OAuth2Types> Authenticated<T> {
    /// The client the token was issued to.
    pub fn client(&self) -> &T::Client {
        &self.token.client
    }

    /// The user the token was issued for, or `None` for a machine token.
    pub fn user(&self) -> Option<&T::User> {
        self.token.user.as_ref()
    }

    /// The scope the token grants.
    pub fn scope(&self) -> Option<&Scope> {
        self.token.scope.as_ref()
    }

    /// The actor of a token issued by token exchange (RFC 8693 section 4.1).
    pub fn actor(&self) -> Option<&ActorClaim> {
        self.token.actor.as_ref()
    }
}

/// Protects an API with access tokens from the token reader each request
/// resolves to.
pub struct ResourceServer<T: OAuth2Types, R> {
    resolver: R,
    realm: String,
    clock_skew: Duration,
    clock: Arc<dyn Clock>,
    max_token_body_bytes: usize,
    dpop: Option<DpopOptions<T>>,
    accept_bound_tokens_as_bearer: bool,
    dpop_url: DpopUrl,
    error_format: ErrorFormat,
    scope_predicate: Option<ScopePredicate>,
    types: PhantomData<fn() -> T>,
}

/// Decides whether a granted scope satisfies a required one; see
/// [`ResourceServer::with_scope_predicate`].
pub type ScopePredicate = Arc<dyn Fn(&Scope, &Scope) -> bool + Send + Sync>;

impl<T: OAuth2Types, R> fmt::Debug for ResourceServer<T, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResourceServer")
            .field("realm", &self.realm)
            .field("clock_skew", &self.clock_skew)
            .field("max_token_body_bytes", &self.max_token_body_bytes)
            .field("dpop", &self.dpop)
            .field(
                "accept_bound_tokens_as_bearer",
                &self.accept_bound_tokens_as_bearer,
            )
            .field("error_format", &self.error_format)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, R> ResourceServer<T, R> {
    /// A server that resolves each request's token reader through
    /// `resolver`, with the default realm, no clock skew and the system
    /// clock.
    pub fn new(resolver: R) -> Self {
        Self {
            resolver,
            realm: DEFAULT_REALM.to_owned(),
            clock_skew: DEFAULT_CLOCK_SKEW,
            clock: Arc::new(SystemClock),
            max_token_body_bytes: DEFAULT_MAX_TOKEN_BODY_BYTES,
            dpop: None,
            accept_bound_tokens_as_bearer: false,
            dpop_url: Arc::new(request_dpop_url),
            error_format: ErrorFormat::OAuth2,
            scope_predicate: None,
            types: PhantomData,
        }
    }

    /// Sets the protection space challenges name.
    ///
    /// # Errors
    ///
    /// When `realm` holds anything but printable ASCII (U+0020 to U+007E).
    pub fn with_realm(mut self, realm: impl Into<String>) -> Result<Self, OAuth2Error> {
        self.realm = checked_realm(realm.into())?;
        Ok(self)
    }

    /// Sets the leeway applied to an access token's expiry.
    #[must_use]
    pub fn with_clock_skew(mut self, clock_skew: Duration) -> Self {
        self.clock_skew = clock_skew;
        self
    }

    /// Sets the time source expiry is judged by.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the largest form body read looking for an `access_token`. A
    /// larger body presents no token from its form.
    #[must_use]
    pub fn with_max_token_body_bytes(mut self, max_token_body_bytes: usize) -> Self {
        self.max_token_body_bytes = max_token_body_bytes;
        self
    }

    /// Accepts DPoP-bound access tokens (RFC 9449) under the `DPoP`
    /// authorization scheme, each with a proof whose `ath` hashes the token
    /// and whose key matches the token's
    /// [`confirmation`](crate::models::Token::confirmation). A bound token
    /// presented as `Bearer` is refused, and so is an unbound token presented
    /// as `DPoP`. The proof's `htu` must name the context's
    /// [`origin`](ResourceContext::origin) plus the request path, unless
    /// [`with_dpop_url`](Self::with_dpop_url) names another URI. Challenges
    /// name both schemes. Without this the `DPoP` scheme is not read, and a
    /// bound token presented as `Bearer` is still refused unless
    /// [`with_accept_bound_tokens_as_bearer`](Self::with_accept_bound_tokens_as_bearer)
    /// is set. Proof `iat` windows use the server's clock unless `dpop`
    /// names one.
    #[must_use]
    pub fn with_dpop(mut self, dpop: DpopOptions<T>) -> Self {
        self.dpop = Some(dpop);
        self
    }

    /// Accepts a DPoP-bound access token (one with a
    /// [`confirmation`](crate::models::Token::confirmation), the `cnf.jkt`
    /// claim) presented as `Bearer` when [`with_dpop`](Self::with_dpop) is
    /// not set. Off by default: a bound token is meant to be used only with
    /// a proof of its key (RFC 9449 §7.1), so a stolen one must not work as a
    /// plain bearer token. Turn it on only for an API that cannot check
    /// proofs yet and accepts that risk. Ignored with `with_dpop`, which
    /// always refuses a bound token presented as `Bearer`.
    #[must_use]
    pub fn with_accept_bound_tokens_as_bearer(mut self, accept: bool) -> Self {
        self.accept_bound_tokens_as_bearer = accept;
        self
    }

    /// Sets how the public URI a DPoP proof's `htu` must name is found for a
    /// request. When it returns `None`, a DPoP request is refused with
    /// `server_error`.
    #[must_use]
    pub fn with_dpop_url(
        mut self,
        dpop_url: impl Fn(&http::request::Parts, Option<&str>) -> Option<Url> + Send + Sync + 'static,
    ) -> Self {
        self.dpop_url = Arc::new(dpop_url);
        self
    }

    /// Sets the body format of refusals from [`error_response`](Self::error_response):
    /// the RFC 6749 format (the default) or RFC 9457 problem details. Either
    /// way a `401` or `403` carries its code in the `WWW-Authenticate`
    /// challenge.
    #[must_use]
    pub fn with_error_format(mut self, error_format: ErrorFormat) -> Self {
        self.error_format = error_format;
        self
    }

    /// Sets how [`assert_scope`](Self::assert_scope),
    /// [`assert_authorized`](Self::assert_authorized) and
    /// [`has_scope`](Self::has_scope) decide that the granted scope (first
    /// argument) satisfies the required one (second). The default is set
    /// containment. Use it to honor a scope hierarchy without changing the
    /// tokens the authorization server issues. The predicate is asked only
    /// about a non-empty granted scope and a non-empty requirement; see
    /// [`scope_satisfies`](Self::scope_satisfies). It does not change
    /// [`Authorization::has_scope`](crate::models::Authorization::has_scope),
    /// which stays literal containment.
    ///
    /// # Example
    ///
    /// A granted `repo` satisfies a required `repo:read`:
    ///
    /// ```
    /// # use udibo_oauth2::OAuth2Types;
    /// # use udibo_oauth2::resource::ResourceServer;
    /// # fn build<T: OAuth2Types, R>(resolver: R) -> ResourceServer<T, R> {
    /// ResourceServer::new(resolver).with_scope_predicate(|granted, required| {
    ///     required.tokens().all(|token| {
    ///         granted.contains(token)
    ///             || token
    ///                 .split_once(':')
    ///                 .is_some_and(|(parent, _)| granted.contains(parent))
    ///     })
    /// })
    /// # }
    /// ```
    #[must_use]
    pub fn with_scope_predicate(
        mut self,
        predicate: impl Fn(&Scope, &Scope) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.scope_predicate = Some(Arc::new(predicate));
        self
    }

    /// The body format of refusals.
    pub fn error_format(&self) -> ErrorFormat {
        self.error_format
    }

    /// Renders `error` as a refusal in the server's [error
    /// format](Self::with_error_format), with the error's headers.
    pub fn error_response(&self, error: &OAuth2Error) -> Response {
        self.error_format.response(error)
    }

    /// The protection space challenges name.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The largest form body read looking for an `access_token`.
    pub fn max_token_body_bytes(&self) -> usize {
        self.max_token_body_bytes
    }

    /// The resolver each request's context comes from.
    pub fn resolver(&self) -> &R {
        &self.resolver
    }

    /// The access token `request` presents: a bearer `Authorization` header
    /// (RFC 6750 section 2.1), a `DPoP` one when the server accepts DPoP,
    /// else an `access_token` in a POSTed form body no larger than the limit
    /// (section 2.2).
    pub fn presented_token(&self, request: &Request) -> Option<PresentedToken> {
        let header = request
            .headers()
            .get(AUTHORIZATION)
            .and_then(|value| value.to_str().ok());
        let from_header = header.and_then(|header| {
            scheme_token(header, "bearer")
                .map(|token| (TokenScheme::Bearer, token))
                .or_else(|| {
                    self.dpop.as_ref()?;
                    scheme_token(header, "dpop").map(|token| (TokenScheme::Dpop, token))
                })
        });
        from_header
            .or_else(|| {
                self.form_access_token(request)
                    .map(|token| (TokenScheme::Bearer, token))
            })
            .map(|(scheme, access_token)| PresentedToken {
                scheme,
                access_token: SecretString::new(access_token),
            })
    }

    fn form_access_token(&self, request: &Request) -> Option<String> {
        let form = request.method() == Method::POST
            && request
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok())
                .is_some_and(|value| value.contains("application/x-www-form-urlencoded"));
        if !form || request.body().len() > self.max_token_body_bytes {
            return None;
        }
        url::form_urlencoded::parse(request.body())
            .find(|(name, _)| name == "access_token")
            .map(|(_, value)| value.into_owned())
    }

    /// The token `access_token` stands for, read through `reader`.
    ///
    /// # Errors
    ///
    /// `invalid_token` when the reader knows no such token or it has expired,
    /// allowing the clock skew; any error the reader returns.
    pub async fn get_token<Reader: TokenReader<T> + ?Sized>(
        &self,
        access_token: &str,
        reader: &Reader,
    ) -> Result<Token<T>, OAuth2Error> {
        if crate::secret::is_secret_placeholder(access_token) {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidToken,
                "invalid access token",
            ));
        }
        let token = reader
            .get_token(access_token)
            .await?
            .ok_or_else(|| OAuth2Error::new(ErrorCode::InvalidToken, "invalid access token"))?;
        if let Some(expires_at) = token.access_token_expires_at
            && is_stored_expired(self.clock.now(), expires_at, self.clock_skew)
        {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidToken,
                "access token has expired",
            ));
        }
        Ok(token)
    }

    /// Whether `granted` satisfies `required`, the decision behind
    /// [`assert_scope`](Self::assert_scope):
    ///
    /// - An empty `required` asks for nothing and is always satisfied.
    /// - Otherwise an absent or empty `granted` never satisfies it, whatever
    ///   the predicate says, so a token that grants nothing is never
    ///   admitted by a careless predicate.
    /// - Otherwise the predicate set with
    ///   [`with_scope_predicate`](Self::with_scope_predicate) decides, or set
    ///   containment when none is set.
    pub fn scope_satisfies(&self, granted: Option<&Scope>, required: &Scope) -> bool {
        if required.is_empty() {
            return true;
        }
        let Some(granted) = granted.filter(|granted| !granted.is_empty()) else {
            return false;
        };
        match &self.scope_predicate {
            Some(predicate) => predicate(granted, required),
            None => granted.contains_all(required),
        }
    }

    /// Whether the authenticated token's scope satisfies `required`, with
    /// this server's predicate ([`scope_satisfies`](Self::scope_satisfies)).
    /// Use it in a handler instead of
    /// [`Authorization::has_scope`](crate::models::Authorization::has_scope),
    /// which is literal containment, when the server has a predicate.
    pub fn has_scope(&self, authenticated: &Authenticated<T>, required: &Scope) -> bool {
        self.scope_satisfies(authenticated.scope(), required)
    }

    /// Checks that `granted` satisfies `required`
    /// ([`scope_satisfies`](Self::scope_satisfies)).
    ///
    /// # Errors
    ///
    /// `insufficient_scope`, challenging for `required`, when it does not.
    pub fn assert_scope(
        &self,
        granted: Option<&Scope>,
        required: &Scope,
    ) -> Result<(), OAuth2Error> {
        if self.scope_satisfies(granted, required) {
            return Ok(());
        }
        let error = OAuth2Error::new(ErrorCode::InsufficientScope, "insufficient scope");
        Err(self.challenged(error, Some(&required.to_string())))
    }

    /// Checks `authenticated` against `conditions`: the scope (with this
    /// server's predicate), then the organization, roles and permissions.
    ///
    /// # Errors
    ///
    /// `insufficient_scope` for a missing scope; `insufficient_permissions`,
    /// naming the first unmet condition, for the rest.
    pub fn assert_authorized(
        &self,
        authenticated: &Authenticated<T>,
        conditions: &RequireConditions,
    ) -> Result<(), OAuth2Error> {
        if let Some(required) = &conditions.scope {
            self.assert_scope(authenticated.scope(), required)?;
        }
        match authenticated.authorization.unmet(conditions) {
            None => Ok(()),
            Some(failure) => {
                let error = OAuth2Error::new(
                    ErrorCode::InsufficientPermissions,
                    failure_message(&failure),
                );
                Err(self.challenged(error, None))
            }
        }
    }

    /// The `WWW-Authenticate` challenge for `error`, if any: the realm, the error
    /// code and description when RFC 6750 section 3.1 registers the code for
    /// challenges, and `required_scope` when it is a valid scope. With DPoP,
    /// a `DPoP` challenge follows (RFC 9449 section 7.1), naming
    /// [`DPOP_SIGNING_ALGORITHMS`] and also carrying `invalid_dpop_proof` and
    /// `use_dpop_nonce`.
    pub fn www_authenticate(
        &self,
        error: Option<&OAuth2Error>,
        required_scope: Option<&str>,
    ) -> String {
        let scope = required_scope.and_then(challenge_scope);
        let bearer = challenge_parts(
            vec![format!("realm={}", quote_realm(&self.realm))],
            error.filter(|error| error.code().bearer_challenge()),
            scope.as_deref(),
        );
        let bearer = format!("Bearer {}", bearer.join(", "));
        if self.dpop.is_none() {
            return bearer;
        }
        let dpop = challenge_parts(
            vec![
                format!("realm={}", quote_realm(&self.realm)),
                format!("algs=\"{}\"", DPOP_SIGNING_ALGORITHMS.join(" ")),
            ],
            error.filter(|error| {
                error.code().bearer_challenge()
                    || matches!(
                        error.code(),
                        ErrorCode::InvalidDpopProof | ErrorCode::UseDpopNonce
                    )
            }),
            scope.as_deref(),
        );
        format!("{bearer}, DPoP {}", dpop.join(", "))
    }

    /// `error` with this server's `WWW-Authenticate` challenge when it is a
    /// 401 or 403 that carries none.
    #[cfg(feature = "authorization")]
    pub(crate) fn challenge(&self, error: OAuth2Error) -> OAuth2Error {
        self.challenged(error, None)
    }

    fn challenged(&self, error: OAuth2Error, required_scope: Option<&str>) -> OAuth2Error {
        let refused = matches!(error.status().as_u16(), 401 | 403);
        if !refused || error.headers().contains_key(WWW_AUTHENTICATE) {
            return error;
        }
        match HeaderValue::from_str(&self.www_authenticate(Some(&error), required_scope)) {
            Ok(challenge) => error.with_header(WWW_AUTHENTICATE, challenge),
            Err(_) => error,
        }
    }
}

impl<T: OAuth2Types, R: Resolver<T>> ResourceServer<T, R>
where
    R::Context: ResourceContext<T>,
{
    /// Authenticates `request`: reads its access token, resolves the
    /// request's context, reads the token through its token reader, and,
    /// with `required_scope`, checks the token grants it.
    ///
    /// # Errors
    ///
    /// `access_denied` when the request presents no token; `invalid_token`
    /// for an unknown or expired one; `insufficient_scope` when it lacks
    /// `required_scope`; any error the resolver or reader returns. A 401 or
    /// 403 carries its `WWW-Authenticate` challenge.
    pub async fn authenticate(
        &self,
        request: &Request,
        required_scope: Option<&Scope>,
    ) -> Result<Authenticated<T>, OAuth2Error> {
        self.authenticated(request, required_scope)
            .await
            .map_err(|error| self.challenged(error, None))
    }

    async fn authenticated(
        &self,
        request: &Request,
        required_scope: Option<&Scope>,
    ) -> Result<Authenticated<T>, OAuth2Error> {
        let context = self.resolver.resolve(&head_of(request)).await?;
        let authenticated = self
            .authenticated_in(request, &context, || {
                (self.dpop_url)(&head_of(request), context.origin())
            })
            .await?;
        if let Some(required) = required_scope {
            self.assert_scope(authenticated.token.scope.as_ref(), required)?;
        }
        Ok(authenticated)
    }
}

impl<T: OAuth2Types, R> ResourceServer<T, R> {
    /// [`authenticate`](ResourceServer::authenticate) against a context the
    /// caller already resolved, checking DPoP proofs against `dpop_url`.
    #[cfg(feature = "authorization")]
    pub(crate) async fn authenticate_in<C: ResourceContext<T> + ?Sized>(
        &self,
        request: &Request,
        context: &C,
        dpop_url: Option<Url>,
    ) -> Result<Authenticated<T>, OAuth2Error> {
        self.authenticated_in(request, context, || dpop_url)
            .await
            .map_err(|error| self.challenged(error, None))
    }

    async fn authenticated_in<C: ResourceContext<T> + ?Sized>(
        &self,
        request: &Request,
        context: &C,
        dpop_url: impl FnOnce() -> Option<Url>,
    ) -> Result<Authenticated<T>, OAuth2Error> {
        let presented = self
            .presented_token(request)
            .ok_or_else(|| OAuth2Error::new(ErrorCode::AccessDenied, "authentication required"))?;
        let token = self
            .get_token(
                presented.access_token.expose_secret(),
                context.token_reader(),
            )
            .await?;
        self.assert_sender(request, &presented, &token, dpop_url)
            .await?;
        let authorization = authorization_from_claims(token.claims.as_ref(), token.scope.clone());
        Ok(Authenticated {
            token,
            authorization,
        })
    }

    async fn assert_sender(
        &self,
        request: &Request,
        presented: &PresentedToken,
        token: &Token<T>,
        dpop_url: impl FnOnce() -> Option<Url>,
    ) -> Result<(), OAuth2Error> {
        let refused =
            |description: &'static str| OAuth2Error::new(ErrorCode::InvalidToken, description);
        let Some(dpop) = &self.dpop else {
            return match (presented.scheme, &token.confirmation) {
                (TokenScheme::Bearer, Some(_)) if !self.accept_bound_tokens_as_bearer => {
                    Err(refused("DPoP-bound token presented as bearer"))
                }
                _ => Ok(()),
            };
        };
        let confirmation = token.confirmation.as_ref();
        let confirmation = match (presented.scheme, confirmation) {
            (TokenScheme::Bearer, None) => return Ok(()),
            (TokenScheme::Bearer, Some(_)) => {
                return Err(refused("DPoP-bound token presented as bearer"));
            }
            (TokenScheme::Dpop, None) => return Err(refused("token is not DPoP-bound")),
            (TokenScheme::Dpop, Some(confirmation)) => confirmation,
        };
        let url = dpop_url().ok_or_else(|| {
            OAuth2Error::new(ErrorCode::Server, "DPoP needs the resource's origin")
        })?;
        let nonce_required = match dpop.nonce() {
            Some(nonce) => nonce.required(None).await?,
            None => false,
        };
        let target = DpopProofTarget::new(request.method(), &url)
            .with_access_token(presented.access_token.expose_secret())
            .with_nonce_required(nonce_required);
        let unauthorized = |description: &'static str| {
            OAuth2Error::new(ErrorCode::InvalidDpopProof, description)
                .with_status(http::StatusCode::UNAUTHORIZED)
        };
        let proof = verify_with_clock(request.headers(), &target, dpop, self.clock.as_ref())
            .await
            .map_err(as_unauthorized)?
            .ok_or_else(|| unauthorized("DPoP proof required"))?;
        if proof.jkt != confirmation.jkt {
            return Err(unauthorized("DPoP proof key does not match the token"));
        }
        Ok(())
    }
}

fn as_unauthorized(error: OAuth2Error) -> OAuth2Error {
    if error.status() == http::StatusCode::BAD_REQUEST {
        error.with_status(http::StatusCode::UNAUTHORIZED)
    } else {
        error
    }
}

fn request_dpop_url(head: &http::request::Parts, origin: Option<&str>) -> Option<Url> {
    Url::parse(&format!("{}{}", origin?, head.uri.path())).ok()
}

fn challenge_parts(
    mut parts: Vec<String>,
    error: Option<&OAuth2Error>,
    scope: Option<&str>,
) -> Vec<String> {
    if let Some(error) = error {
        parts.push(format!("error=\"{}\"", error.code().as_str()));
        let description = challenge_description(error.exposed_description());
        if !description.is_empty() {
            parts.push(format!("error_description=\"{description}\""));
        }
    }
    if let Some(scope) = scope {
        parts.push(format!("scope=\"{scope}\""));
    }
    parts
}

pub(crate) fn checked_realm(realm: String) -> Result<String, OAuth2Error> {
    if realm.bytes().all(|byte| (0x20..=0x7e).contains(&byte)) {
        Ok(realm)
    } else {
        Err(OAuth2Error::new(
            ErrorCode::Server,
            "the realm must contain only printable ASCII characters (U+0020 to U+007E)",
        ))
    }
}

pub(crate) fn head_of(request: &Request) -> http::request::Parts {
    let mut head = http::Request::new(());
    *head.method_mut() = request.method().clone();
    *head.uri_mut() = request.uri().clone();
    *head.version_mut() = request.version();
    *head.headers_mut() = request.headers().clone();
    *head.extensions_mut() = request.extensions().clone();
    head.into_parts().0
}

fn scheme_token(header: &str, expected: &str) -> Option<String> {
    let trimmed = header.trim_matches(' ');
    let (scheme, rest) = trimmed.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case(expected) {
        return None;
    }
    let token = rest.trim_start_matches(' ');
    let body = token.trim_end_matches('=');
    let valid = !body.is_empty()
        && body
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-._~+/".contains(c));
    valid.then(|| token.to_owned())
}

pub(crate) fn quote_realm(realm: &str) -> String {
    let mut quoted = String::with_capacity(realm.len() + 2);
    quoted.push('"');
    for c in realm.chars() {
        if c == '"' || c == '\\' {
            quoted.push('\\');
        }
        quoted.push(c);
    }
    quoted.push('"');
    quoted
}

fn challenge_description(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_ascii_control())
        .map(|c| match c {
            '"' => '\'',
            ' ' | '!' | '#'..='[' | ']'..='~' => c,
            _ => '?',
        })
        .collect()
}

fn challenge_scope(scope: &str) -> Option<String> {
    let tokens: Vec<&str> = scope.split(' ').filter(|token| !token.is_empty()).collect();
    let valid = !tokens.is_empty()
        && tokens.iter().all(|token| {
            token
                .chars()
                .all(|c| matches!(c, '!' | '#'..='[' | ']'..='~'))
        });
    valid.then(|| tokens.join(" "))
}

fn failure_message(failure: &AuthorizationFailure) -> String {
    match failure {
        AuthorizationFailure::Organization(OrganizationRequirement::Any) => {
            "requires organization: an active organization".to_owned()
        }
        AuthorizationFailure::Organization(OrganizationRequirement::Is(OrganizationMatch::Id(
            id,
        ))) => format!("requires organization: {id}"),
        AuthorizationFailure::Organization(OrganizationRequirement::Is(
            OrganizationMatch::Slug(slug),
        )) => format!("requires organization: slug {slug}"),
        AuthorizationFailure::Role(role) => format!("requires role: {role}"),
        AuthorizationFailure::OrgRole(role) => format!("requires organization role: {role}"),
        AuthorizationFailure::Permission(permission) => {
            format!("requires permission: {permission}")
        }
    }
}

#[cfg(test)]
mod tests;
