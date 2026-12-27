//! [`AuthorizationServer`]: the token, revocation and metadata endpoints.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, PRAGMA, WWW_AUTHENTICATE};
use http::{HeaderValue, Method, StatusCode};

use super::client_authentication::{ClientAuthMethod, fixed_answer, header_text};
use super::context::{
    AuthorizationCodeContext, DeviceAuthorizationContext, Endpoint, PasswordContext, ServerContext,
    endpoint_url,
};
use super::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, DeviceAuthorizationGrant, Grant, IssuedToken,
    PasswordGrant, PrepareResponse, RefreshTokenGrant, TokenBinding, TokenExchangeGrant,
    TokenRequest,
};
use super::redirect_uri::IsPublicSuffix;
use super::signing_keys::{
    DEFAULT_MAX_ID_TOKEN_BYTES, SigningKeyProvider, TokenBudget, UserClaims,
    assert_token_within_budget, client_signing_key, subject_of,
};
use super::{
    DEFAULT_PROMPT_VALUES_SUPPORTED, Form, authenticate_client_credentials,
    extract_client_credentials,
};
use crate::clock::{Clock, SystemClock, epoch_seconds, is_stored_expired};
use crate::dpop::{DPOP_SIGNING_ALGORITHMS, DpopOptions, DpopProofTarget, verify_with_clock};
use crate::error::{
    ERROR_RESPONSE_CONTENT_TYPE, ErrorCode, ErrorFormat, OAuth2Error, ServiceError, error_response,
};
use crate::models::{
    Audience, AuthorizationServerMetadata, Client, GrantType, IntrospectionResponse, RefreshToken,
    Token, TokenConfirmation, TokenResponse, TokenType, User,
};
use crate::resource::{DEFAULT_REALM, ResourceServer, checked_realm, head_of, quote_realm};
use crate::scope::Scope;
use crate::services::{
    AuthorizationCodeTokenStore, DeviceCodeTokenStore, RefreshTokenStore, Resolver, TokenReader,
    TokenStore, TokenTypeHint,
};
use crate::{OAuth2Types, Request, Response};
use url::Url;

/// The largest form body an endpoint reads before authenticating the caller,
/// unless set: 64 KiB.
pub const DEFAULT_MAX_BODY_BYTES: usize = 65_536;

/// The `Cache-Control` sent with the discovery documents unless set.
pub const DEFAULT_DISCOVERY_CACHE_CONTROL: &str = "no-store";

const ID_TOKEN_LIFETIME_SECONDS: u64 = 3600;
const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// A refresh token family revoked because a client revoked a refresh token
/// that rotation had already replaced.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct RotatedOutRevocation<T: OAuth2Types> {
    /// The revoked family.
    pub family_id: String,
    /// The client the family was issued to.
    pub client: T::Client,
    /// The user the family was issued for.
    pub user: Option<T::User>,
    /// Whether the family still had a live token that was revoked.
    pub family_revoked: bool,
}

/// Told each time revocation of a rotated-out refresh token revokes its
/// family, for audit logs or session cleanup. An error it returns is logged,
/// never answered.
#[async_trait]
pub trait OnRotatedOutRevocation<T: OAuth2Types, C>: Send + Sync {
    /// Called after the family was revoked.
    async fn on_rotated_out_revocation(
        &self,
        event: &RotatedOutRevocation<T>,
        context: &C,
    ) -> Result<(), ServiceError>;
}

/// Decides whether an authenticated client may introspect a resolved,
/// unexpired token. `false` answers only `{"active": false}`, without asking
/// [`IntrospectionClaims`]; an error fails the request. `token_type` is the
/// kind the token resolved as, whatever the request's hint said. A refresh
/// token is the record [`TokenStore::get_refresh_token`] returned, whose
/// access token may be empty.
///
/// Without one, every client admitted to the endpoint may introspect any
/// token, as a separately authorized resource server needs. A closure
/// `Fn(&T::Client, &Token<T>, TokenTypeHint) -> bool` is one.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait CanIntrospect<T: OAuth2Types, C>: Send + Sync {
    /// Whether `client` may introspect `token`.
    async fn can_introspect(
        &self,
        client: &T::Client,
        token: &Token<T>,
        token_type: TokenTypeHint,
        context: &C,
    ) -> Result<bool, ServiceError>;
}

#[async_trait]
impl<T, C, F> CanIntrospect<T, C> for F
where
    T: OAuth2Types,
    C: Sync,
    F: Fn(&T::Client, &Token<T>, TokenTypeHint) -> bool + Send + Sync,
{
    async fn can_introspect(
        &self,
        client: &T::Client,
        token: &Token<T>,
        token_type: TokenTypeHint,
        _context: &C,
    ) -> Result<bool, ServiceError> {
        Ok(self(client, token, token_type))
    }
}

/// Extra members for an active introspection response (RFC 7662 section
/// 2.2). The protocol members the server sets win over any it returns, and
/// `act` and `cnf` are always the token's own. A token with no user never
/// gets `sub` or `username` from here.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait IntrospectionClaims<T: OAuth2Types, C>: Send + Sync {
    /// The members to add for `token`.
    async fn introspection_claims(
        &self,
        token: &Token<T>,
        context: &C,
    ) -> Result<serde_json::Map<String, serde_json::Value>, ServiceError>;
}

/// The authorization server: answers token, revocation and metadata
/// requests for the contexts its resolver returns. Build one with
/// [`AuthorizationServer::builder`].
pub struct AuthorizationServer<T: OAuth2Types, R: Resolver<T>>
where
    R::Context: ServerContext<T>,
{
    resolver: R,
    grants: Vec<Box<dyn Grant<T, R::Context>>>,
    authorization_code: Option<Arc<AuthorizationCodeGrant<T, R::Context>>>,
    device_authorization: Option<Arc<DeviceAuthorizationGrant<T>>>,
    is_public_suffix: Option<Arc<IsPublicSuffix>>,
    realm: String,
    clock: Arc<dyn Clock>,
    max_body_bytes: usize,
    discovery_cache_control: HeaderValue,
    scopes_supported: Option<Vec<String>>,
    claims_supported: Option<Vec<String>>,
    on_rotated_out_revocation: Option<Box<dyn OnRotatedOutRevocation<T, R::Context>>>,
    can_introspect: Option<Box<dyn CanIntrospect<T, R::Context>>>,
    introspection_claims: Option<Box<dyn IntrospectionClaims<T, R::Context>>>,
    dpop: Option<DpopOptions<T>>,
    signing_keys: Option<Arc<dyn SigningKeyProvider>>,
    prompt_values_supported: Vec<String>,
    acr_values_supported: Option<Vec<String>>,
    user_claims: Option<Box<dyn UserClaims<T>>>,
    max_id_token_bytes: NonZeroUsize,
    userinfo: ResourceServer<T, ()>,
    end_session: Option<Box<dyn EndSession<T>>>,
}

impl<T: OAuth2Types, R: Resolver<T>> fmt::Debug for AuthorizationServer<T, R>
where
    R::Context: ServerContext<T>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationServer")
            .field("grant_types", &self.grant_types().collect::<Vec<_>>())
            .field("realm", &self.realm)
            .field("max_body_bytes", &self.max_body_bytes)
            .field("dpop", &self.dpop)
            .finish_non_exhaustive()
    }
}

/// Configures an [`AuthorizationServer`].
pub struct AuthorizationServerBuilder<T: OAuth2Types, R: Resolver<T>>
where
    R::Context: ServerContext<T>,
{
    resolver: R,
    authorization_code: Option<Box<dyn Grant<T, R::Context>>>,
    authorization_code_grant: Option<Arc<AuthorizationCodeGrant<T, R::Context>>>,
    is_public_suffix: Option<Arc<IsPublicSuffix>>,
    device_code: Option<Box<dyn Grant<T, R::Context>>>,
    device_authorization_grant: Option<Arc<DeviceAuthorizationGrant<T>>>,
    refresh_token: Option<Box<dyn Grant<T, R::Context>>>,
    client_credentials: Option<Box<dyn Grant<T, R::Context>>>,
    password: Option<Box<dyn Grant<T, R::Context>>>,
    token_exchange: Option<Box<dyn Grant<T, R::Context>>>,
    grants: Vec<Box<dyn Grant<T, R::Context>>>,
    realm: String,
    error_format: ErrorFormat,
    clock: Arc<dyn Clock>,
    max_body_bytes: usize,
    discovery_cache_control: String,
    scopes_supported: Option<Vec<String>>,
    claims_supported: Option<Vec<String>>,
    on_rotated_out_revocation: Option<Box<dyn OnRotatedOutRevocation<T, R::Context>>>,
    can_introspect: Option<Box<dyn CanIntrospect<T, R::Context>>>,
    introspection_claims: Option<Box<dyn IntrospectionClaims<T, R::Context>>>,
    dpop: Option<DpopOptions<T>>,
    signing_keys: Option<Arc<dyn SigningKeyProvider>>,
    require_oidc: bool,
    prompt_values_supported: Vec<String>,
    acr_values_supported: Option<Vec<String>>,
    user_claims: Option<Box<dyn UserClaims<T>>>,
    max_id_token_bytes: NonZeroUsize,
    end_session: Option<Box<dyn EndSession<T>>>,
    types: PhantomData<fn() -> T>,
}

impl<T: OAuth2Types, R: Resolver<T>> fmt::Debug for AuthorizationServerBuilder<T, R>
where
    R::Context: ServerContext<T>,
{
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationServerBuilder")
            .field("realm", &self.realm)
            .field("max_body_bytes", &self.max_body_bytes)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServerBuilder<T, R>
where
    R::Context: ServerContext<T>,
{
    /// Serves `authorization_code` with `grant`. The context must issue and
    /// store codes, and its token store must redeem them.
    #[must_use]
    pub fn authorization_code(mut self, grant: AuthorizationCodeGrant<T, R::Context>) -> Self
    where
        R::Context: AuthorizationCodeContext<T> + 'static,
        <R::Context as ServerContext<T>>::TokenStore: AuthorizationCodeTokenStore<T>,
    {
        let grant = Arc::new(grant);
        self.authorization_code = Some(Box::new(grant.clone()));
        self.authorization_code_grant = Some(grant);
        self
    }

    /// Serves `urn:ietf:params:oauth:grant-type:device_code` with `grant`.
    /// The context must issue and poll device authorizations, and its token
    /// store must redeem device codes.
    #[must_use]
    pub fn device_code(mut self, grant: DeviceAuthorizationGrant<T>) -> Self
    where
        R::Context: DeviceAuthorizationContext<T> + 'static,
        <R::Context as ServerContext<T>>::TokenStore: DeviceCodeTokenStore<T>,
    {
        let grant = Arc::new(grant);
        self.device_code = Some(Box::new(grant.clone()));
        self.device_authorization_grant = Some(grant);
        self
    }

    /// Decides whether the domain under a wildcard redirect URI is a public
    /// suffix, which bounds a wildcard registration to one registrant's
    /// namespace. `udibo_oauth2::public_suffix::is_public_suffix` (the
    /// `public-suffix` feature) is the bundled list. Unset, the authorize
    /// endpoint matches no wildcard registration, which suits a server that
    /// registers only literal redirect URIs.
    #[must_use]
    pub fn is_public_suffix(
        mut self,
        is_public_suffix: impl Fn(&str) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.is_public_suffix = Some(Arc::new(is_public_suffix));
        self
    }

    /// Serves `refresh_token` with `grant`. The context's token store must
    /// rotate refresh tokens.
    #[must_use]
    pub fn refresh_token(mut self, grant: RefreshTokenGrant<T, R::Context>) -> Self
    where
        R::Context: 'static,
        <R::Context as ServerContext<T>>::TokenStore: RefreshTokenStore<T>,
    {
        self.refresh_token = Some(Box::new(grant));
        self
    }

    /// Serves `client_credentials` with `grant`.
    #[must_use]
    pub fn client_credentials(mut self, grant: ClientCredentialsGrant<T>) -> Self {
        self.client_credentials = Some(Box::new(grant));
        self
    }

    /// Serves `password` with `grant`, authenticating users through the
    /// context's user service. The grant is not recommended; read
    /// [`PasswordGrant`] before enabling it.
    #[must_use]
    pub fn password(mut self, grant: PasswordGrant<T>) -> Self
    where
        R::Context: PasswordContext<T> + 'static,
    {
        self.password = Some(Box::new(grant));
        self
    }

    /// Serves `urn:ietf:params:oauth:grant-type:token-exchange` (RFC 8693)
    /// with `grant`. The context's token store must keep a token's actor
    /// and exchange link; read [`TokenExchangeGrant`] before enabling it.
    #[must_use]
    pub fn token_exchange(mut self, grant: TokenExchangeGrant<T>) -> Self {
        self.token_exchange = Some(Box::new(grant));
        self
    }

    /// Registers a grant of a type no built-in slot serves. Its
    /// [`grant_type`](Grant::grant_type) is the `grant_type` it answers;
    /// [`build`](Self::build) refuses a grant whose type has a named
    /// [`GrantType`] variant: those register through their own builder
    /// methods.
    #[must_use]
    pub fn grant(mut self, grant: impl Grant<T, R::Context> + 'static) -> Self {
        self.grants.push(Box::new(grant));
        self
    }

    /// Sets the protection space `WWW-Authenticate` challenges name.
    /// Defaults to [`DEFAULT_REALM`].
    #[must_use]
    pub fn realm(mut self, realm: impl Into<String>) -> Self {
        self.realm = realm.into();
        self
    }

    /// Sets the body format of refusals from the server's own protected
    /// resource, UserInfo, as
    /// [`ResourceServer::with_error_format`] does. The OAuth endpoints
    /// (token, revocation, introspection, device authorization, authorize,
    /// end-session, metadata and JWKS) always answer in the RFC 6749
    /// format. Defaults to [`ErrorFormat::OAuth2`].
    #[must_use]
    pub fn error_format(mut self, error_format: ErrorFormat) -> Self {
        self.error_format = error_format;
        self
    }

    /// Sets the time source for token lifetimes. Defaults to the system
    /// clock.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the largest form body an endpoint reads; a larger one is refused
    /// with 413 before the context is resolved. Defaults to
    /// [`DEFAULT_MAX_BODY_BYTES`].
    #[must_use]
    pub fn max_body_bytes(mut self, max_body_bytes: usize) -> Self {
        self.max_body_bytes = max_body_bytes;
        self
    }

    /// Sets the `Cache-Control` sent with the discovery documents. Defaults
    /// to [`DEFAULT_DISCOVERY_CACHE_CONTROL`].
    #[must_use]
    pub fn discovery_cache_control(mut self, value: impl Into<String>) -> Self {
        self.discovery_cache_control = value.into();
        self
    }

    /// Sets the scopes the server knows, unless the context sets its own.
    /// Metadata advertises them, and requests are held to them: a requested
    /// scope with a token outside the list is refused with `invalid_scope` at
    /// the authorization, device authorization and token endpoints, before
    /// the token policy decides the granted scope. Leave it unset to accept
    /// any scope the policy accepts.
    #[must_use]
    pub fn scopes_supported(mut self, scopes: Vec<String>) -> Self {
        self.scopes_supported = Some(scopes);
        self
    }

    /// Sets the claims metadata advertises, unless the context sets its own.
    #[must_use]
    pub fn claims_supported(mut self, claims: Vec<String>) -> Self {
        self.claims_supported = Some(claims);
        self
    }

    /// Ends the application's session for an OpenID Connect RP-Initiated
    /// Logout. Without it the end-session endpoint answers 404 and the
    /// discovery documents leave `end_session_endpoint` out.
    #[must_use]
    pub fn end_session(mut self, hook: impl EndSession<T> + 'static) -> Self {
        self.end_session = Some(Box::new(hook));
        self
    }

    /// Sets the hook told when revoking a rotated-out refresh token revokes
    /// its family.
    #[must_use]
    pub fn on_rotated_out_revocation(
        mut self,
        hook: impl OnRotatedOutRevocation<T, R::Context> + 'static,
    ) -> Self {
        self.on_rotated_out_revocation = Some(Box::new(hook));
        self
    }

    /// Sets the policy deciding which tokens a client may introspect.
    ///
    /// A public client (one that presented no secret) is refused with
    /// `invalid_client`, since its `client_id` alone proves nothing. Without
    /// a policy, every confidential client may introspect any token, which is
    /// what separately registered resource servers need; set one when
    /// ordinary confidential clients can reach the endpoint.
    #[must_use]
    pub fn can_introspect(mut self, policy: impl CanIntrospect<T, R::Context> + 'static) -> Self {
        self.can_introspect = Some(Box::new(policy));
        self
    }

    /// Sets the hook adding members to active introspection responses.
    #[must_use]
    pub fn introspection_claims(
        mut self,
        claims: impl IntrospectionClaims<T, R::Context> + 'static,
    ) -> Self {
        self.introspection_claims = Some(Box::new(claims));
        self
    }

    /// Accepts DPoP proofs at the token endpoint (RFC 9449). A token request
    /// with a valid proof gets a token bound to the proof key, answered with
    /// `token_type` `DPoP`; a client with
    /// [`dpop_bound_access_tokens`](crate::models::Client::dpop_bound_access_tokens)
    /// is refused any request without one. The proof's `htu` must name the
    /// context's token endpoint URL, never one built from the request's
    /// `Host`. Without this option a `DPoP` header is ignored, and a client
    /// that requires DPoP gets `server_error`. Proofs are dated by the
    /// server's clock unless `options` names its own.
    #[must_use]
    pub fn dpop(mut self, options: DpopOptions<T>) -> Self {
        self.dpop = Some(options);
        self
    }

    /// Turns on OpenID Connect: the token endpoint issues ID tokens for
    /// user-bound grants with the `openid` scope, and the JWKS, UserInfo and
    /// OpenID configuration endpoints answer. Without signing keys they
    /// answer 404 `not_found` and metadata advertises no OpenID Connect
    /// fields.
    #[must_use]
    pub fn signing_keys(mut self, signing_keys: Arc<dyn SigningKeyProvider>) -> Self {
        self.signing_keys = Some(signing_keys);
        self
    }

    /// Makes [`build`](Self::build) refuse a server without
    /// [`signing_keys`](Self::signing_keys), so a deployment that must issue
    /// ID tokens cannot start without its key.
    #[must_use]
    pub fn require_oidc(mut self) -> Self {
        self.require_oidc = true;
        self
    }

    /// Sets the `prompt` values the authorization endpoint accepts and
    /// metadata advertises. Defaults to
    /// [`DEFAULT_PROMPT_VALUES_SUPPORTED`]. A request naming another value
    /// is refused with `invalid_request`.
    #[must_use]
    pub fn prompt_values_supported(mut self, values: Vec<String>) -> Self {
        self.prompt_values_supported = values;
        self
    }

    /// Sets the authentication context class references the sign-in hook
    /// can achieve, advertised as `acr_values_supported` when OpenID Connect
    /// and the authorization code grant are on.
    #[must_use]
    pub fn acr_values_supported(mut self, values: Vec<String>) -> Self {
        self.acr_values_supported = Some(values);
        self
    }

    /// Adds claims to ID tokens and UserInfo responses, such as `name` or
    /// `email` when the scope allows. `sub` (the user's id) and the ID
    /// token's `iss`, `aud`, `iat`, `exp`, `nonce`, `auth_time` and `acr`
    /// always win over a claim of the same name.
    #[must_use]
    pub fn user_claims(mut self, claims: impl UserClaims<T> + 'static) -> Self {
        self.user_claims = Some(Box::new(claims));
        self
    }

    /// Sets the largest ID token, in bytes, the token endpoint issues. A
    /// larger one fails the token request with `server_error`, except on a
    /// refresh, where it is left out of the response and logged. Defaults to
    /// [`DEFAULT_MAX_ID_TOKEN_BYTES`].
    #[must_use]
    pub fn max_id_token_bytes(mut self, bytes: NonZeroUsize) -> Self {
        self.max_id_token_bytes = bytes;
        self
    }

    /// Builds the server.
    ///
    /// # Errors
    ///
    /// `server_error` when a grant registered with [`grant`](Self::grant)
    /// uses a built-in grant type, two grants share a grant type, the realm holds
    /// anything but printable ASCII, `max_body_bytes` is 0, or the discovery
    /// `Cache-Control` is not a valid header value, a `prompt_values_supported`
    /// or `acr_values_supported` entry is empty or holds anything but visible
    /// ASCII, or [`require_oidc`](Self::require_oidc) is set without signing
    /// keys.
    pub fn build(self) -> Result<AuthorizationServer<T, R>, OAuth2Error> {
        let mut grants: Vec<Box<dyn Grant<T, R::Context>>> = self
            .authorization_code
            .into_iter()
            .chain(self.device_code)
            .chain(self.refresh_token)
            .chain(self.client_credentials)
            .chain(self.password)
            .chain(self.token_exchange)
            .collect();
        for grant in self.grants {
            let grant_type = grant.grant_type();
            if !grant_type.is_extension() {
                return Err(config_error(format!(
                    "the extra grant \"{grant_type}\" uses a built-in grant type; register it in its own slot"
                )));
            }
            if grants.iter().any(|other| other.grant_type() == grant_type) {
                return Err(config_error(format!(
                    "two grants use the grant type \"{grant_type}\"; register one"
                )));
            }
            grants.push(grant);
        }
        grants.sort_by_key(|grant| grant_type_order(grant.grant_type()));
        if self.max_body_bytes == 0 {
            return Err(config_error(
                "max_body_bytes must be a positive integer, got 0".to_owned(),
            ));
        }
        let discovery_cache_control = HeaderValue::from_str(&self.discovery_cache_control)
            .map_err(|_| {
                config_error("discovery_cache_control must be a valid header value".to_owned())
            })?;
        if self.require_oidc && self.signing_keys.is_none() {
            return Err(config_error(
                "require_oidc is set but no signing keys were configured, so OpenID Connect is off: this server would issue no ID tokens and answer 404 from the OpenID configuration, JWKS and UserInfo endpoints. Load the signing key (SigningKey::from_jwk) and pass a provider to signing_keys, or drop require_oidc if this server is OAuth only".to_owned(),
            ));
        }
        let prompt_values_supported =
            supported_values("prompt_values_supported", self.prompt_values_supported)?;
        let acr_values_supported = self
            .acr_values_supported
            .map(|values| supported_values("acr_values_supported", values))
            .transpose()?;
        let realm = checked_realm(self.realm)?;
        let mut userinfo = ResourceServer::new(())
            .with_realm(realm.clone())?
            .with_clock(self.clock.clone())
            .with_error_format(self.error_format);
        if let Some(dpop) = &self.dpop {
            userinfo = userinfo.with_dpop(dpop.clone());
        }
        Ok(AuthorizationServer {
            resolver: self.resolver,
            grants,
            authorization_code: self.authorization_code_grant,
            device_authorization: self.device_authorization_grant,
            is_public_suffix: self.is_public_suffix,
            realm,
            clock: self.clock,
            max_body_bytes: self.max_body_bytes,
            discovery_cache_control,
            scopes_supported: self.scopes_supported,
            claims_supported: self.claims_supported,
            on_rotated_out_revocation: self.on_rotated_out_revocation,
            can_introspect: self.can_introspect,
            introspection_claims: self.introspection_claims,
            dpop: self.dpop,
            signing_keys: self.signing_keys,
            prompt_values_supported,
            acr_values_supported,
            user_claims: self.user_claims,
            max_id_token_bytes: self.max_id_token_bytes,
            userinfo,
            end_session: self.end_session,
        })
    }
}

fn supported_values(name: &str, values: Vec<String>) -> Result<Vec<String>, OAuth2Error> {
    if values
        .iter()
        .any(|value| value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_graphic()))
    {
        return Err(config_error(format!(
            "{name} entries must be non-empty strings of visible ASCII without spaces"
        )));
    }
    let mut unique: Vec<String> = Vec::with_capacity(values.len());
    for value in values {
        if !unique.contains(&value) {
            unique.push(value);
        }
    }
    Ok(unique)
}

fn grant_type_order(grant_type: &GrantType) -> usize {
    GrantType::KNOWN
        .iter()
        .position(|known| known == grant_type)
        .unwrap_or(GrantType::KNOWN.len())
}

fn config_error(description: String) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::Server, description)
}

pub(super) fn invalid_request(
    description: impl Into<std::borrow::Cow<'static, str>>,
) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidRequest, description)
}

impl<T: OAuth2Types, R: Resolver<T>> AuthorizationServer<T, R>
where
    R::Context: ServerContext<T>,
{
    /// The largest form body the server reads, in bytes. A framework adapter
    /// collecting a request body may stop one byte past it: the server
    /// answers 413 for any larger body.
    pub fn max_body_bytes(&self) -> usize {
        self.max_body_bytes
    }

    /// A builder for a server that resolves each request's context through
    /// `resolver`.
    pub fn builder(resolver: R) -> AuthorizationServerBuilder<T, R> {
        AuthorizationServerBuilder {
            resolver,
            authorization_code: None,
            authorization_code_grant: None,
            is_public_suffix: None,
            device_code: None,
            device_authorization_grant: None,
            refresh_token: None,
            client_credentials: None,
            password: None,
            token_exchange: None,
            grants: Vec::new(),
            realm: DEFAULT_REALM.to_owned(),
            error_format: ErrorFormat::OAuth2,
            clock: Arc::new(SystemClock),
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            discovery_cache_control: DEFAULT_DISCOVERY_CACHE_CONTROL.to_owned(),
            scopes_supported: None,
            claims_supported: None,
            on_rotated_out_revocation: None,
            can_introspect: None,
            introspection_claims: None,
            dpop: None,
            signing_keys: None,
            require_oidc: false,
            prompt_values_supported: DEFAULT_PROMPT_VALUES_SUPPORTED
                .iter()
                .map(|&value| value.to_owned())
                .collect(),
            acr_values_supported: None,
            user_claims: None,
            max_id_token_bytes: NonZeroUsize::new(DEFAULT_MAX_ID_TOKEN_BYTES)
                .unwrap_or(NonZeroUsize::MIN),
            end_session: None,
            types: PhantomData,
        }
    }

    /// Whether OpenID Connect is on: whether signing keys are configured.
    pub fn is_oidc_enabled(&self) -> bool {
        self.signing_keys.is_some()
    }

    /// The signing keys ID tokens and the JWKS endpoint use, when OpenID
    /// Connect is on.
    pub fn signing_keys(&self) -> Option<&dyn SigningKeyProvider> {
        self.signing_keys.as_deref()
    }

    /// The resolver each request's context comes from.
    pub fn resolver(&self) -> &R {
        &self.resolver
    }

    /// The protection space `WWW-Authenticate` challenges name.
    pub fn realm(&self) -> &str {
        &self.realm
    }

    /// The registered grant types, in registration order.
    pub fn grant_types(&self) -> impl Iterator<Item = &GrantType> {
        self.grants.iter().map(|grant| grant.grant_type())
    }

    fn grant(&self, grant_type: &GrantType) -> Option<&dyn Grant<T, R::Context>> {
        self.grants
            .iter()
            .find(|grant| grant.grant_type() == grant_type)
            .map(|grant| &**grant)
    }

    /// Resolves the context for `request`.
    ///
    /// # Errors
    ///
    /// The resolver's error, converted as a store error is: an
    /// `OAuth2Error` it returns is answered as itself, anything else as
    /// `server_error`.
    pub async fn context(&self, request: &Request) -> Result<R::Context, OAuth2Error> {
        Ok(self.resolver.resolve(&head_of(request)).await?)
    }

    /// The token response body for `issued`: `DPoP` for a token bound to a
    /// key, otherwise `Bearer`, with `expires_in` the time left until the
    /// stored expiry rounded to the nearest second (left out for a token
    /// with none), and the refresh token and scope when present.
    pub fn bearer_token(&self, issued: &IssuedToken<T>) -> TokenResponse {
        let token = issued.token();
        TokenResponse {
            token_type: if token.confirmation.is_some() {
                TokenType::DPoP
            } else {
                TokenType::Bearer
            },
            issued_token_type: None,
            access_token: token.access_token.clone(),
            expires_in: token
                .access_token_expires_at
                .map(|expires_at| seconds_until(self.clock.now(), expires_at)),
            refresh_token: issued
                .refresh_token()
                .map(|refresh| refresh.refresh_token.clone())
                .filter(|refresh| !refresh.expose_secret().is_empty()),
            scope: token.scope.as_ref().map(ToString::to_string),
            id_token: None,
        }
    }

    /// Handles a token request (`POST /token`), answering any failure as an
    /// error response.
    ///
    /// A malformed request (wrong method, a content type other than
    /// `application/x-www-form-urlencoded`, no `grant_type`, or a repeated
    /// single-valued parameter) is a 400 `invalid_request`. A `grant_type`
    /// with no registered grant is `unsupported_grant_type`, checked before
    /// client authentication; a client not registered for the grant is
    /// `unauthorized_client`. A body over the server's `max_body_bytes` is a
    /// 413 `invalid_request`, refused before the context is resolved.
    pub async fn handle_token_request(&self, request: &Request) -> Response {
        self.try_handle_token_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_token_request`](Self::handle_token_request), returning a
    /// failure as the error, with the headers its response needs.
    ///
    /// # Errors
    ///
    /// The OAuth 2.0 error the request is answered with.
    pub async fn try_handle_token_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.token_request(request)
            .await
            .map_err(|error| self.prepare_client_auth_error(request, error))
    }

    async fn token_request(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let form = self.read_form(request)?;
        assert_singletons(&form, &["client_id", "client_secret", "grant_type"])?;
        let grant = form
            .get("grant_type")
            .and_then(|grant_type| grant_type.parse::<GrantType>().ok())
            .and_then(|grant_type| self.grant(&grant_type));
        if let Some(grant) = grant {
            assert_singletons(&form, grant.singleton_parameters())?;
        }
        let context = self.context(request).await?;
        if !form.has("grant_type") {
            return Err(invalid_request("grant_type parameter required"));
        }
        let grant = grant.ok_or_else(|| {
            OAuth2Error::new(ErrorCode::UnsupportedGrantType, "invalid grant_type")
        })?;
        let refresh = *grant.grant_type() == GrantType::RefreshToken;
        let step = ResponseStep {
            server: self,
            context: &context,
            refresh,
            issues_id_token: grant.issues_id_token(),
            id_token: std::sync::Mutex::new(None),
        };
        let token_request = TokenRequest::new(request, &form).with_prepare(&step);
        let client = grant.authenticate_client(&token_request, &context).await?;
        assert_grant_authorized(&client.client, grant.grant_type())?;
        self.assert_scope_supported(
            super::grants::parse_scope(form.get("scope"))?.as_ref(),
            &context,
        )?;
        let binding = self
            .token_request_binding(request, &client.client, &context)
            .await?;
        let issued = grant
            .token(&token_request, &context, &client, binding.as_ref())
            .await?;
        assert_bound(
            &issued,
            &client.client,
            binding.as_ref(),
            &context,
            grant.grant_type(),
        )
        .await?;
        let mut body = self.bearer_token(&issued);
        body.issued_token_type = grant
            .issued_token_type()
            .filter(|issued| !issued.is_empty())
            .map(str::to_owned);
        let prepared = step
            .id_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        body.id_token = match prepared {
            Some((basis, id_token)) if basis == IdTokenBasis::of(issued.token()) => id_token,
            _ => step.build(issued.token()).await?,
        };
        Ok(no_store(json_response(StatusCode::OK, &body)?))
    }

    /// Refuses a requested scope with a token outside the scopes the server
    /// supports for this request, when it names any.
    fn assert_scope_supported(
        &self,
        scope: Option<&Scope>,
        context: &R::Context,
    ) -> Result<(), OAuth2Error> {
        let Some(supported) = context
            .scopes_supported()
            .or(self.scopes_supported.as_deref())
        else {
            return Ok(());
        };
        let Some(scope) = scope else {
            return Ok(());
        };
        match scope
            .tokens()
            .find(|token| !supported.iter().any(|known| known == token))
        {
            Some(token) => Err(OAuth2Error::new(
                ErrorCode::InvalidScope,
                format!("unsupported scope: {token}"),
            )),
            None => Ok(()),
        }
    }

    async fn token_request_binding(
        &self,
        request: &Request,
        client: &T::Client,
        context: &R::Context,
    ) -> Result<Option<TokenBinding>, OAuth2Error> {
        let Some(dpop) = &self.dpop else {
            if client.dpop_bound_access_tokens() {
                return Err(OAuth2Error::new(
                    ErrorCode::Server,
                    "client requires DPoP but the server has no dpop option",
                ));
            }
            return Ok(None);
        };
        let configured = endpoint_url(context, Endpoint::Token).ok_or_else(|| {
            OAuth2Error::new(
                ErrorCode::Server,
                "DPoP needs a resolved token endpoint URL",
            )
        })?;
        // An unparsable endpoint matches no proof's htu, as in TypeScript.
        let url = Url::parse(&configured)
            .or_else(|_| Url::parse("about:invalid"))
            .map_err(OAuth2Error::unexpected)?;
        let nonce_required = match dpop.nonce() {
            Some(nonce) => nonce.required(Some(client)).await?,
            None => false,
        };
        let target = DpopProofTarget::new(&Method::POST, &url).with_nonce_required(nonce_required);
        let proof = verify_with_clock(request.headers(), &target, dpop, &*self.clock).await?;
        if let Some(proof) = proof {
            return Ok(Some(TokenBinding::new(TokenConfirmation {
                jkt: proof.jkt,
            })));
        }
        if client.dpop_bound_access_tokens() {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidDpopProof,
                "DPoP proof required",
            ));
        }
        Ok(None)
    }

    /// Handles a revocation request (`POST /revoke`, RFC 7009), answering
    /// any failure as an error response.
    ///
    /// The client must authenticate, and **can revoke only its own tokens**
    /// (RFC 7009 section 2.1): a token issued to another client is left
    /// alone. A refresh token that rotation already replaced revokes its
    /// family, as does one a concurrent rotation claimed first, so a
    /// sign-out that races the client's own refresh still ends the session;
    /// the server then calls the
    /// [`on_rotated_out_revocation`](AuthorizationServerBuilder::on_rotated_out_revocation)
    /// hook.
    ///
    /// Answers 200 for any token, even an unknown, revoked or foreign one
    /// (RFC 7009 section 2.2). A malformed request (wrong method or content
    /// type, no `token`, or a repeated `token`, `token_type_hint`,
    /// `client_id` or `client_secret`) is a 400 `invalid_request`.
    /// `token_type_hint` orders the lookup without restricting it.
    pub async fn handle_revocation_request(&self, request: &Request) -> Response {
        self.try_handle_revocation_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_revocation_request`](Self::handle_revocation_request),
    /// returning a failure as the error, with the headers its response
    /// needs.
    ///
    /// # Errors
    ///
    /// The OAuth 2.0 error the request is answered with.
    pub async fn try_handle_revocation_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.revocation_request(request)
            .await
            .map_err(|error| self.prepare_client_auth_error(request, error))
    }

    async fn revocation_request(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let form = self.read_form(request)?;
        assert_singletons(
            &form,
            &["client_id", "client_secret", "token", "token_type_hint"],
        )?;
        let context = self.context(request).await?;
        let presented = extract_client_credentials(request.headers(), &form)?;
        let client = authenticate_client_credentials(&presented, context.client_service())
            .await?
            .client;
        let token = form
            .get("token")
            .ok_or_else(|| invalid_request("token parameter required"))?;
        let refresh_first = form.get("token_type_hint") == Some("refresh_token");
        fixed_answer(self.revoke(&context, token, refresh_first, &client).await)?;
        http::Response::builder()
            .status(StatusCode::OK)
            .body(Bytes::new())
            .map_err(OAuth2Error::unexpected)
    }

    async fn revoke(
        &self,
        context: &R::Context,
        token: &str,
        refresh_first: bool,
        client: &T::Client,
    ) -> Result<(), OAuth2Error> {
        let store = context.token_store();
        match resolve_token(store, token, refresh_first).await? {
            None => {
                self.revoke_rotated_out_family(context, token, client)
                    .await?
            }
            Some(resolved) if resolved.token().client.id() == client.id() => {
                let token_type = resolved.token_type();
                let revoked = store.revoke(token, token_type).await?;
                if !revoked && token_type == TokenTypeHint::RefreshToken {
                    self.revoke_rotated_out_family(context, token, client)
                        .await?;
                }
            }
            Some(_) => {}
        }
        Ok(())
    }

    async fn revoke_rotated_out_family(
        &self,
        context: &R::Context,
        value: &str,
        client: &T::Client,
    ) -> Result<(), OAuth2Error> {
        if crate::secret::is_secret_placeholder(value) {
            return Ok(());
        }
        let store = context.token_store();
        let Some(rotated_out) = store.get_revoked_refresh_token(value).await? else {
            return Ok(());
        };
        let (Some(_), Some(family_id)) = (
            rotated_out.rotated_at,
            rotated_out.family_id.as_ref().filter(|id| !id.is_empty()),
        ) else {
            return Ok(());
        };
        if rotated_out.token.client.id() != client.id() {
            return Ok(());
        }
        let family_revoked = store.revoke_family(family_id).await?;
        if let Some(hook) = &self.on_rotated_out_revocation {
            let event = RotatedOutRevocation {
                family_id: family_id.clone(),
                client: rotated_out.token.client.clone(),
                user: rotated_out.token.user.clone(),
                family_revoked,
            };
            if let Err(error) = hook.on_rotated_out_revocation(&event, context).await {
                tracing::error!(%error, "on_rotated_out_revocation hook failed");
            }
        }
        Ok(())
    }

    /// Handles an introspection request (`POST /introspect`, RFC 7662),
    /// answering any failure as an error response.
    ///
    /// The client must authenticate; the
    /// [`can_introspect`](AuthorizationServerBuilder::can_introspect) policy
    /// decides which tokens it may inspect. Access and refresh tokens both
    /// introspect, with `token_type_hint` ordering the lookup. An unknown,
    /// expired (`spec/expiry.yaml`) or refused token answers only
    /// `{"active": false}`. An active access token states `token_type`
    /// (`Bearer` or `DPoP`); a refresh token states none, and its `exp` is
    /// the refresh token's own. A token with a user states its
    /// [`id`](User::id) as `sub` and its username; one without
    /// states neither, and `client_id` identifies it.
    pub async fn handle_introspection_request(&self, request: &Request) -> Response {
        self.try_handle_introspection_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_introspection_request`](Self::handle_introspection_request),
    /// returning a failure as the error, with the headers its response
    /// needs.
    ///
    /// # Errors
    ///
    /// The OAuth 2.0 error the request is answered with.
    pub async fn try_handle_introspection_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.introspection_request(request)
            .await
            .map_err(|error| self.prepare_client_auth_error(request, error))
    }

    async fn introspection_request(&self, request: &Request) -> Result<Response, OAuth2Error> {
        let form = self.read_form(request)?;
        assert_singletons(
            &form,
            &["client_id", "client_secret", "token", "token_type_hint"],
        )?;
        let context = self.context(request).await?;
        let presented = extract_client_credentials(request.headers(), &form)?;
        let authenticated =
            authenticate_client_credentials(&presented, context.client_service()).await?;
        if authenticated.method == ClientAuthMethod::None {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidClient,
                "a public client cannot introspect tokens",
            ));
        }
        let value = form
            .get("token")
            .ok_or_else(|| invalid_request("token parameter required"))?;
        let client = authenticated.client;
        let refresh_first = form.get("token_type_hint") == Some("refresh_token");
        let body = fixed_answer(
            self.introspect(&client, value, refresh_first, &context)
                .await,
        )?
        .flatten()
        .unwrap_or_else(|| serde_json::json!({ "active": false }));
        Ok(no_store(json_response(StatusCode::OK, &body)?))
    }

    async fn introspect(
        &self,
        client: &T::Client,
        value: &str,
        refresh_first: bool,
        context: &R::Context,
    ) -> Result<Option<serde_json::Value>, OAuth2Error> {
        let mut result = resolve_token(context.token_store(), value, refresh_first).await?;
        if let Some(Resolved::Refresh(pair)) = &mut result
            && pair.refresh_scope.is_some()
        {
            pair.token.scope.clone_from(&pair.refresh_scope);
        }
        match result {
            Some(resolved) if self.is_active(client, &resolved, context).await? => {
                Ok(Some(self.introspection(&resolved, context).await?))
            }
            _ => Ok(None),
        }
    }

    async fn is_active(
        &self,
        client: &T::Client,
        resolved: &Resolved<T>,
        context: &R::Context,
    ) -> Result<bool, OAuth2Error> {
        let expired = resolved.expires_at().is_some_and(|expires_at| {
            is_stored_expired(self.clock.now(), expires_at, Duration::ZERO)
        });
        if expired {
            return Ok(false);
        }
        match &self.can_introspect {
            Some(policy) => policy
                .can_introspect(client, resolved.token(), resolved.token_type(), context)
                .await
                .map_err(OAuth2Error::from),
            None => Ok(true),
        }
    }

    async fn introspection(
        &self,
        resolved: &Resolved<T>,
        context: &R::Context,
    ) -> Result<serde_json::Value, OAuth2Error> {
        let token = resolved.token();
        let mut response = IntrospectionResponse {
            active: true,
            client_id: Some(token.client.id().to_owned()),
            ..IntrospectionResponse::default()
        };
        if resolved.token_type() == TokenTypeHint::AccessToken {
            response.token_type = Some(
                if token.confirmation.is_some() {
                    "DPoP"
                } else {
                    "Bearer"
                }
                .to_owned(),
            );
        }
        response.aud = token.resource.clone().map(Audience::One);
        response.act = token.actor.clone();
        response.cnf = token.confirmation.clone();
        response.scope = token.scope.as_ref().map(ToString::to_string);
        response.iss = context
            .issuer()
            .filter(|issuer| !issuer.is_empty())
            .map(str::to_owned);
        if let Some(user) = &token.user {
            response.sub = Some(user.id().into_owned());
            response.username = user
                .username()
                .filter(|username| !username.is_empty())
                .map(Cow::into_owned);
        }
        let mut body = match serde_json::to_value(&response).map_err(OAuth2Error::unexpected)? {
            serde_json::Value::Object(body) => body,
            _ => serde_json::Map::new(),
        };
        if let Some(expires_at) = resolved.expires_at() {
            body.insert("exp".to_owned(), epoch_seconds_of(expires_at).into());
        }
        if let Some(claims) = &self.introspection_claims {
            let reserved: &[&str] = if token.user.is_some() {
                &["act", "cnf"]
            } else {
                &["sub", "username", "act", "cnf"]
            };
            for (name, value) in claims.introspection_claims(token, context).await? {
                if !reserved.contains(&name.as_str()) {
                    body.entry(name).or_insert(value);
                }
            }
        }
        Ok(serde_json::Value::Object(body))
    }

    /// The authorization server metadata (RFC 8414) for `context`: its
    /// endpoints, grant types and capabilities, as `spec/metadata.yaml`
    /// lists them.
    ///
    /// # Errors
    ///
    /// `server_error` when the context has no issuer, which RFC 8414 makes
    /// required.
    pub fn metadata(
        &self,
        context: &R::Context,
    ) -> Result<AuthorizationServerMetadata, OAuth2Error> {
        let issuer = context
            .issuer()
            .filter(|issuer| !issuer.is_empty())
            .ok_or_else(|| {
                OAuth2Error::new(
                    ErrorCode::Server,
                    "issuer must be configured to serve authorization server metadata (RFC 8414)",
                )
            })?;
        let has = |grant_type: GrantType| self.grant_types().any(|name| *name == grant_type);
        let has_code_grant = has(GrantType::AuthorizationCode);
        let url = |endpoint| endpoint_url::<T>(context, endpoint);
        let mut metadata = AuthorizationServerMetadata::new(issuer);
        metadata.authorization_endpoint = url(Endpoint::Authorization);
        metadata.token_endpoint = url(Endpoint::Token);
        metadata.revocation_endpoint = url(Endpoint::Revocation);
        metadata.introspection_endpoint = url(Endpoint::Introspection);
        if has(GrantType::DeviceCode)
            || context
                .endpoints()
                .device_authorization
                .as_deref()
                .is_some_and(|url| !url.is_empty())
        {
            metadata.device_authorization_endpoint = url(Endpoint::DeviceAuthorization);
        }
        metadata.grant_types_supported = Some(
            self.grant_types()
                .map(|name| name.as_str().to_owned())
                .collect(),
        );
        metadata.token_endpoint_auth_methods_supported = Some(
            ["client_secret_basic", "client_secret_post", "none"]
                .map(str::to_owned)
                .to_vec(),
        );
        let challenge_methods: Vec<String> = self
            .authorization_code
            .iter()
            .flat_map(|grant| grant.challenge_methods().names())
            .map(str::to_owned)
            .collect();
        if !challenge_methods.is_empty() {
            metadata.code_challenge_methods_supported = Some(challenge_methods);
        }
        metadata.response_types_supported = Some(if has_code_grant {
            vec!["code".to_owned()]
        } else {
            Vec::new()
        });
        if has_code_grant {
            metadata.authorization_response_iss_parameter_supported = Some(true);
            metadata.prompt_values_supported = Some(self.prompt_values_supported.clone());
            metadata.request_parameter_supported = Some(false);
            metadata.request_uri_parameter_supported = Some(false);
        }
        metadata.scopes_supported = context
            .scopes_supported()
            .map(<[String]>::to_vec)
            .or_else(|| self.scopes_supported.clone());
        metadata.claims_supported = context
            .claims_supported()
            .map(<[String]>::to_vec)
            .or_else(|| self.claims_supported.clone());
        if self.dpop.is_some() {
            metadata.dpop_signing_alg_values_supported = Some(
                DPOP_SIGNING_ALGORITHMS
                    .iter()
                    .map(|&algorithm| algorithm.to_owned())
                    .collect(),
            );
        }
        if let Some(signing_keys) = &self.signing_keys {
            metadata.jwks_uri = url(Endpoint::Jwks);
            metadata.userinfo_endpoint = url(Endpoint::Userinfo);
            metadata.id_token_signing_alg_values_supported = Some(
                signing_keys
                    .signing_algorithms()
                    .iter()
                    .map(|alg| alg.as_str().to_owned())
                    .collect(),
            );
            metadata.subject_types_supported = Some(vec!["public".to_owned()]);
            if self.end_session.is_some() {
                metadata.end_session_endpoint = url(Endpoint::EndSession);
            }
            if has_code_grant {
                metadata.acr_values_supported = self
                    .acr_values_supported
                    .clone()
                    .filter(|values| !values.is_empty());
            }
        }
        for field in [
            &mut metadata.grant_types_supported,
            &mut metadata.scopes_supported,
            &mut metadata.claims_supported,
            &mut metadata.prompt_values_supported,
            &mut metadata.id_token_signing_alg_values_supported,
        ] {
            if field.as_ref().is_some_and(Vec::is_empty) {
                *field = None;
            }
        }
        Ok(metadata)
    }

    /// Handles a metadata request
    /// (`GET /.well-known/oauth-authorization-server`, RFC 8414), with the
    /// configured discovery `Cache-Control`.
    pub async fn handle_metadata_request(&self, request: &Request) -> Response {
        self.try_handle_metadata_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_metadata_request`](Self::handle_metadata_request), returning
    /// a failure as the error.
    ///
    /// # Errors
    ///
    /// `server_error` when the context has no issuer, or any error the
    /// resolver returns.
    pub async fn try_handle_metadata_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        let context = self.context(request).await?;
        let metadata = self.metadata(&context)?;
        let mut response = json_response(StatusCode::OK, &metadata)?;
        response
            .headers_mut()
            .insert(CACHE_CONTROL, self.discovery_cache_control.clone());
        Ok(response)
    }

    /// Handles an OpenID Connect discovery request
    /// (`GET /.well-known/openid-configuration`): the same document as
    /// [`handle_metadata_request`](Self::handle_metadata_request), answered
    /// 404 `not_found` when OpenID Connect is off, so a relying party fails
    /// fast instead of reading a document missing its required members.
    pub async fn handle_oidc_metadata_request(&self, request: &Request) -> Response {
        self.try_handle_oidc_metadata_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_oidc_metadata_request`](Self::handle_oidc_metadata_request),
    /// returning a failure as the error.
    ///
    /// # Errors
    ///
    /// `not_found` when OpenID Connect is off, and the errors of
    /// [`try_handle_metadata_request`](Self::try_handle_metadata_request).
    pub async fn try_handle_oidc_metadata_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        self.assert_oidc_enabled()?;
        self.try_handle_metadata_request(request).await
    }

    /// Handles a JWKS request (`GET /jwks`): the public keys ID tokens and
    /// JWT access tokens verify against, cacheable for five minutes.
    /// Answers 404 `not_found` when OpenID Connect is off.
    pub async fn handle_jwks_request(&self, request: &Request) -> Response {
        self.try_handle_jwks_request(request)
            .await
            .unwrap_or_else(|error| error_response(&error))
    }

    /// [`handle_jwks_request`](Self::handle_jwks_request), returning a failure
    /// as the error.
    ///
    /// # Errors
    ///
    /// `not_found` when OpenID Connect is off, and any error the signing key
    /// provider returns.
    pub async fn try_handle_jwks_request(
        &self,
        _request: &Request,
    ) -> Result<Response, OAuth2Error> {
        let signing_keys = self.assert_oidc_enabled()?;
        let jwks = signing_keys.public_jwks().await?;
        let mut response = json_response(StatusCode::OK, &jwks)?;
        response.headers_mut().insert(
            CACHE_CONTROL,
            HeaderValue::from_static("public, max-age=300"),
        );
        Ok(response)
    }

    /// The OpenID Connect ID token for `token`, or `None` when OpenID
    /// Connect is off, the token has no user, its scope lacks `openid`, or
    /// the context has no issuer. Its `aud` is the client id, it expires an
    /// hour after issue, `nonce` is the token's own, and `auth_time` and
    /// `acr` come from the token's recorded authentication context,
    /// whatever [`user_claims`](AuthorizationServerBuilder::user_claims)
    /// returns.
    ///
    /// # Errors
    ///
    /// `server_error` when the token is longer than `max_id_token_bytes` or
    /// the client's algorithm has no current key, and any error the signing
    /// keys or claims hook returns.
    pub async fn id_token(
        &self,
        token: &Token<T>,
        context: &R::Context,
    ) -> Result<Option<String>, OAuth2Error> {
        let Some((id_token, alg)) = self.sign_id_token(token, context).await? else {
            return Ok(None);
        };
        assert_token_within_budget(
            &id_token,
            alg,
            Some(self.max_id_token_bytes),
            &TokenBudget {
                kind: "ID token",
                client_id: token.client.id(),
                option: "max_id_token_bytes",
                advice: "raise max_id_token_bytes for clients that keep ID tokens out of cookies",
            },
        )?;
        Ok(Some(id_token))
    }

    async fn refreshed_id_token(
        &self,
        token: &Token<T>,
        context: &R::Context,
    ) -> Result<Option<String>, OAuth2Error> {
        let Some((id_token, alg)) = self.sign_id_token(token, context).await? else {
            return Ok(None);
        };
        if id_token.len() <= self.max_id_token_bytes.get() {
            return Ok(Some(id_token));
        }
        tracing::error!(
            "left the {alg} ID token for client {} out of a refresh response: it is {} bytes, over the {}-byte max_id_token_bytes budget",
            token.client.id(),
            id_token.len(),
            self.max_id_token_bytes
        );
        Ok(None)
    }

    async fn sign_id_token(
        &self,
        token: &Token<T>,
        context: &R::Context,
    ) -> Result<Option<(String, crate::models::SigningAlgorithm)>, OAuth2Error> {
        let issuer = context.issuer().filter(|issuer| !issuer.is_empty());
        let (Some(signing_keys), Some(user), Some(issuer)) =
            (&self.signing_keys, &token.user, issuer)
        else {
            return Ok(None);
        };
        if !has_openid(token.scope.as_ref()) {
            return Ok(None);
        }
        let key = client_signing_key(
            signing_keys.as_ref(),
            token.client.id(),
            token.client.id_token_signed_response_alg(),
            "ID tokens",
        )
        .await?;
        let now = epoch_seconds(self.clock.as_ref());
        let event = token.authentication_context.as_ref();
        let mut claims = self
            .oidc_claims(user, token.scope.as_ref(), &token.client, event)
            .await?;
        claims.insert("iss".into(), issuer.into());
        claims.insert("aud".into(), token.client.id().into());
        claims.insert("iat".into(), now.into());
        claims.insert(
            "exp".into(),
            now.saturating_add(ID_TOKEN_LIFETIME_SECONDS).into(),
        );
        match token.nonce.as_deref().filter(|nonce| !nonce.is_empty()) {
            Some(nonce) => claims.insert("nonce".into(), nonce.into()),
            None => claims.remove("nonce"),
        };
        match event.and_then(|event| event.auth_time) {
            Some(auth_time) => claims.insert("auth_time".into(), auth_time.into()),
            None => claims.remove("auth_time"),
        };
        match event.and_then(|event| event.acr.as_deref()) {
            Some(acr) => claims.insert("acr".into(), acr.into()),
            None => claims.remove("acr"),
        };
        with_actor(&mut claims, token.actor.as_ref())?;
        let id_token = key.sign_jwt(&claims, &serde_json::Map::new())?;
        Ok(Some((id_token, key.alg())))
    }

    async fn oidc_claims(
        &self,
        user: &T::User,
        scope: Option<&Scope>,
        client: &T::Client,
        authentication_context: Option<&crate::models::AuthenticationContext>,
    ) -> Result<serde_json::Map<String, serde_json::Value>, OAuth2Error> {
        let mut claims = match &self.user_claims {
            Some(hook) => {
                hook.user_claims(user, scope, client, authentication_context)
                    .await?
            }
            None => serde_json::Map::new(),
        };
        claims.insert("sub".into(), subject_of(user)?.into());
        Ok(claims)
    }

    /// Handles an OpenID Connect UserInfo request (`GET` or `POST
    /// /userinfo`): checks the access token as a resource server would and
    /// answers `sub` plus the
    /// [`user_claims`](AuthorizationServerBuilder::user_claims), uncached.
    ///
    /// Failures follow RFC 6750 section 3.1: no token is a 401 with a bare
    /// challenge, an unknown or expired one a 401 `invalid_token`, and a
    /// valid token without the `openid` scope a 403 `insufficient_scope`
    /// challenging for `scope="openid"`. With DPoP, proofs must name the
    /// context's UserInfo URL.
    pub async fn handle_userinfo_request(&self, request: &Request) -> Response {
        self.try_handle_userinfo_request(request)
            .await
            .unwrap_or_else(|error| self.userinfo.error_response(&error))
    }

    /// [`handle_userinfo_request`](Self::handle_userinfo_request), returning
    /// a failure as the error, with its `WWW-Authenticate` challenge.
    ///
    /// # Errors
    ///
    /// The errors described for
    /// [`handle_userinfo_request`](Self::handle_userinfo_request), and any
    /// error the resolver or claims hook returns.
    pub async fn try_handle_userinfo_request(
        &self,
        request: &Request,
    ) -> Result<Response, OAuth2Error> {
        let context = self.context(request).await?;
        let dpop_url =
            endpoint_url::<T>(&context, Endpoint::Userinfo).and_then(|url| Url::parse(&url).ok());
        let authenticated = self
            .userinfo
            .authenticate_in(request, &context, dpop_url)
            .await?;
        let openid: Scope = "openid".parse()?;
        self.userinfo.assert_scope(authenticated.scope(), &openid)?;
        let Some(user) = authenticated.user() else {
            return Err(self.userinfo.challenge(OAuth2Error::new(
                ErrorCode::InvalidToken,
                "access token has no resource owner",
            )));
        };
        let mut claims = self
            .oidc_claims(
                user,
                authenticated.scope(),
                authenticated.client(),
                authenticated.token.authentication_context.as_ref(),
            )
            .await?;
        with_actor(&mut claims, authenticated.token.actor.as_ref())?;
        let mut response = json_response(StatusCode::OK, &claims)?;
        response
            .headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
        Ok(response)
    }

    fn assert_oidc_enabled(&self) -> Result<&dyn SigningKeyProvider, OAuth2Error> {
        self.signing_keys
            .as_deref()
            .ok_or_else(|| OAuth2Error::new(ErrorCode::NotFound, "OIDC issuance is not enabled"))
    }

    fn check_body_size(&self, request: &Request) -> Result<(), OAuth2Error> {
        if request.body().len() > self.max_body_bytes {
            return Err(invalid_request(format!(
                "request body exceeds {} bytes",
                self.max_body_bytes
            ))
            .with_status(StatusCode::PAYLOAD_TOO_LARGE));
        }
        Ok(())
    }

    fn read_form(&self, request: &Request) -> Result<Form, OAuth2Error> {
        if !request
            .method()
            .as_str()
            .eq_ignore_ascii_case(Method::POST.as_str())
        {
            return Err(invalid_request("method must be POST"));
        }
        let content_type = header_text(request.headers(), CONTENT_TYPE).unwrap_or_default();
        if !content_type.contains(FORM_CONTENT_TYPE) {
            return Err(invalid_request(
                "content-type header must be application/x-www-form-urlencoded",
            ));
        }
        self.check_body_size(request)?;
        if extract_essence(&content_type).as_deref() != Some(FORM_CONTENT_TYPE) {
            return Err(invalid_request(
                "body must be application/x-www-form-urlencoded",
            ));
        }
        Ok(Form::parse(request.body()))
    }

    fn prepare_client_auth_error(&self, request: &Request, error: OAuth2Error) -> OAuth2Error {
        let error = error
            .with_header(CACHE_CONTROL, HeaderValue::from_static("no-store"))
            .with_header(PRAGMA, HeaderValue::from_static("no-cache"));
        let sent_authorization =
            header_text(request.headers(), AUTHORIZATION).is_some_and(|value| !value.is_empty());
        if error.status() != StatusCode::UNAUTHORIZED || !sent_authorization {
            return error;
        }
        match HeaderValue::from_str(&format!("Basic realm={}", quote_realm(&self.realm))) {
            Ok(challenge) => error.with_header(WWW_AUTHENTICATE, challenge),
            Err(_) => error,
        }
    }
}

const HTTP_WHITESPACE: [char; 4] = [' ', '\t', '\n', '\r'];

/// The essence of the MIME type a `Content-Type` value names, by the Fetch
/// standard's "extract a MIME type": the last entry of the comma-separated
/// list that parses and is not `*/*`, lowercased.
fn extract_essence(value: &str) -> Option<String> {
    let mut essence = None;
    for entry in split_outside_quotes(value) {
        if let Some(parsed) = mime_essence(entry)
            && parsed != "*/*"
        {
            essence = Some(parsed);
        }
    }
    essence
}

fn split_outside_quotes(value: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, c) in value.char_indices() {
        if escaped {
            escaped = false;
        } else if quoted && c == '\\' {
            escaped = true;
        } else if c == '"' {
            quoted = !quoted;
        } else if c == ',' && !quoted {
            entries.push(value.get(start..index).unwrap_or_default());
            start = index + 1;
        }
    }
    entries.push(value.get(start..).unwrap_or_default());
    entries
}

fn mime_essence(entry: &str) -> Option<String> {
    let entry = entry.trim_matches(HTTP_WHITESPACE);
    let (kind, rest) = entry.split_once('/')?;
    let subtype = rest.split(';').next()?.trim_end_matches(HTTP_WHITESPACE);
    let is_token = |text: &str| {
        !text.is_empty()
            && text
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "!#$%&'*+-.^_`|~".contains(c))
    };
    (is_token(kind) && is_token(subtype)).then(|| format!("{kind}/{subtype}").to_ascii_lowercase())
}

fn assert_singletons(form: &Form, parameters: &[&str]) -> Result<(), OAuth2Error> {
    match parameters.iter().find(|name| form.count(name) > 1) {
        Some(name) => Err(invalid_request(format!(
            "{name} parameter must not be repeated"
        ))),
        None => Ok(()),
    }
}

fn assert_grant_authorized(
    client: &impl Client,
    grant_type: &GrantType,
) -> Result<(), OAuth2Error> {
    if client.grants().contains(grant_type) {
        Ok(())
    } else {
        Err(OAuth2Error::new(
            ErrorCode::UnauthorizedClient,
            format!("client is not authorized to use the {grant_type} grant type"),
        ))
    }
}

async fn assert_bound<T: OAuth2Types, C: ServerContext<T>>(
    issued: &IssuedToken<T>,
    client: &T::Client,
    binding: Option<&TokenBinding>,
    context: &C,
    grant_type: &GrantType,
) -> Result<(), OAuth2Error> {
    let jkt = binding
        .and_then(|binding| binding.confirmation.as_ref())
        .map(|confirmation| confirmation.jkt.as_str());
    let token = issued.token();
    let Some(confirmation) = &token.confirmation else {
        if jkt.is_none() || !client.dpop_bound_access_tokens() {
            return Ok(());
        }
        revoke_unbound(token, context).await;
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "grant did not bind the token to the DPoP key",
        ));
    };
    let store = context.token_store();
    let stored = store.get_token(token.access_token.expose_secret()).await?;
    let stored_refresh = match issued.refresh_token() {
        Some(refresh) => Some(
            store
                .get_refresh_token(refresh.refresh_token.expose_secret())
                .await?,
        ),
        None => None,
    };

    let missing = stored.is_none() || matches!(stored_refresh, Some(None));
    let changed = Some(confirmation.jkt.as_str()) != jkt
        || stored.as_ref().is_some_and(|stored| jkt_of(stored) != jkt)
        || stored_refresh
            .flatten()
            .is_some_and(|stored| jkt_of(&stored.token) != jkt);
    if missing || changed {
        revoke_unbound(token, context).await;
        if !changed
            && matches!(
                grant_type,
                GrantType::AuthorizationCode | GrantType::RefreshToken | GrantType::TokenExchange
            )
        {
            tracing::warn!(
                "a new DPoP-bound token was gone when read back: it was revoked, as a replay does, or the token store lost it"
            );
            return Err(OAuth2Error::new(
                ErrorCode::InvalidGrant,
                "grant was revoked",
            ));
        }
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            "token storage did not preserve the DPoP binding",
        ));
    }
    Ok(())
}

fn jkt_of<T: OAuth2Types>(token: &Token<T>) -> Option<&str> {
    token
        .confirmation
        .as_ref()
        .map(|confirmation| confirmation.jkt.as_str())
}

async fn revoke_unbound<T: OAuth2Types, C: ServerContext<T>>(token: &Token<T>, context: &C) {
    if let Err(error) = context
        .token_store()
        .revoke(
            token.access_token.expose_secret(),
            TokenTypeHint::AccessToken,
        )
        .await
    {
        tracing::error!(%error, "could not revoke a token refused for its DPoP binding");
    }
}

enum Resolved<T: OAuth2Types> {
    Access(Token<T>),
    Refresh(RefreshToken<T>),
}

impl<T: OAuth2Types> Resolved<T> {
    fn token(&self) -> &Token<T> {
        match self {
            Self::Access(token) => token,
            Self::Refresh(refresh) => &refresh.token,
        }
    }

    fn token_type(&self) -> TokenTypeHint {
        match self {
            Self::Access(_) => TokenTypeHint::AccessToken,
            Self::Refresh(_) => TokenTypeHint::RefreshToken,
        }
    }

    fn expires_at(&self) -> Option<SystemTime> {
        match self {
            Self::Access(token) => token.access_token_expires_at,
            Self::Refresh(refresh) => refresh.refresh_token_expires_at,
        }
    }
}

async fn resolve_token<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    value: &str,
    refresh_first: bool,
) -> Result<Option<Resolved<T>>, OAuth2Error> {
    if crate::secret::is_secret_placeholder(value) {
        return Ok(None);
    }
    if refresh_first && let Some(refresh) = store.get_refresh_token(value).await? {
        return Ok(Some(Resolved::Refresh(refresh)));
    }
    if let Some(token) = store.get_token(value).await? {
        return Ok(Some(Resolved::Access(token)));
    }
    if refresh_first {
        return Ok(None);
    }
    Ok(store.get_refresh_token(value).await?.map(Resolved::Refresh))
}

fn epoch_seconds_of(time: SystemTime) -> i64 {
    let millis = match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => i128::try_from(since.as_millis()).unwrap_or(i128::MAX),
        Err(before) => -i128::try_from(before.duration().as_millis()).unwrap_or(i128::MAX),
    };
    i64::try_from(millis.div_euclid(1000)).unwrap_or(i64::MAX)
}

fn seconds_until(now: SystemTime, expires_at: SystemTime) -> u64 {
    let millis = |time: SystemTime| match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => i128::try_from(since.as_millis()).unwrap_or(i128::MAX),
        Err(before) => -i128::try_from(before.duration().as_millis()).unwrap_or(i128::MAX),
    };
    let remaining = millis(expires_at).saturating_sub(millis(now));
    u64::try_from((remaining.saturating_add(500)).div_euclid(1000)).unwrap_or(0)
}

fn json_response(
    status: StatusCode,
    body: &impl serde::Serialize,
) -> Result<Response, OAuth2Error> {
    let body = serde_json::to_vec(body).map_err(OAuth2Error::unexpected)?;
    http::Response::builder()
        .status(status)
        .header(CONTENT_TYPE, ERROR_RESPONSE_CONTENT_TYPE)
        .body(Bytes::from(body))
        .map_err(OAuth2Error::unexpected)
}

fn has_openid(scope: Option<&Scope>) -> bool {
    scope.is_some_and(|scope| scope.contains("openid"))
}

fn no_store(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    headers.insert(PRAGMA, HeaderValue::from_static("no-cache"));
    response
}

mod authorize;
mod device_authorization;
mod end_session;

pub use end_session::{EndSession, EndSessionRequest, EndSessionResult};

struct ResponseStep<'a, T: OAuth2Types, R: Resolver<T>>
where
    R::Context: ServerContext<T>,
{
    server: &'a AuthorizationServer<T, R>,
    context: &'a R::Context,
    refresh: bool,
    issues_id_token: bool,
    id_token: std::sync::Mutex<Option<(IdTokenBasis, Option<String>)>>,
}

fn with_actor(
    claims: &mut serde_json::Map<String, serde_json::Value>,
    actor: Option<&crate::models::ActorClaim>,
) -> Result<(), OAuth2Error> {
    match actor {
        Some(actor) => {
            let act = serde_json::to_value(actor)
                .map_err(|_| OAuth2Error::new(ErrorCode::Server, "actor is not serializable"))?;
            claims.insert("act".into(), act);
        }
        None => {
            claims.remove("act");
        }
    }
    Ok(())
}

/// Every token field an ID token reads: a prepared ID token is answered only
/// when the issued token agrees on all of them.
#[derive(PartialEq)]
struct IdTokenBasis {
    client_id: String,
    user_id: Option<String>,
    scope: Option<Scope>,
    nonce: Option<String>,
    authentication_context: Option<crate::models::AuthenticationContext>,
    actor: Option<crate::models::ActorClaim>,
}

impl IdTokenBasis {
    fn of<T: OAuth2Types>(token: &Token<T>) -> Self {
        Self {
            client_id: token.client.id().to_owned(),
            user_id: token.user.as_ref().map(|user| user.id().into_owned()),
            scope: token.scope.clone(),
            nonce: token.nonce.clone(),
            authentication_context: token.authentication_context.clone(),
            actor: token.actor.clone(),
        }
    }
}

impl<T: OAuth2Types, R: Resolver<T>> ResponseStep<'_, T, R>
where
    R::Context: ServerContext<T>,
{
    async fn build(&self, token: &Token<T>) -> Result<Option<String>, OAuth2Error> {
        if !self.issues_id_token {
            return Ok(None);
        }
        if self.refresh {
            self.server.refreshed_id_token(token, self.context).await
        } else {
            self.server.id_token(token, self.context).await
        }
    }
}

#[async_trait]
impl<T: OAuth2Types, R: Resolver<T>> PrepareResponse for ResponseStep<'_, T, R>
where
    R::Context: ServerContext<T>,
{
    fn can_issue_id_token(&self) -> bool {
        self.issues_id_token
            && self.server.is_oidc_enabled()
            && self
                .context
                .issuer()
                .is_some_and(|issuer| !issuer.is_empty())
    }

    async fn prepare(&self, token: &(dyn std::any::Any + Send + Sync)) -> Result<(), OAuth2Error> {
        let Some(token) = token.downcast_ref::<Token<T>>() else {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "prepare_response was given a token of another type",
            ));
        };
        if self.refresh {
            self.server
                .assert_scope_supported(token.scope.as_ref(), self.context)?;
        }
        self.id_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        let id_token = self.build(token).await?;
        *self
            .id_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some((IdTokenBasis::of(token), id_token));
        Ok(())
    }
}

#[cfg(test)]
mod tests;
