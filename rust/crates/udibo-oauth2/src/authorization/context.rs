//! What the authorization server resolves each request to: the stores,
//! policy and settings that request is served with.

use std::sync::Arc;

use http::Method;

use crate::OAuth2Types;
use crate::services::{
    AuthorizationCodeService, ClientService, DeviceAuthorizationService, ResourceContext,
    TokenGenerator, TokenPolicy, TokenStore, UserService,
};

/// An endpoint the authorization server serves.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Endpoint {
    /// The authorization endpoint (RFC 6749 section 3.1).
    Authorization,
    /// The token endpoint (RFC 6749 section 3.2).
    Token,
    /// The revocation endpoint (RFC 7009).
    Revocation,
    /// The introspection endpoint (RFC 7662).
    Introspection,
    /// The device authorization endpoint (RFC 8628 section 3.1).
    DeviceAuthorization,
    /// The JSON Web Key Set the server signs with.
    Jwks,
    /// The OpenID Connect UserInfo endpoint.
    Userinfo,
    /// The OpenID Connect RP-Initiated Logout endpoint.
    EndSession,
    /// The RFC 8414 metadata document. Served, never advertised.
    Metadata,
    /// The OpenID Connect discovery document. Served, never advertised.
    OidcMetadata,
}

impl Endpoint {
    /// Every endpoint, in the order `spec/endpoints.yaml` lists them.
    pub const ALL: &'static [Self] = &[
        Self::Authorization,
        Self::Token,
        Self::Revocation,
        Self::Introspection,
        Self::DeviceAuthorization,
        Self::Jwks,
        Self::Userinfo,
        Self::EndSession,
        Self::Metadata,
        Self::OidcMetadata,
    ];

    /// The endpoint's key, as the TypeScript package and the shared spec
    /// name it, such as `deviceAuthorization`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Authorization => "authorization",
            Self::Token => "token",
            Self::Revocation => "revocation",
            Self::Introspection => "introspection",
            Self::DeviceAuthorization => "deviceAuthorization",
            Self::Jwks => "jwks",
            Self::Userinfo => "userinfo",
            Self::EndSession => "endSession",
            Self::Metadata => "metadata",
            Self::OidcMetadata => "oidcMetadata",
        }
    }

    /// The path appended to the issuer when the deployment does not set the
    /// endpoint's URL.
    pub fn path(self) -> &'static str {
        match self {
            Self::Authorization => "/authorize",
            Self::Token => "/token",
            Self::Revocation => "/revoke",
            Self::Introspection => "/introspect",
            Self::DeviceAuthorization => "/device_authorization",
            Self::Jwks => "/jwks",
            Self::Userinfo => "/userinfo",
            Self::EndSession => "/end_session",
            Self::Metadata => "/.well-known/oauth-authorization-server",
            Self::OidcMetadata => "/.well-known/openid-configuration",
        }
    }

    /// The HTTP methods the endpoint answers.
    pub fn methods(self) -> &'static [Method] {
        const GET: &[Method] = &[Method::GET];
        const POST: &[Method] = &[Method::POST];
        const GET_POST: &[Method] = &[Method::GET, Method::POST];
        match self {
            Self::Token | Self::Revocation | Self::Introspection | Self::DeviceAuthorization => {
                POST
            }
            Self::Authorization | Self::Userinfo | Self::EndSession => GET_POST,
            Self::Jwks | Self::Metadata | Self::OidcMetadata => GET,
        }
    }

    /// The discovery field that advertises the endpoint, or `None` for the
    /// two discovery documents.
    pub fn metadata_field(self) -> Option<&'static str> {
        match self {
            Self::Authorization => Some("authorization_endpoint"),
            Self::Token => Some("token_endpoint"),
            Self::Revocation => Some("revocation_endpoint"),
            Self::Introspection => Some("introspection_endpoint"),
            Self::DeviceAuthorization => Some("device_authorization_endpoint"),
            Self::Jwks => Some("jwks_uri"),
            Self::Userinfo => Some("userinfo_endpoint"),
            Self::EndSession => Some("end_session_endpoint"),
            Self::Metadata | Self::OidcMetadata => None,
        }
    }
}

/// Endpoint URLs a deployment sets itself, such as a token endpoint on
/// another host. An endpoint left `None` is the issuer plus the endpoint's
/// [`path`](Endpoint::path).
///
/// ```
/// use udibo_oauth2::authorization::Endpoints;
///
/// let mut endpoints = Endpoints::default();
/// endpoints.token = Some("https://tokens.example.com/token".to_owned());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Endpoints {
    /// The authorization endpoint's URL.
    pub authorization: Option<String>,
    /// The token endpoint's URL.
    pub token: Option<String>,
    /// The revocation endpoint's URL.
    pub revocation: Option<String>,
    /// The introspection endpoint's URL.
    pub introspection: Option<String>,
    /// The device authorization endpoint's URL. Setting it advertises the
    /// endpoint even without the device authorization grant.
    pub device_authorization: Option<String>,
    /// The JWKS URL.
    pub jwks: Option<String>,
    /// The UserInfo endpoint's URL.
    pub userinfo: Option<String>,
    /// The end-session endpoint's URL.
    pub end_session: Option<String>,
}

static NO_ENDPOINTS: Endpoints = Endpoints {
    authorization: None,
    token: None,
    revocation: None,
    introspection: None,
    device_authorization: None,
    jwks: None,
    userinfo: None,
    end_session: None,
};

impl Endpoints {
    /// The URL set for `endpoint`, if any. Always `None` for the two
    /// discovery documents, which are served at their fixed paths.
    pub fn get(&self, endpoint: Endpoint) -> Option<&str> {
        match endpoint {
            Endpoint::Authorization => self.authorization.as_deref(),
            Endpoint::Token => self.token.as_deref(),
            Endpoint::Revocation => self.revocation.as_deref(),
            Endpoint::Introspection => self.introspection.as_deref(),
            Endpoint::DeviceAuthorization => self.device_authorization.as_deref(),
            Endpoint::Jwks => self.jwks.as_deref(),
            Endpoint::Userinfo => self.userinfo.as_deref(),
            Endpoint::EndSession => self.end_session.as_deref(),
            Endpoint::Metadata | Endpoint::OidcMetadata => None,
        }
    }
}

/// What every authorization server endpoint needs from a resolved request
/// context. Implement it on the type your [`Resolver`](crate::services::Resolver)
/// returns; `udibo-oauth2-testing`'s `MemoryContext` implements it over the
/// in-memory stores.
///
/// Grants that need more name a capability in their bounds, so a context
/// that lacks it fails to compile instead of failing a request.
pub trait ServerContext<T: OAuth2Types>: ResourceContext<T> {
    /// The token store, as a type so a grant can require one of its
    /// capability traits, such as
    /// [`RefreshTokenStore`](crate::services::RefreshTokenStore).
    type TokenStore: TokenStore<T> + ?Sized;

    /// The issuer identifier (RFC 8414 section 2), such as
    /// `https://auth.example.com`, from trusted configuration. Metadata,
    /// ID tokens and default endpoint URLs need it.
    fn issuer(&self) -> Option<&str>;

    /// Endpoint URLs set explicitly. Defaults to none.
    fn endpoints(&self) -> &Endpoints {
        &NO_ENDPOINTS
    }

    /// Looks up and authenticates clients.
    fn client_service(&self) -> &dyn ClientService<T>;

    /// Stores issued tokens.
    fn token_store(&self) -> &Self::TokenStore;

    /// Decides issued tokens' scope and lifetimes.
    fn token_policy(&self) -> &dyn TokenPolicy<T>;

    /// Mints token values.
    fn token_generator(&self) -> &dyn TokenGenerator<T>;

    /// The scopes metadata advertises for this request and its requested
    /// scopes are held to, overriding the server's. Defaults to `None`, which
    /// uses the server's.
    fn scopes_supported(&self) -> Option<&[String]> {
        None
    }

    /// The claims metadata advertises for this request, overriding the
    /// server's. Defaults to `None`, which uses the server's.
    fn claims_supported(&self) -> Option<&[String]> {
        None
    }
}

/// A [`ServerContext`] the authorization code grant can issue and redeem
/// codes through.
pub trait AuthorizationCodeContext<T: OAuth2Types>: ServerContext<T> {
    /// Issues and stores authorization codes.
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<T>;
}

impl<T: OAuth2Types, C: AuthorizationCodeContext<T> + ?Sized> AuthorizationCodeContext<T>
    for Arc<C>
{
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<T> {
        (**self).authorization_code_service()
    }
}

/// A [`ServerContext`] the device authorization grant can issue and poll
/// device authorizations through.
pub trait DeviceAuthorizationContext<T: OAuth2Types>: ServerContext<T> {
    /// Issues, stores and polls device and user codes.
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<T>;

    /// The page where users enter their user code (RFC 8628 section 3.2).
    /// It has no issuer-derived default: the device authorization endpoint
    /// answers `server_error` while this is `None`.
    fn verification_uri(&self) -> Option<&str>;
}

impl<T: OAuth2Types, C: DeviceAuthorizationContext<T> + ?Sized> DeviceAuthorizationContext<T>
    for Arc<C>
{
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<T> {
        (**self).device_authorization_service()
    }

    fn verification_uri(&self) -> Option<&str> {
        (**self).verification_uri()
    }
}

/// A [`ServerContext`] the password grant can authenticate users through.
pub trait PasswordContext<T: OAuth2Types>: ServerContext<T> {
    /// Authenticates users by username and password.
    fn user_service(&self) -> &dyn UserService<T>;
}

impl<T: OAuth2Types, C: PasswordContext<T> + ?Sized> PasswordContext<T> for Arc<C> {
    fn user_service(&self) -> &dyn UserService<T> {
        (**self).user_service()
    }
}

impl<T: OAuth2Types, C: ServerContext<T> + ?Sized> ServerContext<T> for Arc<C> {
    type TokenStore = C::TokenStore;

    fn issuer(&self) -> Option<&str> {
        (**self).issuer()
    }

    fn endpoints(&self) -> &Endpoints {
        (**self).endpoints()
    }

    fn client_service(&self) -> &dyn ClientService<T> {
        (**self).client_service()
    }

    fn token_store(&self) -> &Self::TokenStore {
        (**self).token_store()
    }

    fn token_policy(&self) -> &dyn TokenPolicy<T> {
        (**self).token_policy()
    }

    fn token_generator(&self) -> &dyn TokenGenerator<T> {
        (**self).token_generator()
    }

    fn scopes_supported(&self) -> Option<&[String]> {
        (**self).scopes_supported()
    }

    fn claims_supported(&self) -> Option<&[String]> {
        (**self).claims_supported()
    }
}

/// The URL of `endpoint` for `context`: the one it sets, or its issuer plus
/// the endpoint's path. `None` when it sets an empty URL, or sets none and
/// has no issuer.
pub fn endpoint_url<T: OAuth2Types>(
    context: &(impl ServerContext<T> + ?Sized),
    endpoint: Endpoint,
) -> Option<String> {
    let url = match context.endpoints().get(endpoint) {
        Some(url) => url.to_owned(),
        None => {
            let issuer = context.issuer().filter(|issuer| !issuer.is_empty())?;
            format!("{issuer}{}", endpoint.path())
        }
    };
    (!url.is_empty()).then_some(url)
}
