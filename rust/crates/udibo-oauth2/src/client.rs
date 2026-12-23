//! The OAuth 2.0 client for servers, command-line tools and native apps
//! that hold their own tokens.
//!
//! [`DirectClient`] signs users in with the authorization code flow and
//! PKCE, refreshes their tokens, gets client credentials tokens, and binds
//! tokens with DPoP ([`dpop`]). It emits [`ClientEvent`]s as the session
//! changes, keeps tokens and pending sign-ins in the storage traits here,
//! and can share discovery documents with other clients through a
//! [`DiscoveryCache`]. Its requests go through a
//! [`HttpClient`](crate::transport::HttpClient).
//!
//! # Coming from the `oauth2` crate
//!
//! The [`oauth2`](https://docs.rs/oauth2) crate builds requests and leaves
//! the session to you: you keep the PKCE verifier and CSRF token between
//! redirect and callback, store the tokens, and decide when to refresh.
//! [`DirectClient`] keeps that state in its storage traits, checks `state`
//! and the RFC 9207 `iss` parameter on the callback, and refreshes when an
//! API rejects the access token. Its calls map like this:
//!
//! | `oauth2` | `DirectClient` |
//! | --- | --- |
//! | `BasicClient::new(..).set_client_secret(..).set_auth_uri(..).set_token_uri(..).set_redirect_uri(..)` | [`DirectClientOptions::new`] with [`with_issuer`](DirectClientOptions::with_issuer) (endpoints from discovery) or [`with_endpoints`](DirectClientOptions::with_endpoints), [`with_client_secret`](DirectClientOptions::with_client_secret) and [`with_redirect_uri`](DirectClientOptions::with_redirect_uri) |
//! | `authorize_url(CsrfToken::new_random).add_scope(..).set_pkce_challenge(..).url()` | [`DirectClient::login`]: `state`, PKCE and `nonce` are generated and stored for you |
//! | `exchange_code(..).set_pkce_verifier(..).request_async(..)` | [`DirectClient::handle_authorization_callback`] with the callback URL |
//! | `exchange_refresh_token(..)` | [`DirectClient::refresh`], or [`DirectClient::exchange_refresh_token`] for a token you hold yourself |
//! | `exchange_client_credentials()` | [`DirectClient::get_client_credentials_token`] |
//! | `exchange_device_code()` and `exchange_device_access_token(..)` | [`DirectClient::start_device_authorization`] and [`DirectClient::poll_device_token`] |
//! | `introspect(..)` / `revoke_token(..)` | [`DirectClient::introspect`] / [`DirectClient::revoke`] |
//! | Your own `reqwest` call with the access token | [`DirectClient::fetch`], which adds the token (and a DPoP proof), retries once after a refresh on a `401` with `invalid_token`, and once with a DPoP nonce the server asks for |
//!
//! Two differences to plan for. The HTTP client is
//! `transport::ReqwestHttpClient` (feature
//! `reqwest`) or your own [`HttpClient`](crate::transport::HttpClient); it
//! never follows redirects and refuses private network addresses unless
//! told otherwise. And a confidential client authenticates with
//! `client_secret_basic` unless you pick
//! [`TokenEndpointAuthMethod::ClientSecretPost`].

mod check;
mod direct;
#[cfg(feature = "bff")]
pub(crate) use direct::authorize_param_name_refusal;
mod discovery_cache;
pub mod dpop;
mod events;
mod http;
mod id_token;
mod id_token_keys;
mod storage;

pub use check::{
    CheckPermissionsOptions, CheckPermissionsResult, CheckResource, check_permissions,
};
pub use direct::{
    AuthorizationCallbackResult, AuthorizationRedirect, AuthorizationServerEndpoints,
    CLIENT_OWNED_AUTHORIZE_PARAMS, DirectClient, DirectClientOptions, ExchangeOptions,
    ExchangeResult, IntrospectionResult, LoginOptions, LogoutOptions, LogoutRedirect,
    LogoutTokenSubject, PollDeviceTokenOptions, RefreshExchangeOptions, SessionState, Sleep,
    TokenEndpointAuthMethod, UserInfoClaims, VerifyIssuerOptions,
};
pub use discovery_cache::{
    DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES, DEFAULT_DISCOVERY_TTL, DiscoveryCache,
    DiscoveryCacheEntry, DiscoveryLoad, MemoryDiscoveryCache,
};
pub use events::{ClientEvent, EventBus, LogoutReason, Subscription};
pub use id_token::{AzpPolicy, ID_TOKEN_CLOCK_TOLERANCE, IdTokenClaimRules, check_id_token_claims};
pub use id_token_keys::{
    DEFAULT_ID_TOKEN_ALGORITHMS, ID_TOKEN_JWKS_TTL, IdTokenKeySet, IdTokenRejected,
    IdTokenRejectedKind, JWKS_REQUEST_TIMEOUT, MAX_JWKS_BYTES, MAX_JWKS_KEYS,
    SUPPORTED_ID_TOKEN_ALGORITHMS, UNKNOWN_KID_REFETCH_INTERVAL,
};
pub use storage::{
    AuthRequestRecord, AuthRequestStorage, DEFAULT_AUTH_REQUEST_TTL, DEFAULT_MAX_AUTH_REQUESTS,
    MemoryAuthRequestStorage, MemoryRefreshTokenStorage, MemoryTokenStorage, RecordedMaxAge,
    RefreshTokenStorage, TokenBundle, TokenStorage,
};
