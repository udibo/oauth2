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

mod direct;
#[cfg(feature = "bff")]
pub(crate) use direct::authorize_param_name_refusal;
mod discovery_cache;
pub mod dpop;
mod events;
mod http;
mod storage;

pub use direct::{
    AuthorizationCallbackResult, AuthorizationRedirect, AuthorizationServerEndpoints,
    CLIENT_OWNED_AUTHORIZE_PARAMS, DirectClient, DirectClientOptions, ExchangeOptions,
    ExchangeResult, IntrospectionResult, LoginOptions, LogoutOptions, LogoutRedirect,
    PollDeviceTokenOptions, SessionState, Sleep, UserInfoClaims, VerifyIssuerOptions,
};
pub use discovery_cache::{
    DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES, DEFAULT_DISCOVERY_TTL, DiscoveryCache,
    DiscoveryCacheEntry, DiscoveryLoad, MemoryDiscoveryCache,
};
pub use events::{ClientEvent, EventBus, LogoutReason, Subscription};
pub use storage::{
    AuthRequestRecord, AuthRequestStorage, DEFAULT_AUTH_REQUEST_TTL, DEFAULT_MAX_AUTH_REQUESTS,
    MemoryAuthRequestStorage, MemoryRefreshTokenStorage, MemoryTokenStorage, RefreshTokenStorage,
    TokenBundle, TokenStorage,
};
