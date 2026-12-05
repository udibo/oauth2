//! The OAuth 2.0 client for servers, command-line tools and native apps
//! that hold their own tokens.
//!
//! This release has the client's building blocks: DPoP proofs
//! ([`dpop`]), the [`EventBus`] its events go through, the storage it
//! keeps tokens and pending authorization requests in, and the
//! [`DiscoveryCache`] clients share.

mod discovery_cache;
pub mod dpop;
mod events;
mod storage;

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
