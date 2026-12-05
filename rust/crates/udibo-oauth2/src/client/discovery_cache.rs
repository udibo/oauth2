//! A cache of authorization server metadata shared by many clients, for
//! servers that build a short-lived client per request.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures_util::lock::Mutex as AsyncMutex;

use crate::clock::{Clock, SystemClock};
use crate::error::OAuth2Error;
use crate::models::AuthorizationServerMetadata;

/// How long a discovery document stays fresh by default: one hour. The TTL
/// of a [`MemoryDiscoveryCache`], and how long a client without a shared
/// cache keeps its own copy.
pub const DEFAULT_DISCOVERY_TTL: Duration = Duration::from_secs(60 * 60);

/// How many issuers a [`MemoryDiscoveryCache`] holds by default.
pub const DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES: usize = 100;

/// The future a [`DiscoveryCache`] awaits to fetch an issuer's metadata.
pub type DiscoveryLoad<'a> =
    Pin<Box<dyn Future<Output = Result<AuthorizationServerMetadata, OAuth2Error>> + Send + 'a>>;

/// What [`DiscoveryCache::resolve`] returns: the metadata and when it stops
/// being fresh.
///
/// A client keeps `metadata` without calling `resolve` again until
/// `expires_at`, so a cache that costs a round trip is read once per entry
/// lifetime rather than once per endpoint lookup.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct DiscoveryCacheEntry {
    /// The issuer's metadata document.
    pub metadata: Arc<AuthorizationServerMetadata>,
    /// When `metadata` stops being fresh; `None` never expires. Report the
    /// entry's own expiry, never later: a later time keeps a stale document
    /// in every client.
    pub expires_at: Option<SystemTime>,
}

impl DiscoveryCacheEntry {
    /// An entry holding `metadata` until `expires_at`.
    #[must_use]
    pub fn new(metadata: Arc<AuthorizationServerMetadata>, expires_at: Option<SystemTime>) -> Self {
        Self {
            metadata,
            expires_at,
        }
    }

    /// Whether the entry is still fresh at `now`.
    #[must_use]
    pub fn is_fresh(&self, now: SystemTime) -> bool {
        self.expires_at.is_none_or(|expires_at| expires_at > now)
    }
}

/// A cache of authorization server metadata keyed by issuer, shared by any
/// number of clients.
///
/// Implement it to keep discovery documents somewhere other than process
/// memory, such as Redis. `resolve` is get-or-load rather than get and set,
/// so an implementation can also collapse concurrent misses into one load.
///
/// Metadata is public and issuer-scoped: it holds no client id, secret or
/// user data, so one cache can serve every client of an issuer. Do not
/// share one between a stubbed transport and live traffic.
#[async_trait]
pub trait DiscoveryCache: Send + Sync {
    /// Returns the fresh entry for `issuer`, or awaits `load` and caches
    /// what it returns.
    ///
    /// Do not await `load` while a fresh entry exists. A failed load must
    /// not be cached: return its error, and the next call loads again.
    ///
    /// # Errors
    ///
    /// The error `load` returned, or one from the cache's own storage.
    async fn resolve(
        &self,
        issuer: &str,
        load: DiscoveryLoad<'_>,
    ) -> Result<DiscoveryCacheEntry, OAuth2Error>;
}

#[async_trait]
impl<C: DiscoveryCache + ?Sized> DiscoveryCache for Arc<C> {
    async fn resolve(
        &self,
        issuer: &str,
        load: DiscoveryLoad<'_>,
    ) -> Result<DiscoveryCacheEntry, OAuth2Error> {
        (**self).resolve(issuer, load).await
    }
}

struct Cached {
    entry: DiscoveryCacheEntry,
    last_used: u64,
}

#[derive(Default)]
struct Entries {
    next_use: u64,
    by_issuer: HashMap<String, Cached>,
    loading: HashMap<String, Arc<AsyncMutex<()>>>,
}

impl Entries {
    fn touch(&mut self) -> u64 {
        let used = self.next_use;
        self.next_use += 1;
        used
    }
}

/// An in-memory [`DiscoveryCache`] with a TTL and an entry cap.
///
/// Concurrent misses for one issuer wait for a single load, so a burst of
/// requests against a cold issuer fetches its metadata once; if that load
/// fails, the next waiter loads again. Failures are never cached. When the
/// cache is over its cap, expired entries go first, then the least recently
/// used, so one issuer churning through the cache cannot evict a busier one.
///
/// Make one per process and hand it to every client that should share it.
#[derive(Clone)]
pub struct MemoryDiscoveryCache {
    ttl: Option<Duration>,
    max_entries: Option<NonZeroUsize>,
    clock: Arc<dyn Clock>,
    entries: Arc<Mutex<Entries>>,
}

impl Default for MemoryDiscoveryCache {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryDiscoveryCache {
    /// A cache with [`DEFAULT_DISCOVERY_TTL`] and
    /// [`DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            ttl: Some(DEFAULT_DISCOVERY_TTL),
            max_entries: NonZeroUsize::new(DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES),
            clock: Arc::new(SystemClock),
            entries: Arc::default(),
        }
    }

    /// Keeps entries fresh for `ttl`; `None` never expires them.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Option<Duration>) -> Self {
        self.ttl = ttl;
        self
    }

    /// Holds at most `max_entries` issuers; `None` has no cap.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: Option<NonZeroUsize>) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Reads the time for expiry from `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Drops the entry for `issuer`, so the next resolve fetches it again.
    pub fn delete(&self, issuer: &str) {
        self.lock().by_issuer.remove(normalize_issuer(issuer));
    }

    /// Drops every entry. A load already in progress still stores its
    /// result.
    pub fn clear(&self) {
        self.lock().by_issuer.clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn fresh(&self, key: &str) -> Option<DiscoveryCacheEntry> {
        let now = self.clock.now();
        let mut entries = self.lock();
        let used = entries.touch();
        let cached = entries.by_issuer.get_mut(key)?;
        if cached.entry.is_fresh(now) {
            cached.last_used = used;
            return Some(cached.entry.clone());
        }
        entries.by_issuer.remove(key);
        None
    }

    fn load_lock(&self, key: &str) -> Arc<AsyncMutex<()>> {
        Arc::clone(self.lock().loading.entry(key.to_owned()).or_default())
    }

    fn release_load_lock(&self, key: &str, lock: Arc<AsyncMutex<()>>) {
        let mut entries = self.lock();
        let unshared = entries
            .loading
            .get(key)
            .is_some_and(|held| Arc::ptr_eq(held, &lock) && Arc::strong_count(held) == 2);
        if unshared {
            entries.loading.remove(key);
        }
    }

    fn store(&self, key: &str, metadata: AuthorizationServerMetadata) -> DiscoveryCacheEntry {
        let now = self.clock.now();
        let entry = DiscoveryCacheEntry::new(
            Arc::new(metadata),
            self.ttl.and_then(|ttl| now.checked_add(ttl)),
        );
        let mut entries = self.lock();
        let used = entries.touch();
        entries.by_issuer.insert(
            key.to_owned(),
            Cached {
                entry: entry.clone(),
                last_used: used,
            },
        );
        entries
            .by_issuer
            .retain(|_, cached| cached.entry.is_fresh(now));
        if let Some(max_entries) = self.max_entries {
            while entries.by_issuer.len() > max_entries.get() {
                let least_recent = entries
                    .by_issuer
                    .iter()
                    .min_by_key(|(_, cached)| cached.last_used)
                    .map(|(issuer, _)| issuer.clone());
                let Some(issuer) = least_recent else { break };
                entries.by_issuer.remove(&issuer);
            }
        }
        entry
    }
}

#[async_trait]
impl DiscoveryCache for MemoryDiscoveryCache {
    /// Returns the fresh entry for `issuer`, waits for a load already in
    /// progress, or loads it. Trailing slashes on `issuer` do not matter. A
    /// hit counts as a use for the least-recently-used cap.
    async fn resolve(
        &self,
        issuer: &str,
        load: DiscoveryLoad<'_>,
    ) -> Result<DiscoveryCacheEntry, OAuth2Error> {
        let key = normalize_issuer(issuer);
        if let Some(entry) = self.fresh(key) {
            return Ok(entry);
        }
        let lock = self.load_lock(key);
        let result = {
            let _loading = lock.lock().await;
            match self.fresh(key) {
                Some(entry) => Ok(entry),
                None => load.await.map(|metadata| self.store(key, metadata)),
            }
        };
        self.release_load_lock(key, lock);
        result
    }
}

impl fmt::Debug for MemoryDiscoveryCache {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("MemoryDiscoveryCache")
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .field("entries", &self.lock().by_issuer.len())
            .finish_non_exhaustive()
    }
}

fn normalize_issuer(issuer: &str) -> &str {
    issuer.trim_end_matches('/')
}

#[cfg(test)]
mod tests;
