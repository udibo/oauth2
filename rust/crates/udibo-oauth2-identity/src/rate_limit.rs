//! Fixed-window rate limiting for identity endpoints. [`RateLimitStore`] is
//! the counter storage [`DefaultRateLimiter`] needs (Redis or a database to share
//! limits across instances, [`MemoryRateLimitStore`] for one process), and
//! [`RateLimiter`] replaces the limiter itself when a fixed window is
//! not the algorithm you want.

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use indexmap::IndexMap;
use udibo_oauth2::clock::{Clock, SystemClock};

use crate::encoding::add_span;
use crate::error::{IdentityError, IdentityErrorCode};
use crate::events::{IdentityEvent, IdentityEventHook, dispatch_identity_event};

/// Whether a protection refuses what it catches or only reports it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum ProtectionMode {
    /// Refuse (the default).
    #[default]
    Enforce,
    /// Let the attempt through and emit the event, to observe thresholds
    /// before turning enforcement on.
    LogOnly,
}

/// A counter after one hit, from [`RateLimitStore::increment`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RateLimitHit {
    /// Hits in the current window, this one included.
    pub count: u64,
    /// When the window resets.
    pub reset_at: SystemTime,
}

impl RateLimitHit {
    /// A hit.
    pub fn new(count: u64, reset_at: SystemTime) -> Self {
        Self { count, reset_at }
    }
}

/// Counter storage for [`DefaultRateLimiter`]. Check an implementation with the
/// `rate-limit-store` contract suite in `udibo-oauth2-testing`.
#[async_trait]
pub trait RateLimitStore: Send + Sync {
    /// Counts a hit for `key`: a fresh window (count 1, reset at `now +
    /// window`) when none is active, otherwise one more in the current
    /// window, reporting the same `reset_at` for every hit in it. Must be
    /// atomic; a read-modify-write lets concurrent attempts slip past the
    /// limit. Keys come from unauthenticated input, so bound what you keep.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn increment(
        &self,
        key: &str,
        window: Duration,
        now: SystemTime,
    ) -> Result<RateLimitHit, IdentityError>;

    /// Clears `key`'s counter.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn reset(&self, key: &str) -> Result<(), IdentityError>;
}

/// The outcome of [`RateLimiter::check`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct RateLimitResult {
    /// Whether this hit is within the limit.
    pub allowed: bool,
    /// Hits left in the window; 0 when blocked.
    pub remaining: u64,
    /// When the window resets.
    pub reset_at: SystemTime,
    /// How long until the caller may retry; zero when allowed.
    pub retry_after: Duration,
}

impl RateLimitResult {
    /// A result.
    pub fn new(allowed: bool, remaining: u64, reset_at: SystemTime, retry_after: Duration) -> Self {
        Self {
            allowed,
            remaining,
            reset_at,
            retry_after,
        }
    }
}

/// The limiter every identity flow takes. [`DefaultRateLimiter`] is the fixed-window
/// implementation; implement this for a sliding window, a token bucket or a
/// limiter you already run.
#[async_trait]
pub trait RateLimiter: Send + Sync {
    /// Counts a hit for `key` and says whether it is within the limit.
    ///
    /// # Errors
    ///
    /// A limiter failure. The identity flows refuse the attempt as
    /// `rate_limited` when enforcing and let it through in log-only mode; an
    /// error carrying an identity code is returned as it is.
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError>;

    /// Clears `key`'s counter, such as after a successful sign-in.
    ///
    /// # Errors
    ///
    /// A limiter failure.
    async fn reset(&self, key: &str) -> Result<(), IdentityError>;
}

/// The fixed-window limiter: `limit` hits per `window` per key, counted in a
/// [`RateLimitStore`].
///
/// ```
/// use std::sync::Arc;
/// use udibo_oauth2_identity::rate_limit::{MemoryRateLimitStore, DefaultRateLimiter, RateLimiter};
///
/// # futures_executor::block_on(async {
/// let limiter = DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new())).with_limit(1);
/// assert!(limiter.check("signin:203.0.113.7").await?.allowed);
/// assert!(!limiter.check("signin:203.0.113.7").await?.allowed);
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// # }).unwrap();
/// ```
#[derive(Clone)]
pub struct DefaultRateLimiter {
    limit: u64,
    window: Duration,
    store: Arc<dyn RateLimitStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for DefaultRateLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultRateLimiter")
            .field("limit", &self.limit)
            .field("window", &self.window)
            .finish_non_exhaustive()
    }
}

impl DefaultRateLimiter {
    /// A limiter of 10 hits per 15 minutes over `store`. Every instance that
    /// serves a flow must count in the same store for the limit to hold.
    pub fn new(store: Arc<dyn RateLimitStore>) -> Self {
        Self {
            limit: 10,
            window: Duration::from_secs(15 * 60),
            store,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets the hits allowed per window.
    #[must_use]
    pub fn with_limit(mut self, limit: u64) -> Self {
        self.limit = limit;
        self
    }

    /// Sets the window length.
    #[must_use]
    pub fn with_window(mut self, window: Duration) -> Self {
        self.window = window;
        self
    }

    /// Sets the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

#[async_trait]
impl RateLimiter for DefaultRateLimiter {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        let now = self.clock.now();
        let hit = self.store.increment(key, self.window, now).await?;
        let allowed = hit.count <= self.limit;
        Ok(RateLimitResult {
            allowed,
            remaining: self.limit.saturating_sub(hit.count),
            reset_at: hit.reset_at,
            retry_after: if allowed {
                Duration::ZERO
            } else {
                hit.reset_at.duration_since(now).unwrap_or_default()
            },
        })
    }

    async fn reset(&self, key: &str) -> Result<(), IdentityError> {
        self.store.reset(key).await
    }
}

/// How a flow reports a limit it hit: the event to emit, given the retry
/// delay and whether the limit was enforced, and where to emit it.
pub(crate) struct RateLimitReport<'a> {
    pub(crate) event: &'a (dyn Fn(Duration, bool) -> IdentityEvent + Send + Sync),
    pub(crate) hook: Option<&'a dyn IdentityEventHook>,
    pub(crate) label: &'a str,
}

/// The throttle every identity flow runs: check the limiter and, when the
/// limit is hit, emit the flow's event and, when enforcing, refuse.
pub(crate) async fn enforce_rate_limit(
    limiter: Option<&dyn RateLimiter>,
    key: &str,
    message: &str,
    enforce: bool,
    report: Option<RateLimitReport<'_>>,
) -> Result<(), IdentityError> {
    let Some(limiter) = limiter else {
        return Ok(());
    };
    let result = match limiter.check(key).await {
        Ok(result) => result,
        Err(error) if error.code() != IdentityErrorCode::Unexpected => return Err(error),
        Err(error) if !enforce => {
            tracing::error!(%error, "rate limiter check failed (log-only, allowing)");
            return Ok(());
        }
        Err(error) => {
            return Err(IdentityError::new(IdentityErrorCode::RateLimited)
                .with_message(message)
                .with_source(error));
        }
    };
    if result.allowed {
        return Ok(());
    }
    if let Some(report) = report {
        let event = (report.event)(result.retry_after, enforce);
        dispatch_identity_event(report.hook, report.label, &event).await;
    }
    if enforce {
        return Err(IdentityError::new(IdentityErrorCode::RateLimited)
            .with_message(message)
            .with_retry_after(result.retry_after));
    }
    Ok(())
}

const MAX_BUCKETS: usize = 10_000;
const SWEEP_INTERVAL: usize = 1_000;
const EVICTION_TARGET: usize = 9_000;

#[derive(Debug, Default)]
struct Buckets {
    buckets: IndexMap<String, RateLimitHit>,
    writes_since_sweep: usize,
}

impl Buckets {
    fn collect(&mut self, now: SystemTime) {
        self.writes_since_sweep += 1;
        if self.writes_since_sweep >= SWEEP_INTERVAL {
            self.drop_lapsed(now);
        }
        if self.buckets.len() <= MAX_BUCKETS {
            return;
        }
        self.drop_lapsed(now);
        if self.buckets.len() <= MAX_BUCKETS {
            return;
        }
        self.drop_coldest(self.buckets.len() - EVICTION_TARGET);
    }

    fn drop_lapsed(&mut self, now: SystemTime) {
        self.writes_since_sweep = 0;
        self.buckets.retain(|_, bucket| bucket.reset_at > now);
    }

    fn drop_coldest(&mut self, count: usize) {
        let mut ordered: Vec<(usize, u64, SystemTime)> = self
            .buckets
            .values()
            .enumerate()
            .map(|(index, bucket)| (index, bucket.count, bucket.reset_at))
            .collect();
        ordered.sort_by_key(|&(_, count, reset_at)| (count, reset_at));
        let mut evict = vec![false; self.buckets.len()];
        for &(index, _, _) in ordered.iter().take(count) {
            if let Some(slot) = evict.get_mut(index) {
                *slot = true;
            }
        }
        let mut index = 0;
        self.buckets.retain(|_, _| {
            let keep = !evict.get(index).copied().unwrap_or(false);
            index += 1;
            keep
        });
    }
}

/// An in-memory [`RateLimitStore`] for one process, tests and local
/// development. Counters are per process, so replicas do not share limits.
///
/// Bounded, since keys come from unauthenticated input: at most 10,000
/// buckets, evicting lapsed buckets first, then those with the fewest hits,
/// so a flood of unique keys discards its own counters before one close to
/// blocking.
#[derive(Debug, Default)]
pub struct MemoryRateLimitStore {
    state: Mutex<Buckets>,
}

impl MemoryRateLimitStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// How many buckets the store holds, never more than 10,000.
    pub fn len(&self) -> usize {
        self.lock().buckets.len()
    }

    /// Whether the store holds no buckets.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Buckets> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl RateLimitStore for MemoryRateLimitStore {
    async fn increment(
        &self,
        key: &str,
        window: Duration,
        now: SystemTime,
    ) -> Result<RateLimitHit, IdentityError> {
        let mut state = self.lock();
        let bucket = state
            .buckets
            .entry(key.to_owned())
            .or_insert(RateLimitHit::new(0, add_span(now, window)));
        if bucket.reset_at <= now {
            *bucket = RateLimitHit::new(0, add_span(now, window));
        }
        bucket.count += 1;
        let hit = *bucket;
        state.collect(now);
        Ok(hit)
    }

    async fn reset(&self, key: &str) -> Result<(), IdentityError> {
        self.lock().buckets.shift_remove(key);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
