//! Failed-attempt account lockout: the brute-force floor for sign-in.
//!
//! Distinct from rate limiting: a [`DefaultRateLimiter`](crate::rate_limit::DefaultRateLimiter)
//! throttles attempts per window under any key, while [`DefaultAccountLockout`]
//! counts consecutive attempts per account and locks the account for a
//! cooldown once a threshold is crossed. Storage is a [`LockoutStore`] with
//! no default: back it with storage every instance shares, such as columns
//! on your users table, or pass the bounded [`MemoryLockoutStore`] for one
//! process, tests and local development.
//!
//! `DefaultAccountLockout` only records state; whether a locked account is refused
//! is the identity service's protection mode.

use std::num::{NonZeroU32, NonZeroUsize};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use indexmap::IndexMap;
use udibo_oauth2::clock::{Clock, SystemClock};

use crate::encoding::add_span;
use crate::error::IdentityError;

/// One account's lockout state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockoutRecord {
    /// Consecutive sign-in attempts counted since the last success or
    /// unlock. An attempt is counted before its password is checked, so one
    /// still in flight is included until a success clears the record or
    /// [`LockoutStore::release`] takes it back.
    pub failures: u32,
    /// When the active lock ends; `None` when not locked.
    pub locked_until: Option<SystemTime>,
}

impl LockoutRecord {
    /// A record of `failures` attempts, locked until `locked_until`.
    pub fn new(failures: u32, locked_until: Option<SystemTime>) -> Self {
        Self {
            failures,
            locked_until,
        }
    }

    fn lock_end(&self, now: SystemTime) -> Option<SystemTime> {
        self.locked_until.filter(|until| *until > now)
    }
}

/// Per-account storage for [`DefaultAccountLockout`]. Check an implementation with
/// the `lockout-store` contract suite in `udibo-oauth2-testing`.
#[async_trait]
pub trait LockoutStore: Send + Sync {
    /// The account's current record, or `None` when it has none. `now` is
    /// the lockout's clock, for a store that expires records.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<Option<LockoutRecord>, IdentityError>;

    /// Adds one attempt and returns the new record: an expired lock resets
    /// the count to 1 and drops the lock; otherwise `failures + 1` with any
    /// active lock kept. The lockout admits an attempt only on the count
    /// this returns, so it must be atomic (one statement or compare-and-set)
    /// and return the post-increment count: concurrent attempts sharing a
    /// count each get another guess past the threshold.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn increment(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<LockoutRecord, IdentityError>;

    /// Replaces the account's record; a record with no `locked_until` leaves
    /// the account unlocked. [`DefaultAccountLockout`] never calls it; admin
    /// tooling and the contract suite use it.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn set(&self, user_id: &str, record: LockoutRecord) -> Result<(), IdentityError>;

    /// Locks the account while its stored count is still at least
    /// `failures`, keeping the stored count, and answers the lock end now in
    /// force, or `None` when the count no longer stands and nothing was
    /// written. A lock still active at `now` is left alone and its end is
    /// answered; otherwise `locked_until` is written and answered. It must
    /// be one conditional write (`UPDATE … SET locked_until = CASE WHEN
    /// locked_until > $now THEN locked_until ELSE $until END WHERE failures
    /// >= $failures RETURNING locked_until`), never a read then a write: a
    /// store that overwrites an active lock moves the end past the one the
    /// lockout event reported, and one that writes without the count
    /// condition re-locks an account a concurrent [`clear`](Self::clear)
    /// just signed in.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn lock(
        &self,
        user_id: &str,
        failures: u32,
        locked_until: SystemTime,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, IdentityError>;

    /// Takes back one counted attempt as one atomic write: `failures - 1`
    /// (never below zero), dropping `locked_until` when the new count is
    /// below `max_attempts`. An account with no live record, or whose lock
    /// has expired, is left as it is; a record left at zero may be kept or
    /// dropped.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn release(
        &self,
        user_id: &str,
        max_attempts: u32,
        now: SystemTime,
    ) -> Result<(), IdentityError>;

    /// Clears the account's record (a successful sign-in or an unlock).
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn clear(&self, user_id: &str) -> Result<(), IdentityError>;
}

/// What [`AccountLockout::reserve_attempt`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockoutFailureResult {
    /// Consecutive attempts after this one.
    pub failures: u32,
    /// Whether the account is now locked.
    pub locked: bool,
    /// Whether this attempt crossed the threshold and created the lock.
    pub just_locked: bool,
    /// When the lock ends; `None` when not locked.
    pub locked_until: Option<SystemTime>,
}

impl LockoutFailureResult {
    /// A result as given.
    pub fn new(
        failures: u32,
        locked: bool,
        just_locked: bool,
        locked_until: Option<SystemTime>,
    ) -> Self {
        Self {
            failures,
            locked,
            just_locked,
            locked_until,
        }
    }

    fn unlocked(failures: u32) -> Self {
        Self::new(failures, false, false, None)
    }
}

/// What [`AccountLockout::status`] answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct LockoutStatus {
    /// Whether an unexpired lock is active.
    pub locked: bool,
    /// Consecutive attempts recorded so far.
    pub failures: u32,
    /// When the active lock ends; `None` when not locked.
    pub locked_until: Option<SystemTime>,
}

impl LockoutStatus {
    /// A status as given.
    pub fn new(locked: bool, failures: u32, locked_until: Option<SystemTime>) -> Self {
        Self {
            locked,
            failures,
            locked_until,
        }
    }
}

/// The lockout policy the identity service takes. [`DefaultAccountLockout`] is the
/// shipped consecutive-failure policy; implement this for another (backoff,
/// per-network lockout, a lockout your admin tooling owns). To share the
/// built-in policy across instances, implement [`LockoutStore`] instead.
#[async_trait]
pub trait AccountLockout: Send + Sync {
    /// The account's current state. An expired lock reads as unlocked.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn status(&self, user_id: &str) -> Result<LockoutStatus, IdentityError>;

    /// Counts one sign-in attempt atomically, before its password is
    /// checked. `just_locked` is true for exactly one attempt per lock. The
    /// service checks the password only when the result is unlocked or
    /// `just_locked`.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError>;

    /// Takes back one attempt whose password was never checked, undoing any
    /// lock its count created unless the remaining attempts reach the
    /// threshold on their own, and answers whether it is no longer counted.
    ///
    /// # Errors
    ///
    /// A store failure; the attempt stays counted.
    async fn release_attempt(&self, user_id: &str) -> Result<bool, IdentityError>;

    /// Clears the account's attempts and any lock.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn reset(&self, user_id: &str) -> Result<(), IdentityError>;
}

/// Consecutive-failure lockout: 10 attempts lock the account for 15 minutes
/// by default.
///
/// ```
/// use std::num::NonZeroU32;
/// use std::sync::Arc;
/// use udibo_oauth2_identity::lockout::{DefaultAccountLockout, AccountLockout, MemoryLockoutStore};
///
/// # futures_executor::block_on(async {
/// let lockout = DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
///     .with_max_attempts(NonZeroU32::MIN.saturating_add(1));
/// assert!(!lockout.reserve_attempt("user-1").await?.locked);
/// assert!(lockout.reserve_attempt("user-1").await?.just_locked);
/// assert!(lockout.status("user-1").await?.locked);
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// # }).unwrap();
/// ```
#[derive(Clone)]
pub struct DefaultAccountLockout {
    max_attempts: u32,
    lock_duration: Duration,
    store: Arc<dyn LockoutStore>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for DefaultAccountLockout {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DefaultAccountLockout")
            .field("max_attempts", &self.max_attempts)
            .field("lock_duration", &self.lock_duration)
            .finish_non_exhaustive()
    }
}

impl DefaultAccountLockout {
    /// A lockout over `store`. Every instance that serves sign-in must count
    /// in the same store: with [`MemoryLockoutStore`] behind a load
    /// balancer, an attacker gets the threshold's worth of guesses per
    /// instance.
    pub fn new(store: Arc<dyn LockoutStore>) -> Self {
        Self {
            max_attempts: 10,
            lock_duration: Duration::from_secs(15 * 60),
            store,
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets the consecutive attempts that lock the account.
    #[must_use]
    pub fn with_max_attempts(mut self, max_attempts: NonZeroU32) -> Self {
        self.max_attempts = max_attempts.get();
        self
    }

    /// Sets how long a lock lasts.
    #[must_use]
    pub fn with_lock_duration(mut self, lock_duration: Duration) -> Self {
        self.lock_duration = lock_duration;
        self
    }

    /// Sets the clock.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Records one failed attempt, locking the account when it crosses the
    /// threshold. The same accounting as
    /// [`reserve_attempt`](AccountLockout::reserve_attempt).
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn record_failure(
        &self,
        user_id: &str,
    ) -> Result<LockoutFailureResult, IdentityError> {
        self.count(user_id, self.clock.now()).await
    }

    async fn count(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<LockoutFailureResult, IdentityError> {
        let mut recounted = false;
        loop {
            let record = self.store.increment(user_id, now).await?;
            let failures = record.failures;
            if let Some(until) = record.lock_end(now) {
                return Ok(LockoutFailureResult::new(
                    failures,
                    true,
                    false,
                    Some(until),
                ));
            }
            if failures < self.max_attempts {
                return Ok(LockoutFailureResult::unlocked(failures));
            }
            match self
                .store
                .lock(user_id, failures, add_span(now, self.lock_duration), now)
                .await?
            {
                Some(until) => {
                    return Ok(LockoutFailureResult::new(
                        failures,
                        true,
                        failures == self.max_attempts,
                        Some(until),
                    ));
                }
                None if recounted => return Ok(LockoutFailureResult::unlocked(failures)),
                None => recounted = true,
            }
        }
    }
}

#[async_trait]
impl AccountLockout for DefaultAccountLockout {
    async fn status(&self, user_id: &str) -> Result<LockoutStatus, IdentityError> {
        let now = self.clock.now();
        Ok(match self.store.get(user_id, now).await? {
            None => LockoutStatus::new(false, 0, None),
            Some(record) => {
                let until = record.lock_end(now);
                LockoutStatus::new(until.is_some(), record.failures, until)
            }
        })
    }

    async fn reserve_attempt(&self, user_id: &str) -> Result<LockoutFailureResult, IdentityError> {
        self.count(user_id, self.clock.now()).await
    }

    async fn release_attempt(&self, user_id: &str) -> Result<bool, IdentityError> {
        self.store
            .release(user_id, self.max_attempts, self.clock.now())
            .await?;
        Ok(true)
    }

    async fn reset(&self, user_id: &str) -> Result<(), IdentityError> {
        self.store.clear(user_id).await
    }
}

const SWEEP_INTERVAL: u32 = 1_000;

#[derive(Clone, Copy, Debug)]
struct Entry {
    record: LockoutRecord,
    touched_at: SystemTime,
}

#[derive(Debug, Default)]
struct Entries {
    entries: IndexMap<String, Entry>,
    writes_since_sweep: u32,
}

/// An in-memory [`LockoutStore`] for one process, tests and local
/// development. Records live in the process that wrote them, so instances do
/// not share attempts or locks.
///
/// Bounded: a record expires its TTL (24 hours by default) after its last
/// attempt unless its lock is still active, and a write beyond the record
/// cap (10,000 by default) first drops expired records, then evicts one:
/// unlocked records before locked ones, the fewest attempts first, then the
/// longest idle; among locked records, the lock that ends soonest. Attempts
/// against more than the cap's worth of other accounts that each end locked
/// can still evict an active lock.
pub struct MemoryLockoutStore {
    state: Mutex<Entries>,
    ttl: Option<Duration>,
    max_entries: Option<NonZeroUsize>,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for MemoryLockoutStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryLockoutStore")
            .field("ttl", &self.ttl)
            .field("max_entries", &self.max_entries)
            .finish_non_exhaustive()
    }
}

impl Default for MemoryLockoutStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryLockoutStore {
    /// An empty store with a 24-hour TTL and a 10,000-record cap.
    pub fn new() -> Self {
        Self {
            state: Mutex::default(),
            ttl: Some(Duration::from_secs(24 * 60 * 60)),
            max_entries: NonZeroUsize::new(10_000),
            clock: Arc::new(SystemClock),
        }
    }

    /// Sets how long a record is kept after its last attempt; `None` keeps
    /// records until cleared or evicted. A record past it reads as absent,
    /// but is never dropped while its lock is active. A zero TTL would
    /// forget every attempt as it is counted, so it is ignored and the
    /// current TTL kept.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Option<Duration>) -> Self {
        if ttl != Some(Duration::ZERO) {
            self.ttl = ttl;
        }
        self
    }

    /// Sets the most records held at once; `None` never evicts by count.
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: Option<NonZeroUsize>) -> Self {
        self.max_entries = max_entries;
        self
    }

    /// Sets the clock that times records written by
    /// [`set`](LockoutStore::set), which receives no time.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// How many records the store holds, never more than the cap.
    pub fn len(&self) -> usize {
        self.entries().entries.len()
    }

    /// Whether the store holds no records.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn entries(&self) -> std::sync::MutexGuard<'_, Entries> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn expired(&self, entry: &Entry, now: SystemTime) -> bool {
        if entry.record.lock_end(now).is_some() {
            return false;
        }
        self.ttl.is_some_and(|ttl| {
            now.duration_since(entry.touched_at)
                .is_ok_and(|idle| idle >= ttl)
        })
    }

    fn live<'a>(
        &self,
        state: &'a mut Entries,
        user_id: &str,
        now: SystemTime,
    ) -> Option<&'a mut Entry> {
        if state
            .entries
            .get(user_id)
            .is_some_and(|entry| self.expired(entry, now))
        {
            state.entries.shift_remove(user_id);
        }
        state.entries.get_mut(user_id)
    }

    fn collect(&self, state: &mut Entries, written: &str, now: SystemTime) {
        state.writes_since_sweep += 1;
        if state.writes_since_sweep >= SWEEP_INTERVAL {
            self.drop_expired(state, now);
        }
        let Some(max) = self.max_entries else {
            return;
        };
        if state.entries.len() <= max.get() {
            return;
        }
        self.drop_expired(state, now);
        while state.entries.len() > max.get() {
            let victim = state
                .entries
                .iter()
                .filter(|(user_id, _)| user_id.as_str() != written)
                .reduce(|victim, candidate| {
                    if evicts_before(candidate.1, victim.1, now) {
                        candidate
                    } else {
                        victim
                    }
                })
                .map(|(user_id, _)| user_id.clone());
            let Some(victim) = victim else {
                return;
            };
            state.entries.shift_remove(&victim);
        }
    }

    fn drop_expired(&self, state: &mut Entries, now: SystemTime) {
        state.writes_since_sweep = 0;
        state.entries.retain(|_, entry| !self.expired(entry, now));
    }
}

fn evicts_before(a: &Entry, b: &Entry, now: SystemTime) -> bool {
    match (a.record.lock_end(now), b.record.lock_end(now)) {
        (None, Some(_)) => true,
        (Some(_), None) => false,
        (Some(a_end), Some(b_end)) => a_end < b_end,
        (None, None) if a.record.failures != b.record.failures => {
            a.record.failures < b.record.failures
        }
        (None, None) => a.touched_at < b.touched_at,
    }
}

#[async_trait]
impl LockoutStore for MemoryLockoutStore {
    async fn get(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<Option<LockoutRecord>, IdentityError> {
        let mut state = self.entries();
        Ok(self
            .live(&mut state, user_id, now)
            .map(|entry| entry.record))
    }

    async fn increment(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<LockoutRecord, IdentityError> {
        let mut state = self.entries();
        let next = match self.live(&mut state, user_id, now) {
            Some(entry) if entry.record.locked_until.is_none_or(|until| until > now) => {
                LockoutRecord::new(
                    entry.record.failures.saturating_add(1),
                    entry.record.locked_until,
                )
            }
            _ => LockoutRecord::new(1, None),
        };
        state.entries.insert(
            user_id.to_owned(),
            Entry {
                record: next,
                touched_at: now,
            },
        );
        self.collect(&mut state, user_id, now);
        Ok(next)
    }

    async fn set(&self, user_id: &str, record: LockoutRecord) -> Result<(), IdentityError> {
        let mut state = self.entries();
        let touched_at = state
            .entries
            .get(user_id)
            .map_or_else(|| self.clock.now(), |entry| entry.touched_at);
        state
            .entries
            .insert(user_id.to_owned(), Entry { record, touched_at });
        self.collect(&mut state, user_id, touched_at);
        Ok(())
    }

    async fn lock(
        &self,
        user_id: &str,
        failures: u32,
        locked_until: SystemTime,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, IdentityError> {
        let mut state = self.entries();
        let Some(entry) = self.live(&mut state, user_id, now) else {
            return Ok(None);
        };
        if entry.record.failures < failures {
            return Ok(None);
        }
        if let Some(active) = entry.record.lock_end(now) {
            return Ok(Some(active));
        }
        entry.record.locked_until = Some(locked_until);
        Ok(Some(locked_until))
    }

    async fn release(
        &self,
        user_id: &str,
        max_attempts: u32,
        now: SystemTime,
    ) -> Result<(), IdentityError> {
        let mut state = self.entries();
        let Some(entry) = self.live(&mut state, user_id, now) else {
            return Ok(());
        };
        if entry.record.locked_until.is_some_and(|until| until <= now) {
            return Ok(());
        }
        let failures = entry.record.failures.saturating_sub(1);
        if failures == 0 {
            state.entries.shift_remove(user_id);
        } else {
            entry.record = LockoutRecord::new(
                failures,
                entry
                    .record
                    .locked_until
                    .filter(|_| failures >= max_attempts),
            );
        }
        Ok(())
    }

    async fn clear(&self, user_id: &str) -> Result<(), IdentityError> {
        self.entries().entries.shift_remove(user_id);
        Ok(())
    }
}

#[cfg(test)]
mod tests;
