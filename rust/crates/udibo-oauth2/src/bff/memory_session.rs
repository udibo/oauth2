use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures_channel::oneshot;
use futures_util::future::{Either, select};

use super::session_store::{
    BackchannelLogoutStore, LockedRefresh, LogoutCriteria, RefreshLease, RefreshLockStore,
    SessionData, SessionStore,
};
use crate::client::Sleep;
use crate::clock::{Clock, SystemClock};
use crate::crypto::{random_uuid, timing_safe_equal_string};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};

/// An in-memory, stateful [`SessionStore`]: the cookie holds a random id
/// and the data lives in this process, lost on restart. For one process,
/// tests and development; use a persistent store in production.
///
/// It implements [`RefreshLockStore`] and [`BackchannelLogoutStore`]. By
/// default its refresh lock never expires and a waiter waits until it is
/// released, which is right for one process: a holder cannot die without
/// the store. Clones share the same sessions.
#[derive(Clone, Debug)]
pub struct MemorySessionStore {
    inner: Arc<Inner>,
}

#[derive(Debug)]
struct Inner {
    state: Arc<Mutex<State>>,
    clock: Arc<dyn Clock>,
    lease: Option<Duration>,
    lock_wait: Option<Duration>,
    sleep: Option<SleepFn>,
}

#[derive(Clone)]
struct SleepFn(Sleep);

impl std::fmt::Debug for SleepFn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Sleep")
    }
}

#[derive(Default)]
struct State {
    sessions: HashMap<String, SessionData>,
    locks: HashMap<String, Lock>,
    next_token: u64,
}

// Session and lock map keys are raw lookup values.
impl std::fmt::Debug for State {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("State")
            .field("session_count", &self.sessions.len())
            .field("lock_count", &self.locks.len())
            .finish_non_exhaustive()
    }
}

#[derive(Debug)]
struct Lock {
    holder: u64,
    expires_at: Option<SystemTime>,
    waiters: VecDeque<oneshot::Sender<Guard>>,
}

impl Default for MemorySessionStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemorySessionStore {
    /// An empty store on the system clock, whose refresh lock never expires.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Inner {
                state: Arc::new(Mutex::new(State::default())),
                clock: Arc::new(SystemClock),
                lease: None,
                lock_wait: None,
                sleep: None,
            }),
        }
    }

    fn rebuild(self, change: impl FnOnce(&mut Inner)) -> Self {
        let mut inner = Inner {
            state: self.inner.state.clone(),
            clock: self.inner.clock.clone(),
            lease: self.inner.lease,
            lock_wait: self.inner.lock_wait,
            sleep: self.inner.sleep.clone(),
        };
        change(&mut inner);
        Self {
            inner: Arc::new(inner),
        }
    }

    /// Sets the time source for refresh leases and the lock wait.
    #[must_use]
    pub fn with_clock(self, clock: Arc<dyn Clock>) -> Self {
        self.rebuild(|inner| inner.clock = clock)
    }

    /// Lets a refresh lock lapse after `lease` without renewal; `sleep`
    /// paces the renewal, every third of `lease`, while the refresh runs. A
    /// lease that still lapses is lost: another call may take the lock, and
    /// the lost lease's writes are refused. For tests that model an instance
    /// losing its lock mid-refresh.
    ///
    /// # Panics
    ///
    /// When `lease` is zero.
    #[must_use]
    pub fn with_refresh_lease(self, lease: Duration, sleep: Sleep) -> Self {
        assert!(
            !lease.is_zero(),
            "the refresh lease must be longer than zero"
        );
        self.rebuild(|inner| {
            inner.lease = Some(lease);
            inner.sleep = Some(SleepFn(sleep));
        })
    }

    /// Bounds how long a refresh waits for a lock another call holds, after
    /// which it fails with `temporarily_unavailable`. `sleep` times the wait.
    ///
    /// # Panics
    ///
    /// When `wait` is zero.
    #[must_use]
    pub fn with_refresh_lock_wait(self, wait: Duration, sleep: Sleep) -> Self {
        assert!(
            !wait.is_zero(),
            "the refresh lock wait must be longer than zero"
        );
        self.rebuild(|inner| {
            inner.lock_wait = Some(wait);
            inner.sleep = Some(SleepFn(sleep));
        })
    }
}

impl Inner {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn expiry(&self, now: SystemTime) -> Option<SystemTime> {
        self.lease.and_then(|lease| now.checked_add(lease))
    }

    fn holds(&self, state: &State, cookie_value: &str, token: u64) -> bool {
        state.locks.get(cookie_value).is_some_and(|lock| {
            lock.holder == token && lock.expires_at.is_none_or(|end| end > self.clock.now())
        })
    }
}

fn lost(message: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidGrant, message)
}

/// Ownership of one session's lock. Dropping it releases the lock and hands
/// it to the next waiter still listening; a guard sent to a waiter that has
/// gone is released in turn when its channel drops it.
struct Guard {
    inner: Arc<Inner>,
    cookie_value: String,
    token: u64,
    armed: bool,
}

impl std::fmt::Debug for Guard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Guard").finish_non_exhaustive()
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let mut token = self.token;
        loop {
            let (waiter, handed) = {
                let mut state = self.inner.state();
                let expires_at = self.inner.expiry(self.inner.clock.now());
                let State {
                    locks, next_token, ..
                } = &mut *state;
                let Some(lock) = locks.get_mut(&self.cookie_value) else {
                    return;
                };
                if lock.holder != token {
                    return;
                }
                let Some(waiter) = pop_live(&mut lock.waiters) else {
                    locks.remove(&self.cookie_value);
                    return;
                };
                *next_token += 1;
                lock.holder = *next_token;
                lock.expires_at = expires_at;
                let handed = Guard {
                    inner: self.inner.clone(),
                    cookie_value: self.cookie_value.clone(),
                    token: *next_token,
                    armed: true,
                };
                (waiter, handed)
            };
            // Sent outside the lock: a receiver dropped mid-send makes the
            // channel drop the guard, whose own drop takes the lock again.
            match waiter.send(handed) {
                Ok(()) => return,
                Err(mut refused) => {
                    refused.armed = false;
                    token = refused.token;
                }
            }
        }
    }
}

fn pop_live(waiters: &mut VecDeque<oneshot::Sender<Guard>>) -> Option<oneshot::Sender<Guard>> {
    while let Some(waiter) = waiters.pop_front() {
        if !waiter.is_canceled() {
            return Some(waiter);
        }
    }
    None
}

impl MemorySessionStore {
    async fn acquire(&self, cookie_value: &str) -> Result<Guard, OAuth2Error> {
        let inner = &self.inner;
        let deadline = inner
            .lock_wait
            .and_then(|wait| inner.clock.now().checked_add(wait));
        loop {
            let (receiver, wake_at) = {
                let mut state = inner.state();
                let now = inner.clock.now();
                let expires_at = inner.expiry(now);
                state.next_token += 1;
                let token = state.next_token;
                let lock = match state.locks.get_mut(cookie_value) {
                    None => {
                        state.locks.insert(
                            cookie_value.to_owned(),
                            Lock {
                                holder: token,
                                expires_at,
                                waiters: VecDeque::new(),
                            },
                        );
                        return Ok(self.guard(cookie_value, token));
                    }
                    Some(lock) => lock,
                };
                if lock.expires_at.is_some_and(|end| end <= now) {
                    lock.holder = token;
                    lock.expires_at = expires_at;
                    return Ok(self.guard(cookie_value, token));
                }
                if deadline.is_some_and(|end| now >= end) {
                    return Err(OAuth2Error::new(
                        ErrorCode::TemporarilyUnavailable,
                        "timed out waiting for the session's refresh lock",
                    ));
                }
                let (sender, receiver) = oneshot::channel();
                lock.waiters.retain(|waiter| !waiter.is_canceled());
                lock.waiters.push_back(sender);
                let wake_at = match (lock.expires_at, deadline) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (a, b) => a.or(b),
                };
                (receiver, wake_at)
            };
            let timer = match (wake_at, &inner.sleep) {
                (Some(at), Some(sleep)) => {
                    let wait = at
                        .duration_since(inner.clock.now())
                        .unwrap_or(Duration::ZERO);
                    Some((sleep.0)(wait))
                }
                _ => None,
            };
            match timer {
                None => {
                    if let Ok(guard) = receiver.await {
                        return Ok(guard);
                    }
                }
                Some(timer) => {
                    if let Either::Left((Ok(guard), _)) = select(receiver, timer).await {
                        return Ok(guard);
                    }
                }
            }
        }
    }

    fn guard(&self, cookie_value: &str, token: u64) -> Guard {
        Guard {
            inner: self.inner.clone(),
            cookie_value: cookie_value.to_owned(),
            token,
            armed: true,
        }
    }
}

struct MemoryLease {
    inner: Arc<Inner>,
    cookie_value: String,
    token: u64,
}

#[async_trait]
impl RefreshLease for MemoryLease {
    async fn update(&self, data: SessionData) -> Result<String, ServiceError> {
        let mut state = self.inner.state();
        if !self.inner.holds(&state, &self.cookie_value, self.token) {
            return Err(lost("the session's refresh lock was lost").into());
        }
        let Some(session) = state.sessions.get_mut(&self.cookie_value) else {
            return Err(lost("session is no longer active").into());
        };
        *session = data;
        Ok(self.cookie_value.clone())
    }

    async fn destroy(&self, refresh_token: &str) -> Result<bool, ServiceError> {
        let mut state = self.inner.state();
        if refresh_token.is_empty() || crate::secret::is_secret_placeholder(refresh_token) {
            return Ok(false);
        }
        let stores_token = state
            .sessions
            .get(&self.cookie_value)
            .and_then(|session| session.refresh_token.as_ref())
            .is_some_and(|stored| timing_safe_equal_string(stored.expose_secret(), refresh_token));
        if !stores_token || !self.inner.holds(&state, &self.cookie_value, self.token) {
            return Ok(false);
        }
        state.sessions.remove(&self.cookie_value);
        Ok(true)
    }
}

#[async_trait]
impl SessionStore for MemorySessionStore {
    async fn create(&self, data: SessionData) -> Result<String, ServiceError> {
        let id = random_uuid();
        self.inner.state().sessions.insert(id.clone(), data);
        Ok(id)
    }

    async fn read(&self, cookie_value: &str) -> Result<Option<SessionData>, ServiceError> {
        Ok(self.inner.state().sessions.get(cookie_value).cloned())
    }

    async fn update(&self, cookie_value: &str, data: SessionData) -> Result<String, ServiceError> {
        let mut state = self.inner.state();
        let Some(session) = state.sessions.get_mut(cookie_value) else {
            return Err(lost("session is no longer active").into());
        };
        *session = data;
        Ok(cookie_value.to_owned())
    }

    async fn destroy(&self, cookie_value: &str) -> Result<(), ServiceError> {
        self.inner.state().sessions.remove(cookie_value);
        Ok(())
    }

    fn refresh_lock(&self) -> Option<&dyn RefreshLockStore> {
        Some(self)
    }

    fn backchannel_logout(&self) -> Option<&dyn BackchannelLogoutStore> {
        Some(self)
    }
}

#[async_trait]
impl RefreshLockStore for MemorySessionStore {
    async fn with_refresh_lock(
        &self,
        cookie_value: &str,
        refresh: LockedRefresh,
    ) -> Result<(), ServiceError> {
        let guard = self.acquire(cookie_value).await?;
        let lease = Arc::new(MemoryLease {
            inner: self.inner.clone(),
            cookie_value: cookie_value.to_owned(),
            token: guard.token,
        });
        let refreshing = refresh(lease);
        match (self.inner.lease, &self.inner.sleep) {
            (Some(lease), Some(sleep)) => {
                let renewing = Box::pin(renew(
                    self.inner.clone(),
                    cookie_value.to_owned(),
                    guard.token,
                    lease,
                    sleep.0.clone(),
                ));
                if let Either::Right(((), refreshing)) = select(refreshing, renewing).await {
                    refreshing.await;
                }
            }
            _ => refreshing.await,
        }
        drop(guard);
        Ok(())
    }
}

async fn renew(inner: Arc<Inner>, cookie_value: String, token: u64, lease: Duration, sleep: Sleep) {
    loop {
        sleep(lease / 3).await;
        let mut state = inner.state();
        if !inner.holds(&state, &cookie_value, token) {
            return;
        }
        let expires_at = inner.expiry(inner.clock.now());
        if let Some(lock) = state.locks.get_mut(&cookie_value) {
            lock.expires_at = expires_at;
        }
    }
}

#[async_trait]
impl BackchannelLogoutStore for MemorySessionStore {
    async fn destroy_by_logout(&self, criteria: &LogoutCriteria) -> Result<u64, ServiceError> {
        let mut state = self.inner.state();
        let before = state.sessions.len();
        state.sessions.retain(|_, data| !criteria.matches(data));
        Ok((before - state.sessions.len()) as u64)
    }
}

#[cfg(test)]
mod tests;
