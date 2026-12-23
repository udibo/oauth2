use std::collections::{BTreeMap, HashMap};
use std::num::NonZeroUsize;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::{Map, Value};

use super::time_from_epoch_seconds;
use crate::clock::{Clock, SystemClock};
use crate::crypto::sha256;

type Digest = [u8; 32];

struct Entry {
    claims: Map<String, Value>,
    stored: Moment,
    expires_at: Option<SystemTime>,
    order: u64,
}

#[derive(Default)]
struct Entries {
    by_token: HashMap<Digest, Entry>,
    by_age: BTreeMap<u64, Digest>,
    next: u64,
}

impl Entries {
    fn remove(&mut self, key: &Digest) {
        if let Some(entry) = self.by_token.remove(key) {
            self.by_age.remove(&entry.order);
        }
    }
}

/// When a lookup started, on the monotonic and the wall clock.
#[derive(Clone, Copy)]
pub(super) struct Moment {
    monotonic: Duration,
    wall: SystemTime,
}

/// Active introspection answers, keyed by a SHA-256 digest of the token.
pub(super) struct AnswerCache {
    pub(super) ttl: Duration,
    pub(super) max_entries: NonZeroUsize,
    pub(super) clock: Arc<dyn Clock>,
    pub(super) monotonic: Arc<dyn Fn() -> Duration + Send + Sync>,
    entries: Mutex<Entries>,
}

#[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
fn monotonic() -> Arc<dyn Fn() -> Duration + Send + Sync> {
    let start = std::time::Instant::now();
    Arc::new(move || start.elapsed())
}

// `Instant::now` panics on this target, so only the wall clock ends a window.
#[cfg(all(target_family = "wasm", target_os = "unknown"))]
fn monotonic() -> Arc<dyn Fn() -> Duration + Send + Sync> {
    Arc::new(|| Duration::ZERO)
}

impl AnswerCache {
    pub(super) fn new(max_entries: NonZeroUsize) -> Self {
        Self {
            ttl: Duration::ZERO,
            max_entries,
            clock: Arc::new(SystemClock),
            monotonic: monotonic(),
            entries: Mutex::default(),
        }
    }

    pub(super) fn key(access_token: &str) -> Digest {
        sha256(access_token.as_bytes())
    }

    pub(super) fn now(&self) -> Moment {
        Moment {
            monotonic: (self.monotonic)(),
            wall: self.clock.now(),
        }
    }

    fn is_live(&self, entry: &Entry, now: Moment) -> bool {
        now.monotonic.saturating_sub(entry.stored.monotonic) < self.ttl
            && now
                .wall
                .duration_since(entry.stored.wall)
                .map_or(true, |age| age < self.ttl)
            && entry.expires_at.is_none_or(|expires| expires > now.wall)
    }

    pub(super) fn get(&self, key: &Digest, now: Moment) -> Option<Map<String, Value>> {
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = entries.by_token.get(key)?;
        if self.is_live(entry, now) {
            return Some(entry.claims.clone());
        }
        entries.remove(key);
        None
    }

    /// Keeps `answer` when it is active and its `exp`, if any, is ahead. The
    /// window counts from `asked`, when the request was sent.
    pub(super) fn keep(&self, key: Digest, answer: &Value, asked: Moment) {
        let Value::Object(claims) = answer else {
            return;
        };
        if claims.get("active") != Some(&Value::Bool(true)) {
            return;
        }
        let expires_at = match claims.get("exp") {
            None => None,
            Some(exp) => match exp.as_f64().and_then(time_from_epoch_seconds) {
                Some(expires) if expires > self.clock.now() => Some(expires),
                _ => return,
            },
        };
        let mut entries = self.entries.lock().unwrap_or_else(PoisonError::into_inner);
        entries.remove(&key);
        let order = entries.next;
        entries.next = order.wrapping_add(1);
        entries.by_age.insert(order, key);
        entries.by_token.insert(
            key,
            Entry {
                claims: claims.clone(),
                stored: asked,
                expires_at,
                order,
            },
        );
        while entries.by_token.len() > self.max_entries.get() {
            let Some((_, oldest)) = entries.by_age.pop_first() else {
                break;
            };
            entries.by_token.remove(&oldest);
        }
    }
}
