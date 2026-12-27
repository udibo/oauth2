use std::collections::HashSet;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime};

use indexmap::IndexMap;

use crate::clock::Clock;
use crate::crypto::sha256_hash;
use crate::secret::SecretString;

/// Which session cookie replaced which, for a short while after a refresh,
/// keyed by the SHA-256 of the replaced cookie so no live credential is a
/// map key.
#[derive(Debug)]
pub(crate) struct RotatedCookies {
    ttl: Duration,
    max_entries: usize,
    clock: Arc<dyn Clock>,
    state: Mutex<State>,
}

#[derive(Debug, Default)]
struct State {
    successors: IndexMap<String, Successor>,
    pending: Vec<Arc<Pending>>,
}

#[derive(Debug)]
struct Successor {
    cookie_value: SecretString,
    digest: String,
    expires_at: SystemTime,
}

/// A refresh of one cookie in flight; ended when the session it belongs to
/// ends before the refresh finishes.
#[derive(Debug)]
pub(crate) struct Pending {
    key: String,
    ended: Mutex<bool>,
}

impl RotatedCookies {
    pub(crate) fn new(ttl: Duration, max_entries: usize, clock: Arc<dyn Clock>) -> Self {
        Self {
            ttl,
            max_entries,
            clock,
            state: Mutex::default(),
        }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn start(&self, previous: &str) -> Arc<Pending> {
        let pending = Arc::new(Pending {
            key: sha256_hash(previous),
            ended: Mutex::new(false),
        });
        self.state().pending.push(pending.clone());
        pending
    }

    pub(crate) fn finish(&self, pending: &Arc<Pending>, successor: Option<&str>) {
        let mut state = self.state();
        state.pending.retain(|other| !Arc::ptr_eq(other, pending));
        let ended = *pending.ended.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(successor) = successor.filter(|_| !ended) else {
            return;
        };
        state.successors.shift_remove(&pending.key);
        state.successors.insert(
            pending.key.clone(),
            Successor {
                cookie_value: successor.into(),
                digest: sha256_hash(successor),
                expires_at: self
                    .clock
                    .now()
                    .checked_add(self.ttl)
                    .unwrap_or(SystemTime::UNIX_EPOCH),
            },
        );
        let now = self.clock.now();
        while let Some((_, oldest)) = state.successors.first() {
            if state.successors.len() <= self.max_entries && oldest.expires_at > now {
                break;
            }
            state.successors.shift_remove_index(0);
        }
    }

    #[cfg(test)]
    pub(crate) fn remember(&self, previous: &str, successor: &str) {
        let pending = self.start(previous);
        self.finish(&pending, Some(successor));
    }

    pub(crate) fn successor(&self, cookie_value: &str) -> Option<String> {
        let key = sha256_hash(cookie_value);
        let mut state = self.state();
        let entry = state.successors.get(&key)?;
        if entry.expires_at <= self.clock.now() {
            state.successors.shift_remove(&key);
            return None;
        }
        Some(entry.cookie_value.expose_secret().to_owned())
    }

    pub(crate) fn forget(&self, cookie_value: &str) {
        let mut ended = HashSet::from([sha256_hash(cookie_value)]);
        let mut state = self.state();
        let mut dropped = true;
        while dropped {
            dropped = false;
            let chained: Vec<String> = state
                .successors
                .iter()
                .filter(|(key, entry)| ended.contains(*key) || ended.contains(&entry.digest))
                .map(|(key, _)| key.clone())
                .collect();
            for key in chained {
                if let Some(entry) = state.successors.shift_remove(&key) {
                    ended.insert(key);
                    ended.insert(entry.digest);
                    dropped = true;
                }
            }
        }
        for pending in &state.pending {
            if ended.contains(&pending.key) {
                *pending.ended.lock().unwrap_or_else(PoisonError::into_inner) = true;
            }
        }
    }
}

#[cfg(test)]
mod tests;
