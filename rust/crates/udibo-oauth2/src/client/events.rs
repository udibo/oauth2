//! The events a client emits when its authentication state changes, so an
//! application can react without polling.

use std::collections::BTreeMap;
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Mutex, PoisonError, Weak};

use super::storage::TokenBundle;
use crate::error::OAuth2Error;

/// Why a session ended, in [`ClientEvent::LoggedOut`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LogoutReason {
    /// The application signed the user out.
    User,
    /// A refresh failed. The shipped clients never emit it.
    RefreshFailed,
    /// A refresh found the grant dead; local tokens are already cleared.
    InvalidGrant,
    /// The session expired.
    SessionExpired,
}

impl LogoutReason {
    /// The reason as the TypeScript client names it, such as
    /// `invalid_grant`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::RefreshFailed => "refresh_failed",
            Self::InvalidGrant => "invalid_grant",
            Self::SessionExpired => "session_expired",
        }
    }
}

/// Every event a client emits.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum ClientEvent {
    /// The user signed in; `tokens` were just stored.
    Authenticated {
        /// The token bundle stored for the session.
        tokens: TokenBundle,
    },
    /// The user is signed out.
    LoggedOut {
        /// Why the session ended.
        reason: LogoutReason,
    },
    /// A refresh completed and the access token rotated.
    TokenRefreshed {
        /// The token bundle now in effect.
        tokens: TokenBundle,
    },
    /// An operation failed.
    Error {
        /// What failed.
        error: OAuth2Error,
    },
}

type Listener = Arc<dyn Fn(&ClientEvent) + Send + Sync>;

#[derive(Default)]
struct Listeners {
    next_id: u64,
    by_id: BTreeMap<u64, Listener>,
}

/// The clients' listener registry. A listener that panics is isolated, so
/// delivery to the others still completes.
#[derive(Clone, Default)]
pub struct EventBus {
    listeners: Arc<Mutex<Listeners>>,
}

impl EventBus {
    /// An empty registry.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `listener`. It stays registered while the returned
    /// [`Subscription`] is held, until it is unsubscribed or dropped, or the
    /// bus is cleared. Call [`Subscription::detach`] to keep it registered
    /// without holding the handle.
    pub fn subscribe(
        &self,
        listener: impl Fn(&ClientEvent) + Send + Sync + 'static,
    ) -> Subscription {
        let mut listeners = self.lock();
        let id = listeners.next_id;
        listeners.next_id += 1;
        listeners.by_id.insert(id, Arc::new(listener));
        Subscription {
            listeners: Arc::downgrade(&self.listeners),
            id,
        }
    }

    /// Delivers `event` to every listener, in the order they subscribed.
    pub fn emit(&self, event: &ClientEvent) {
        let listeners: Vec<Listener> = self.lock().by_id.values().cloned().collect();
        for listener in listeners {
            let _ = catch_unwind(AssertUnwindSafe(|| listener(event)));
        }
    }

    /// Removes every listener.
    pub fn clear(&self) {
        self.lock().by_id.clear();
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Listeners> {
        self.listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

impl fmt::Debug for EventBus {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EventBus")
            .field("listeners", &self.lock().by_id.len())
            .finish()
    }
}

/// A registered listener, from [`EventBus::subscribe`]. Dropping it removes
/// the listener, as dropping a lock guard releases the lock; call
/// [`detach`](Self::detach) to keep the listener for the life of the bus.
#[derive(Debug)]
#[must_use = "dropping a subscription removes its listener; call `detach` to keep it"]
pub struct Subscription {
    listeners: Weak<Mutex<Listeners>>,
    id: u64,
}

impl Subscription {
    /// Removes the listener. Does nothing when the bus is gone or was
    /// cleared. The same as dropping the subscription.
    pub fn unsubscribe(self) {
        drop(self);
    }

    /// Keeps the listener registered until the bus is cleared or dropped,
    /// without holding the handle.
    pub fn detach(mut self) {
        self.listeners = Weak::new();
    }
}

impl Drop for Subscription {
    fn drop(&mut self) {
        if let Some(listeners) = self.listeners.upgrade() {
            listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .by_id
                .remove(&self.id);
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail by panicking")]

    use super::*;

    fn recorder(bus: &EventBus) -> (Arc<Mutex<Vec<String>>>, Subscription) {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&seen);
        let subscription = bus.subscribe(move |event| {
            let name = match event {
                ClientEvent::LoggedOut { reason } => reason.as_str().to_owned(),
                other => format!("{other:?}"),
            };
            sink.lock().unwrap().push(name);
        });
        (seen, subscription)
    }

    #[test]
    fn delivers_to_every_listener_past_one_that_panics() {
        let bus = EventBus::new();
        let (first, _keep) = recorder(&bus);
        let _panics = bus.subscribe(|_| panic!("listener failure"));
        let (last, _also) = recorder(&bus);
        bus.emit(&ClientEvent::LoggedOut {
            reason: LogoutReason::InvalidGrant,
        });
        assert_eq!(*first.lock().unwrap(), ["invalid_grant"]);
        assert_eq!(*last.lock().unwrap(), ["invalid_grant"]);
    }

    #[test]
    fn stops_delivering_after_unsubscribe_or_clear() {
        let bus = EventBus::new();
        let (seen, subscription) = recorder(&bus);
        let (other, _keep) = recorder(&bus);
        subscription.unsubscribe();
        bus.emit(&ClientEvent::LoggedOut {
            reason: LogoutReason::User,
        });
        assert!(seen.lock().unwrap().is_empty());
        assert_eq!(*other.lock().unwrap(), ["user"]);
        bus.clear();
        bus.emit(&ClientEvent::LoggedOut {
            reason: LogoutReason::User,
        });
        assert_eq!(other.lock().unwrap().len(), 1);
        assert!(format!("{bus:?}").contains("listeners: 0"));
    }

    #[test]
    fn unsubscribing_after_the_bus_is_dropped_does_nothing() {
        let bus = EventBus::new();
        let (_, subscription) = recorder(&bus);
        drop(bus);
        subscription.unsubscribe();
    }

    #[test]
    fn names_every_logout_reason_as_typescript_does() {
        let names = [
            LogoutReason::User,
            LogoutReason::RefreshFailed,
            LogoutReason::InvalidGrant,
            LogoutReason::SessionExpired,
        ]
        .map(LogoutReason::as_str);
        assert_eq!(
            names,
            ["user", "refresh_failed", "invalid_grant", "session_expired"]
        );
    }

    #[test]
    fn dropping_a_subscription_removes_its_listener() {
        let bus = EventBus::new();
        let (seen, subscription) = recorder(&bus);
        drop(subscription);
        bus.emit(&ClientEvent::LoggedOut {
            reason: LogoutReason::User,
        });
        assert!(seen.lock().unwrap().is_empty());
    }

    #[test]
    fn a_detached_listener_stays_until_the_bus_is_cleared() {
        let bus = EventBus::new();
        let (seen, subscription) = recorder(&bus);
        subscription.detach();
        bus.emit(&ClientEvent::LoggedOut {
            reason: LogoutReason::User,
        });
        assert_eq!(*seen.lock().unwrap(), ["user"]);
        bus.clear();
        bus.emit(&ClientEvent::LoggedOut {
            reason: LogoutReason::User,
        });
        assert_eq!(*seen.lock().unwrap(), ["user"]);
    }
}
