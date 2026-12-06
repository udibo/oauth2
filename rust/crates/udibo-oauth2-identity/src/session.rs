//! Session revocation and step-up contracts: end a user's sessions on a
//! credential change, list them for a "where you're signed in" screen, and
//! gate sensitive actions on a recent sign-in.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::error::IdentityError;

/// Revocation a session store exposes so credential changes can end
/// sessions. Implement it over your own session storage.
#[async_trait]
pub trait RevocableSessionService: Send + Sync {
    /// Revokes every session of `user_id`, answering how many it revoked.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn revoke_all_by_user(&self, user_id: &str) -> Result<u64, IdentityError>;

    /// Revokes the user's sessions except `keep_session_id` ("sign out
    /// everywhere else"), answering how many it revoked.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn revoke_others(
        &self,
        user_id: &str,
        keep_session_id: &str,
    ) -> Result<u64, IdentityError>;
}

/// One live session as a "where you're signed in" screen renders it: never
/// the session's secret, hash or token material. Keep the optional fields
/// coarse.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionSummary {
    /// A stable, non-secret session id: the revoke action's target and what
    /// a caller compares with the current session to mark "this device".
    pub id: String,
    /// When the session was created.
    pub created_at: SystemTime,
    /// Last activity. Bump it on a throttle, not on every request.
    pub last_seen_at: SystemTime,
    /// The raw user agent, for the UI to summarize into a device label.
    pub user_agent: Option<String>,
    /// A coarse place resolved from the IP at creation, never the address.
    pub location: Option<String>,
}

impl SessionSummary {
    /// A summary with no user agent or location.
    pub fn new(id: impl Into<String>, created_at: SystemTime, last_seen_at: SystemTime) -> Self {
        Self {
            id: id.into(),
            created_at,
            last_seen_at,
            user_agent: None,
            location: None,
        }
    }
}

/// Lists a user's live sessions. Only a store that keeps a server-side record
/// can implement it, since the screen's revoke buttons promise immediate
/// revocation; a store implements both traits to offer the screen.
#[async_trait]
pub trait ListableSessionService: RevocableSessionService {
    /// The user's live sessions, most recently active first, excluding
    /// revoked, expired and idle-timed-out ones.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn list_by_user(&self, user_id: &str) -> Result<Vec<SessionSummary>, IdentityError>;
}

/// Whether a session authenticated within `max_age` of `now`: a step-up
/// check for sensitive actions. An `authenticated_at` at or before the Unix
/// epoch means unknown and is never recent. One after `now` (another
/// server's clock running ahead) is recent only while it is within `max_age`
/// of `now`, so a corrupt far-future time never passes.
///
/// ```
/// use std::time::{Duration, SystemTime};
/// use udibo_oauth2_identity::session::is_recently_authenticated;
///
/// let now = SystemTime::now();
/// let five_minutes = Duration::from_secs(300);
/// assert!(is_recently_authenticated(now - Duration::from_secs(60), five_minutes, now));
/// assert!(!is_recently_authenticated(SystemTime::UNIX_EPOCH, five_minutes, now));
/// ```
pub fn is_recently_authenticated(
    authenticated_at: SystemTime,
    max_age: Duration,
    now: SystemTime,
) -> bool {
    if authenticated_at <= SystemTime::UNIX_EPOCH {
        return false;
    }
    match now.duration_since(authenticated_at) {
        Ok(age) => age <= max_age,
        Err(ahead) => ahead.duration() <= max_age,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Duration = Duration::from_millis(1_000_000);
    const FIVE_MIN: Duration = Duration::from_secs(300);

    fn at(offset: Duration) -> SystemTime {
        SystemTime::UNIX_EPOCH + offset
    }

    #[test]
    fn is_true_within_the_window_and_false_past_it() {
        let now = at(NOW);
        assert!(is_recently_authenticated(
            at(NOW - Duration::from_secs(60)),
            FIVE_MIN,
            now
        ));
        assert!(is_recently_authenticated(at(NOW - FIVE_MIN), FIVE_MIN, now));
        assert!(!is_recently_authenticated(
            at(NOW - FIVE_MIN - Duration::from_millis(1)),
            FIVE_MIN,
            now
        ));
    }

    #[test]
    fn treats_an_unknown_timestamp_as_not_recent() {
        assert!(!is_recently_authenticated(
            SystemTime::UNIX_EPOCH,
            FIVE_MIN,
            at(NOW)
        ));
    }

    #[test]
    fn treats_a_timestamp_after_now_as_recent_only_within_max_age() {
        assert!(is_recently_authenticated(
            at(NOW + FIVE_MIN),
            FIVE_MIN,
            at(NOW)
        ));
        assert!(!is_recently_authenticated(
            at(NOW + FIVE_MIN + Duration::from_millis(1)),
            FIVE_MIN,
            at(NOW)
        ));
    }
}
