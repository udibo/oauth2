//! The embedded identity provider's own sign-in sessions.
//!
//! Distinct from the BFF's `oauth2_session` cookie: `idp_session` says who
//! is signed in to the identity provider (where the sign-in form lives), and
//! the BFF's cookie holds the tokens issued to the page. The IDP session
//! outlives a BFF sign-out, as signing out of an app leaves a single sign-on
//! session alone.
//!
//! A real app keeps these in a database, adds expiry and rotation, and
//! protects the forms that start them against cross-site posts.

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use http::HeaderMap;
use http::header::COOKIE;
use udibo_oauth2::crypto::random_token;

/// The IDP session cookie's name.
pub const SESSION_COOKIE_NAME: &str = "idp_session";

/// Who signed in, when, and for which authorize request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionRecord {
    /// The signed-in user.
    pub user_id: String,
    /// When they signed in, in seconds since the epoch: the `auth_time`.
    pub auth_time: u64,
    /// The authorize URL (path and query) the sign-in returned to, if any.
    pub signed_in_for: Option<String>,
}

/// The live IDP sessions, by id.
#[derive(Debug, Default)]
pub struct IdpSessions {
    sessions: Mutex<HashMap<String, SessionRecord>>,
}

impl IdpSessions {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, SessionRecord>> {
        self.sessions.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The id of the request's live session.
    pub fn session_id(&self, headers: &HeaderMap) -> Option<String> {
        cookie(headers, SESSION_COOKIE_NAME).filter(|id| self.lock().contains_key(id))
    }

    /// The request's live session.
    pub fn read(&self, headers: &HeaderMap) -> Option<SessionRecord> {
        let id = cookie(headers, SESSION_COOKIE_NAME)?;
        self.lock().get(&id).cloned()
    }

    /// The signed-in user's id.
    pub fn user_id(&self, headers: &HeaderMap) -> Option<String> {
        self.read(headers).map(|record| record.user_id)
    }

    /// Whether the session `id` is still live: not ended by sign-out or
    /// revoked.
    pub fn is_live(&self, id: &str) -> bool {
        self.lock().contains_key(id)
    }

    /// Opens a session for `user_id` and answers the `Set-Cookie` value.
    /// Pass the `return_to` the sign-in redirects to as `signed_in_for`, so
    /// the authorize hook can tell a sign-in made for that request from an
    /// older one.
    pub fn start(&self, user_id: &str, signed_in_for: Option<&str>) -> String {
        let id = random_token(16);
        self.lock().insert(
            id.clone(),
            SessionRecord {
                user_id: user_id.to_owned(),
                auth_time: now_seconds(),
                signed_in_for: signed_in_for.map(str::to_owned),
            },
        );
        format!("{SESSION_COOKIE_NAME}={id}; Path=/; HttpOnly; SameSite=Lax")
    }

    /// Ends the request's session and answers the `Set-Cookie` value that
    /// deletes the cookie.
    pub fn end(&self, headers: &HeaderMap) -> String {
        if let Some(id) = cookie(headers, SESSION_COOKIE_NAME) {
            self.lock().remove(&id);
        }
        format!("{SESSION_COOKIE_NAME}=; Path=/; Max-Age=0")
    }

    /// Ends `user_id`'s sessions but `keep` and answers how many ended.
    pub fn revoke_user(&self, user_id: &str, keep: Option<&str>) -> u64 {
        let mut sessions = self.lock();
        let before = sessions.len();
        sessions.retain(|id, record| record.user_id != user_id || Some(id.as_str()) == keep);
        u64::try_from(before - sessions.len()).unwrap_or(u64::MAX)
    }

    /// Sets when the session `id` signed in, for tests of re-authentication.
    pub fn set_auth_time(&self, id: &str, auth_time: u64) {
        if let Some(record) = self.lock().get_mut(id) {
            record.auth_time = auth_time;
        }
    }
}

/// The value of the request's cookie `name`.
pub fn cookie(headers: &HeaderMap, name: &str) -> Option<String> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(key, _)| *key == name)
        .map(|(_, value)| value.to_owned())
}

/// Seconds since the epoch.
pub fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}
