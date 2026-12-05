use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use crate::OAuth2Types;
use crate::clock::{Clock, SystemClock};
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::AuthorizationCode;

/// [`AuthorizationCodeService::lifetime`]'s default: 10 minutes.
pub const DEFAULT_AUTHORIZATION_CODE_LIFETIME: Duration = Duration::from_secs(600);

/// An authorization code record, or only its code string: what
/// [`AuthorizationCodeService::revoke`] accepts.
#[derive(Debug)]
pub enum AuthorizationCodeRef<'a, T: OAuth2Types> {
    /// A record the caller already holds.
    Record(&'a AuthorizationCode<T>),
    /// The raw code.
    Code(&'a str),
}

impl<T: OAuth2Types> AuthorizationCodeRef<'_, T> {
    /// The raw code.
    pub fn code(&self) -> &str {
        match self {
            Self::Record(record) => record.code.expose_secret(),
            Self::Code(code) => code,
        }
    }
}

impl<T: OAuth2Types> Clone for AuthorizationCodeRef<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: OAuth2Types> Copy for AuthorizationCodeRef<'_, T> {}

/// Issues and stores authorization codes.
///
/// [`generate_code`](Self::generate_code) and
/// [`expires_at`](Self::expires_at) have defaults (a random UUID, and now
/// plus [`lifetime`](Self::lifetime) on [`clock`](Self::clock)), so a store
/// implements only [`get`](Self::get), [`save`](Self::save) and
/// [`revoke`](Self::revoke).
#[async_trait]
pub trait AuthorizationCodeService<T: OAuth2Types>: Send + Sync {
    /// A new authorization code string. Defaults to a random version 4 UUID.
    async fn generate_code(
        &self,
        client: &T::Client,
        user: &T::User,
        scope: Option<&T::Scope>,
    ) -> Result<String, OAuth2Error> {
        let _ = (client, user, scope);
        Ok(random_uuid())
    }

    /// When a new code would expire. Defaults to now plus
    /// [`lifetime`](Self::lifetime).
    async fn expires_at(
        &self,
        client: &T::Client,
        user: &T::User,
        scope: Option<&T::Scope>,
    ) -> Result<SystemTime, OAuth2Error> {
        let _ = (client, user, scope);
        self.clock()
            .now()
            .checked_add(self.lifetime())
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::Server, "the code lifetime overflows the clock")
            })
    }

    /// How long the default [`expires_at`](Self::expires_at) keeps a code
    /// valid. Defaults to [`DEFAULT_AUTHORIZATION_CODE_LIFETIME`].
    fn lifetime(&self) -> Duration {
        DEFAULT_AUTHORIZATION_CODE_LIFETIME
    }

    /// The time source the default [`expires_at`](Self::expires_at) reads.
    /// Defaults to [`SystemClock`].
    fn clock(&self) -> &dyn Clock {
        &SystemClock
    }

    /// The stored code, or `None`.
    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<T>>, OAuth2Error>;

    /// Stores a code, keeping its `authentication_context` and `resource`
    /// exactly: the authorization code grant reads the code back after
    /// saving it and refuses one that lost its resource.
    async fn save(
        &self,
        authorization_code: AuthorizationCode<T>,
    ) -> Result<AuthorizationCode<T>, OAuth2Error>;

    /// Deletes a code, answering `true` only for the call that removed a live
    /// code and `false` for every other: a code already revoked or never
    /// stored.
    ///
    /// **Compare and delete atomically.** A store that reads then deletes in
    /// two steps, or answers `true` unconditionally, lets two concurrent
    /// exchanges both claim one code. In SQL this is a
    /// `DELETE ... WHERE code = $1` whose affected-row count is the answer.
    async fn revoke(&self, code: AuthorizationCodeRef<'_, T>) -> Result<bool, OAuth2Error>;
}

/// A random version 4 UUID, as `crypto.randomUUID()` returns.
pub(crate) fn random_uuid() -> String {
    let mut bytes = crate::crypto::random_bytes::<16>();
    if let Some(byte) = bytes.get_mut(6) {
        *byte = (*byte & 0x0f) | 0x40;
    }
    if let Some(byte) = bytes.get_mut(8) {
        *byte = (*byte & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let _ = write!(out, "{byte:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_uuids_are_version_4() {
        let uuid = random_uuid();
        assert_eq!(uuid.len(), 36);
        let parts: Vec<&str> = uuid.split('-').collect();
        assert_eq!(
            parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
            [8, 4, 4, 4, 12]
        );
        assert!(parts[2].starts_with('4'));
        assert!(matches!(
            parts[3].chars().next(),
            Some('8' | '9' | 'a' | 'b')
        ));
        assert_ne!(uuid, random_uuid());
    }
}
