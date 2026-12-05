//! Helpers for testing an app behind a [`Bff`]: seed a session without the
//! sign-in round trip, age its access token so the next request refreshes,
//! and read what the store holds.

use std::fmt::Write as _;
use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::bff::{Bff, SessionData};
use udibo_oauth2::client::{TokenBundle, UserInfoClaims};
use udibo_oauth2::crypto::fill_random;
use udibo_oauth2::error::{ErrorCode, OAuth2Error};
use udibo_oauth2::models::Token;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::TokenStore;

const DEFAULT_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(60 * 60);

/// What [`create_test_session`] seeds; anything left `None` gets a default.
#[derive(Clone, Debug, Default)]
#[non_exhaustive]
pub struct TestSession {
    /// The token bundle; a random bearer access token expiring in an hour
    /// by default.
    pub tokens: Option<TokenBundle>,
    /// The refresh token stored with the bundle.
    pub refresh_token: Option<SecretString>,
    /// The user claims the session endpoint shows.
    pub user: Option<UserInfoClaims>,
    /// The session's creation time; now by default.
    pub created_at: Option<SystemTime>,
    /// The session's last write; now by default.
    pub updated_at: Option<SystemTime>,
}

impl TestSession {
    /// A session with every default.
    pub fn new() -> Self {
        Self::default()
    }

    /// Seeds `tokens` instead of a random bundle.
    #[must_use]
    pub fn with_tokens(mut self, tokens: TokenBundle) -> Self {
        self.tokens = Some(tokens);
        self
    }

    /// Stores `refresh_token` with the bundle.
    #[must_use]
    pub fn with_refresh_token(mut self, refresh_token: impl Into<SecretString>) -> Self {
        self.refresh_token = Some(refresh_token.into());
        self
    }

    /// Caches `user` as the session's claims.
    #[must_use]
    pub fn with_user(mut self, user: UserInfoClaims) -> Self {
        self.user = Some(user);
        self
    }

    /// Sets the session's creation time.
    #[must_use]
    pub fn with_created_at(mut self, created_at: SystemTime) -> Self {
        self.created_at = Some(created_at);
        self
    }

    /// Sets the session's last write.
    #[must_use]
    pub fn with_updated_at(mut self, updated_at: SystemTime) -> Self {
        self.updated_at = Some(updated_at);
        self
    }
}

/// Seeds a session in `bff`'s store and answers a `Cookie` header value
/// (`name=value`) for it, skipping the sign-in round trip.
///
/// The default access token is random and unknown to any resource server:
/// enough for the session endpoint, which shows the cached claims, but a
/// protected route answers 401 for it. Use
/// [`create_authenticated_test_session`] for those.
///
/// # Errors
///
/// The store's error when it cannot create the session.
pub async fn create_test_session(bff: &Bff, session: TestSession) -> Result<String, OAuth2Error> {
    let now = bff.clock().now();
    let tokens = session.tokens.unwrap_or_else(|| {
        let mut bundle = TokenBundle::new(random_token());
        bundle.access_token_expires_at = now.checked_add(DEFAULT_ACCESS_TOKEN_LIFETIME);
        bundle
    });
    let mut data = SessionData::new(tokens, session.created_at.unwrap_or(now));
    data.updated_at = session.updated_at.unwrap_or(now);
    data.refresh_token = session.refresh_token;
    data.user = session.user;
    let value = bff.session_store().create(data).await?;
    Ok(format!("{}={value}", bff.cookie_name()))
}

/// What [`create_authenticated_test_session`] mints.
#[derive(Debug)]
#[non_exhaustive]
pub struct AuthenticatedTestSession<T: OAuth2Types> {
    /// The client the token is issued to.
    pub client: T::Client,
    /// The user the token is issued for.
    pub user: Option<T::User>,
    /// The scope granted to the token.
    pub scope: Option<Scope>,
    /// The access token's lifetime; an hour by default.
    pub access_token_lifetime: Duration,
    /// The user claims the session endpoint shows.
    pub claims: Option<UserInfoClaims>,
}

impl<T: OAuth2Types> AuthenticatedTestSession<T> {
    /// A token for `client`, with no user, scope or claims, for an hour.
    pub fn new(client: T::Client) -> Self {
        Self {
            client,
            user: None,
            scope: None,
            access_token_lifetime: DEFAULT_ACCESS_TOKEN_LIFETIME,
            claims: None,
        }
    }

    /// Issues the token for `user`.
    #[must_use]
    pub fn with_user(mut self, user: T::User) -> Self {
        self.user = Some(user);
        self
    }

    /// Grants `scope`.
    #[must_use]
    pub fn with_scope(mut self, scope: Scope) -> Self {
        self.scope = Some(scope);
        self
    }

    /// Sets the access token's lifetime.
    #[must_use]
    pub fn with_access_token_lifetime(mut self, lifetime: Duration) -> Self {
        self.access_token_lifetime = lifetime;
        self
    }

    /// Caches `claims` as the session's user.
    #[must_use]
    pub fn with_claims(mut self, claims: UserInfoClaims) -> Self {
        self.claims = Some(claims);
        self
    }
}

/// Saves a real access token in `token_store` and seeds a BFF session that
/// holds it, answering its `Cookie` header value: the setup for a route
/// guarded by the resource server that reads `token_store`.
///
/// # Errors
///
/// The token store's or the session store's error.
pub async fn create_authenticated_test_session<T: OAuth2Types>(
    bff: &Bff,
    token_store: &dyn TokenStore<T>,
    session: AuthenticatedTestSession<T>,
) -> Result<String, OAuth2Error> {
    let access_token = random_token();
    let expires_at = bff.clock().now().checked_add(session.access_token_lifetime);
    let mut token = Token::<T>::new(access_token.clone(), session.client);
    token.access_token_expires_at = expires_at;
    token.user = session.user;
    token.scope = session.scope;
    token_store.save(token).await?;
    let mut tokens = TokenBundle::new(access_token);
    tokens.access_token_expires_at = expires_at;
    let mut seeded = TestSession::new().with_tokens(tokens);
    seeded.user = session.claims;
    create_test_session(bff, seeded).await
}

/// Ages the access token of the session `cookie_header` names so the next
/// request through [`Bff::attach_token`] refreshes it, and answers the
/// `Cookie` header to send next: the same for a stateful store, resealed
/// for a stateless one. The expiry is `expired_at`, or a second ago.
///
/// # Errors
///
/// `invalid_request` when the header names no live session; the store's
/// error otherwise.
pub async fn force_token_expiry(
    bff: &Bff,
    cookie_header: &str,
    expired_at: Option<SystemTime>,
) -> Result<String, OAuth2Error> {
    let value = cookie_value(cookie_header, bff.cookie_name())?;
    let Some(mut data) = bff.session_store().read(&value).await? else {
        return Err(OAuth2Error::new(
            ErrorCode::InvalidRequest,
            format!("force_token_expiry: no session found for cookie value \"{value}\""),
        ));
    };
    let now = bff.clock().now();
    data.tokens.access_token_expires_at =
        Some(expired_at.unwrap_or_else(|| now.checked_sub(Duration::from_secs(1)).unwrap_or(now)));
    data.updated_at = now;
    let value = bff.session_store().update(&value, data).await?;
    Ok(format!("{}={value}", bff.cookie_name()))
}

/// The session the store holds under `cookie_header`, or `None`.
///
/// # Errors
///
/// `invalid_request` when the header has no cookie of the BFF's name; the
/// store's error otherwise.
pub async fn read_test_session(
    bff: &Bff,
    cookie_header: &str,
) -> Result<Option<SessionData>, OAuth2Error> {
    let value = cookie_value(cookie_header, bff.cookie_name())?;
    Ok(bff.session_store().read(&value).await?)
}

fn cookie_value(header: &str, name: &str) -> Result<String, OAuth2Error> {
    if !header.contains('=') {
        return Ok(header.to_owned());
    }
    for cookie in header.split(';') {
        if let Some((key, value)) = cookie.split_once('=')
            && key.trim() == name
        {
            return Ok(value.trim().to_owned());
        }
    }
    Err(OAuth2Error::new(
        ErrorCode::InvalidRequest,
        format!("cookie \"{name}\" not found in header \"{header}\""),
    ))
}

fn random_token() -> String {
    let mut bytes = [0u8; 16];
    fill_random(&mut bytes);
    bytes
        .iter()
        .fold(String::with_capacity(32), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use super::cookie_value;

    #[test]
    fn a_bare_value_is_its_own_cookie() {
        assert_eq!(cookie_value("abc", "s").unwrap(), "abc");
    }

    #[test]
    fn the_named_cookie_is_picked_from_a_header() {
        assert_eq!(cookie_value("a=1; s=two; b=3", "s").unwrap(), "two");
    }

    #[test]
    fn a_header_without_the_cookie_is_refused() {
        assert!(cookie_value("a=1; b=3", "s").is_err());
    }
}
