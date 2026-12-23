use std::fmt;
use std::marker::PhantomData;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method};
use serde_json::Value;
use url::Url;

use self::cache::AnswerCache;
use super::claims::{actor_from_claims, confirmation_from_claims, time_from_epoch_seconds};
use super::jwks::config_error;
use crate::OAuth2Types;
use crate::basic_auth::encode_basic_auth;
use crate::clock::Clock;
use crate::error::{OAuth2Error, ServiceError};
use crate::models::{IntrospectionResponse, Token};
use crate::scope::Scope;
use crate::secret::SecretString;
use crate::services::TokenReader;
use crate::transport::{HttpClient, HttpLimits, send_for_json};

mod cache;

/// The longest an [`IntrospectionTokenReader`] may reuse an active answer.
pub const MAX_INTROSPECTION_CACHE_TTL: Duration = Duration::from_secs(5 * 60);

/// The most active answers a caching [`IntrospectionTokenReader`] keeps by
/// default.
pub const DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES: usize = 10_000;

/// How long an [`IntrospectionTokenReader`] waits for the endpoint by
/// default.
pub const DEFAULT_INTROSPECTION_TIMEOUT: Duration = Duration::from_secs(5);

/// The largest introspection response, in bytes, an
/// [`IntrospectionTokenReader`] reads by default.
pub const DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES: usize = 64 * 1024;

const FORM_CONTENT_TYPE: &str = "application/x-www-form-urlencoded";

/// Projects an active introspection response into the resource server's
/// client and user types. RFC 7662 fixes only a few members, and an
/// authorization server may add its own, so the projection is the
/// application's.
///
/// This package's authorization server sets `sub` only when the token has a
/// user, so `response.sub` alone tells a user token from a machine token.
/// Another authorization server may set `sub` to the client id on a machine
/// token; check how yours answers.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait IntrospectionMapper<T: OAuth2Types>: Send + Sync {
    /// The client the token was issued to. Look it up by `client_id` here
    /// when the response alone is not enough.
    async fn client(&self, response: &IntrospectionResponse) -> Result<T::Client, ServiceError>;

    /// The user the token was issued for, or `None` for a machine token.
    /// Defaults to `None`, for a resource server that never reads the user.
    async fn user(
        &self,
        response: &IntrospectionResponse,
    ) -> Result<Option<T::User>, ServiceError> {
        let _ = response;
        Ok(None)
    }
}

/// Reads access tokens by asking the authorization server's introspection
/// endpoint (RFC 7662), for a resource server separate from the
/// authorization server.
///
/// The reader authenticates with HTTP Basic client credentials and accepts a
/// token only when the endpoint answers `active: true` with a `token_type`
/// of `Bearer`, or `DPoP` with a `cnf.jkt` key binding (RFC 9449 section
/// 6.2). RFC 7662 answers for refresh tokens too, so without the
/// `token_type` check a refresh token presented as a bearer token would
/// authenticate; an endpoint that omits `token_type` cannot be read by this
/// reader.
///
/// It does not check `aud` or `iss`. When one authorization server issues
/// tokens for several APIs, check the audience yourself (it is in
/// [`Token::claims`]) or have the endpoint scope its answers.
pub struct IntrospectionTokenReader<T: OAuth2Types, M, H> {
    endpoint: Url,
    client_id: String,
    client_secret: SecretString,
    mapper: M,
    http: H,
    timeout: Duration,
    max_response_bytes: NonZeroUsize,
    cache: AnswerCache,
    types: PhantomData<fn() -> T>,
}

impl<T: OAuth2Types, M, H> fmt::Debug for IntrospectionTokenReader<T, M, H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IntrospectionTokenReader")
            .field("endpoint", &self.endpoint.as_str())
            .field("client_id", &self.client_id)
            .field("timeout", &self.timeout)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("cache_ttl", &self.cache.ttl)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, M, H> IntrospectionTokenReader<T, M, H> {
    /// A reader that asks `endpoint`, authenticating as `client_id` with
    /// `client_secret`, projects active responses with `mapper`, and sends
    /// through `http`. It waits
    /// [`DEFAULT_INTROSPECTION_TIMEOUT`] and reads at most
    /// [`DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES`].
    pub fn new(
        endpoint: Url,
        client_id: impl Into<String>,
        client_secret: impl Into<SecretString>,
        mapper: M,
        http: H,
    ) -> Self {
        Self {
            endpoint,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            mapper,
            http,
            timeout: DEFAULT_INTROSPECTION_TIMEOUT,
            max_response_bytes: NonZeroUsize::new(DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES)
                .unwrap_or(NonZeroUsize::MIN),
            cache: AnswerCache::new(
                NonZeroUsize::new(DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES)
                    .unwrap_or(NonZeroUsize::MIN),
            ),
            types: PhantomData,
        }
    }

    /// Sets how long to wait for the endpoint, counting the whole response.
    /// Introspection sits on the path of every request, so an endpoint that
    /// stops answering must not hang them all.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Sets the largest response, in bytes, to read. A larger one is a
    /// `server_error`.
    #[must_use]
    pub fn with_max_response_bytes(mut self, max_response_bytes: NonZeroUsize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Reuses an active answer for the same token for up to `ttl` instead of
    /// asking again. Off by default (zero), so every request is introspected.
    ///
    /// A reused answer is checked and mapped again on every request and never
    /// outlives the token's `exp`. The cache is keyed by a SHA-256 digest,
    /// never the token, and its window ends by whichever of the monotonic and
    /// the wall clock says so first. For up to `ttl`, a token the
    /// authorization server revoked, or whose user lost a permission, still
    /// authenticates here, so keep it short where that matters.
    ///
    /// # Errors
    ///
    /// When `ttl` is longer than [`MAX_INTROSPECTION_CACHE_TTL`].
    pub fn with_cache_ttl(mut self, ttl: Duration) -> Result<Self, OAuth2Error> {
        if ttl > MAX_INTROSPECTION_CACHE_TTL {
            return Err(config_error(
                "the introspection cache lifetime must be at most five minutes",
            ));
        }
        self.cache.ttl = ttl;
        Ok(self)
    }

    /// Sets how many active answers the cache holds (default
    /// [`DEFAULT_INTROSPECTION_CACHE_MAX_ENTRIES`]). The oldest is dropped
    /// first. Each answer is at most the largest response the reader reads.
    #[must_use]
    pub fn with_cache_max_entries(mut self, max_entries: NonZeroUsize) -> Self {
        self.cache.max_entries = max_entries;
        self
    }

    /// Sets the wall clock the cache is judged on.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.cache.clock = clock;
        self
    }

    /// The introspection endpoint.
    pub fn endpoint(&self) -> &Url {
        &self.endpoint
    }

    fn request(&self, access_token: &str) -> Result<http::Request<Bytes>, OAuth2Error> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("token", access_token)
            .finish();
        let mut authorization = HeaderValue::try_from(encode_basic_auth(
            &self.client_id,
            self.client_secret.expose_secret(),
        ))
        .map_err(OAuth2Error::unexpected)?;
        authorization.set_sensitive(true);
        http::Request::builder()
            .method(Method::POST)
            .uri(self.endpoint.as_str())
            .header(CONTENT_TYPE, FORM_CONTENT_TYPE)
            .header(AUTHORIZATION, authorization)
            .body(Bytes::from(body))
            .map_err(OAuth2Error::unexpected)
    }
}

impl<T: OAuth2Types, M, H: HttpClient> IntrospectionTokenReader<T, M, H> {
    async fn introspect(&self, access_token: &str) -> Result<Value, OAuth2Error> {
        let limits = HttpLimits::new(self.timeout, self.max_response_bytes.get());
        send_for_json(
            &self.http,
            self.request(access_token)?,
            limits,
            "token introspection",
        )
        .await
    }

    async fn answer(&self, access_token: &str) -> Result<Value, OAuth2Error> {
        if self.cache.ttl.is_zero() {
            return self.introspect(access_token).await;
        }
        let key = AnswerCache::key(access_token);
        let asked = self.cache.now();
        if let Some(claims) = self.cache.get(&key, asked) {
            return Ok(Value::Object(claims));
        }
        let answer = self.introspect(access_token).await?;
        self.cache.keep(key, &answer, asked);
        Ok(answer)
    }
}

#[async_trait]
impl<T, M, H> TokenReader<T> for IntrospectionTokenReader<T, M, H>
where
    T: OAuth2Types,
    M: IntrospectionMapper<T>,
    H: HttpClient,
{
    /// The token the endpoint reports active, or `None` when it does not
    /// answer `active: true` (the boolean), does not name a bearer or bound
    /// DPoP access token, or sends a member in the wrong shape: an `exp`
    /// that is not a number, a malformed `act` or `cnf`, or a scope the
    /// scope type refuses.
    ///
    /// # Errors
    ///
    /// `temporarily_unavailable` when the endpoint cannot be reached, times
    /// out or answers `5xx`, so a down authorization server is told apart
    /// from an invalid token. `server_error` when it redirects (the token is
    /// never re-sent), answers any other non-`2xx` status, such as a refusal
    /// of the reader's own credentials, or sends a body that is too large or
    /// not JSON. Whatever the mapper returns.
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, ServiceError> {
        let Value::Object(claims) = self.answer(access_token).await? else {
            return Ok(None);
        };
        if claims.get("active") != Some(&Value::Bool(true)) {
            return Ok(None);
        }
        let dpop = match claims.get("token_type").and_then(Value::as_str) {
            Some(kind) if kind.eq_ignore_ascii_case("bearer") => false,
            Some(kind) if kind.eq_ignore_ascii_case("dpop") => true,
            _ => return Ok(None),
        };
        let expires_at = match claims.get("exp") {
            None => None,
            Some(exp) => match exp.as_f64().and_then(time_from_epoch_seconds) {
                Some(time) => Some(time),
                None => return Ok(None),
            },
        };
        let (Ok(actor), Ok(confirmation)) = (
            actor_from_claims(&claims),
            confirmation_from_claims(&claims),
        ) else {
            return Ok(None);
        };
        if dpop && confirmation.is_none() {
            return Ok(None);
        }
        let Ok(response) =
            serde_json::from_value::<IntrospectionResponse>(Value::Object(claims.clone()))
        else {
            return Ok(None);
        };
        let scope = match response.scope.as_deref() {
            None | Some("") => None,
            Some(scope) => match scope.parse::<Scope>() {
                Ok(scope) => Some(scope),
                Err(_) => return Ok(None),
            },
        };

        let client = self.mapper.client(&response).await?;
        let user = self.mapper.user(&response).await?;

        let mut token = Token::new(access_token, client);
        token.access_token_expires_at = expires_at;
        token.user = user;
        token.scope = scope;
        token.actor = actor;
        token.confirmation = confirmation;
        token.claims = Some(claims);
        Ok(Some(token))
    }
}

#[cfg(test)]
mod tests;
