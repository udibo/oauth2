//! DPoP (RFC 9449) proofs for clients: a P-256 key the client holds and the
//! proof JWT it signs for each request.

use std::fmt;

use serde_json::{Map, Value, json};
use url::Url;

use super::http::client_error;
use crate::clock::{Clock, SystemClock, epoch_seconds};
use crate::crypto::{Active, Provider, SignatureAlgorithm, base64url_encode, random_uuid, sha256};
use crate::error::{ErrorCode, OAuth2Error};

/// A DPoP key: an ES256 private key and its public JWK.
///
/// The private key never leaves the value: there is no accessor for it, and
/// `Debug` shows only the public key.
pub struct DpopKey {
    key: <Active as Provider>::SigningKey,
    public_jwk: Map<String, Value>,
}

impl DpopKey {
    /// Generates a new P-256 key.
    ///
    /// # Errors
    ///
    /// `server_error` when the crypto backend cannot generate the key.
    pub fn generate() -> Result<Self, OAuth2Error> {
        let key = Active::generate_signing_key(SignatureAlgorithm::Es256)
            .map_err(|_| client_error(ErrorCode::Server, "could not generate a DPoP key"))?;
        let jwk = Active::public_jwk(&key);
        let mut public_jwk = Map::new();
        public_jwk.insert("kty".into(), json!(jwk.kty));
        public_jwk.insert("crv".into(), json!(jwk.crv));
        public_jwk.insert("x".into(), json!(jwk.x));
        public_jwk.insert("y".into(), json!(jwk.y));
        Ok(Self { key, public_jwk })
    }

    /// The public key, sent in each proof's header: `kty`, `crv`, `x` and
    /// `y`.
    pub fn public_jwk(&self) -> &Map<String, Value> {
        &self.public_jwk
    }
}

impl fmt::Debug for DpopKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DpopKey")
            .field("public_jwk", &self.public_jwk)
            .finish_non_exhaustive()
    }
}

/// What a DPoP proof names, for [`create_dpop_proof`].
#[derive(Clone, Copy)]
pub struct DpopProofClaims<'a> {
    /// The request method.
    pub method: &'a str,
    /// The request URL; its query and fragment are left out of `htu`.
    pub url: &'a Url,
    /// The access token sent with the request, hashed into `ath`.
    pub access_token: Option<&'a str>,
    /// The server-provided nonce, when the server asked for one.
    pub nonce: Option<&'a str>,
    /// The time source for `iat`. Defaults to the system clock.
    pub clock: Option<&'a dyn Clock>,
}

impl fmt::Debug for DpopProofClaims<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopProofClaims")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

impl<'a> DpopProofClaims<'a> {
    /// A proof of a `method` request to `url`, with no access token, no
    /// nonce and the system clock.
    #[must_use]
    pub fn new(method: &'a str, url: &'a Url) -> Self {
        Self {
            method,
            url,
            access_token: None,
            nonce: None,
            clock: None,
        }
    }

    /// Hashes `access_token` into `ath`.
    #[must_use]
    pub fn with_access_token(mut self, access_token: &'a str) -> Self {
        self.access_token = Some(access_token);
        self
    }

    /// Sends `nonce`, which the server asked for.
    #[must_use]
    pub fn with_nonce(mut self, nonce: &'a str) -> Self {
        self.nonce = Some(nonce);
        self
    }

    /// Reads `iat` from `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: &'a dyn Clock) -> Self {
        self.clock = Some(clock);
        self
    }
}

/// Signs a DPoP proof (RFC 9449 section 4.2) for one request, with a fresh
/// `jti` and the current time as `iat`.
///
/// ```
/// use udibo_oauth2::client::dpop::{DpopKey, DpopProofClaims, create_dpop_proof};
/// use url::Url;
///
/// let key = DpopKey::generate().unwrap();
/// let url = Url::parse("https://api.example.com/orders").unwrap();
/// let claims = DpopProofClaims::new("GET", &url).with_access_token("access-token");
/// let proof = create_dpop_proof(&key, &claims).unwrap();
/// assert_eq!(proof.split('.').count(), 3);
/// ```
///
/// # Errors
///
/// `server_error` when the crypto backend cannot sign.
pub fn create_dpop_proof(
    key: &DpopKey,
    claims: &DpopProofClaims<'_>,
) -> Result<String, OAuth2Error> {
    let url = claims.url;
    let clock = claims.clock.unwrap_or(&SystemClock);
    let mut payload = Map::new();
    payload.insert("jti".into(), json!(random_uuid()));
    payload.insert("htm".into(), json!(claims.method.to_uppercase()));
    payload.insert(
        "htu".into(),
        json!(format!(
            "{}{}",
            url.origin().ascii_serialization(),
            url.path()
        )),
    );
    payload.insert("iat".into(), json!(epoch_seconds(clock)));
    if let Some(access_token) = claims.access_token {
        payload.insert(
            "ath".into(),
            json!(base64url_encode(&sha256(access_token.as_bytes()))),
        );
    }
    if let Some(nonce) = claims.nonce {
        payload.insert("nonce".into(), json!(nonce));
    }
    let payload = Value::Object(payload);
    let header = json!({"typ": "dpop+jwt", "alg": "ES256", "jwk": key.public_jwk});
    let input = format!(
        "{}.{}",
        base64url_encode(header.to_string().as_bytes()),
        base64url_encode(payload.to_string().as_bytes())
    );
    let signature = Active::sign(&key.key, input.as_bytes())
        .map_err(|_| client_error(ErrorCode::Server, "could not sign a DPoP proof"))?;
    Ok(format!("{input}.{}", base64url_encode(&signature)))
}

#[cfg(test)]
mod tests;
