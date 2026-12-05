//! Sign in with Apple client secrets. Apple's "client secret" is a
//! short-lived ES256 JWT the app signs with its `.p8` key:
//! [`generate_apple_client_secret`] signs one, and
//! [`AppleClientSecretFactory`] caches it and signs a new one before it
//! expires.

use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use base64::Engine as _;
use base64::alphabet;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::signing_keys::SigningKey;
use udibo_oauth2::clock::{Clock, SystemClock, epoch_seconds};
use udibo_oauth2::crypto::base64url_encode;
use udibo_oauth2::secret::SecretString;

use super::{ExternalAuthError, ExternalAuthErrorCode};

/// The audience of the client-secret JWT.
pub const APPLE_AUDIENCE: &str = "https://appleid.apple.com";

/// Apple's cap on a client secret's lifetime: six months.
pub const APPLE_CLIENT_SECRET_MAX_TTL: Duration = Duration::from_secs(15_777_000);

/// The default client-secret lifetime, about 180 days, under Apple's cap.
pub const DEFAULT_APPLE_CLIENT_SECRET_TTL: Duration = Duration::from_secs(15_552_000);

/// How long before expiry [`AppleClientSecretFactory`] signs a new secret
/// by default: one hour.
pub const DEFAULT_APPLE_CLIENT_SECRET_RENEW_BEFORE: Duration = Duration::from_secs(60 * 60);

const FORGIVING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// The Apple developer key material a client secret is signed with.
#[derive(Clone)]
pub struct AppleClientSecretOptions {
    team_id: String,
    key_id: String,
    client_id: String,
    private_key: SecretString,
    expires_in: Duration,
    provider_id: String,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for AppleClientSecretOptions {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleClientSecretOptions")
            .field("team_id", &self.team_id)
            .field("key_id", &self.key_id)
            .field("client_id", &self.client_id)
            .field("expires_in", &self.expires_in)
            .finish_non_exhaustive()
    }
}

impl AppleClientSecretOptions {
    /// Key material for a secret:
    ///
    /// - `team_id`: the 10-character Apple Team ID (`iss`), from the Apple
    ///   Developer membership page, not the App ID.
    /// - `key_id`: the Key ID (`kid`) of the `.p8` key, from Certificates,
    ///   Identifiers & Profiles, Keys.
    /// - `client_id`: the Services ID (`sub`) configured for web Sign in with
    ///   Apple, not the app's bundle id.
    /// - `private_key`: the PKCS#8 PEM contents of the `.p8` file, with or
    ///   without its `-----BEGIN PRIVATE KEY-----` lines.
    pub fn new(
        team_id: impl Into<String>,
        key_id: impl Into<String>,
        client_id: impl Into<String>,
        private_key: impl Into<SecretString>,
    ) -> Self {
        Self {
            team_id: team_id.into(),
            key_id: key_id.into(),
            client_id: client_id.into(),
            private_key: private_key.into(),
            expires_in: DEFAULT_APPLE_CLIENT_SECRET_TTL,
            provider_id: "apple".to_owned(),
            clock: Arc::new(SystemClock),
        }
    }

    /// The secret's lifetime, in whole seconds, from one second up to
    /// [`APPLE_CLIENT_SECRET_MAX_TTL`]. Defaults to
    /// [`DEFAULT_APPLE_CLIENT_SECRET_TTL`].
    #[must_use]
    pub fn with_expires_in(mut self, expires_in: Duration) -> Self {
        self.expires_in = expires_in;
        self
    }

    /// The provider id errors name. Defaults to `apple`.
    #[must_use]
    pub fn with_provider_id(mut self, provider_id: impl Into<String>) -> Self {
        self.provider_id = provider_id.into();
        self
    }

    /// The time source for `iat`, `exp` and the factory's renewal. Defaults
    /// to [`SystemClock`].
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    pub(crate) fn client_id(&self) -> &str {
        &self.client_id
    }

    pub(crate) fn clock(&self) -> Arc<dyn Clock> {
        Arc::clone(&self.clock)
    }

    fn config_error(&self, message: String) -> ExternalAuthError {
        ExternalAuthError::new(
            &self.provider_id,
            ExternalAuthErrorCode::Configuration,
            message,
        )
    }

    fn require_non_empty<'a>(
        &self,
        value: &'a str,
        field: &str,
    ) -> Result<&'a str, ExternalAuthError> {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            return Err(self.config_error(format!(
                "Apple {field} is empty — set it from the Apple Developer console."
            )));
        }
        Ok(trimmed)
    }

    fn pkcs8(&self) -> Result<Vec<u8>, ExternalAuthError> {
        let body: String = strip_pem_armor(self.private_key.expose_secret())
            .chars()
            .filter(|character| !character.is_whitespace())
            .collect();
        if body.is_empty() {
            return Err(self.config_error(
                "the Apple private key (.p8) is empty. Paste the PKCS#8 PEM contents of the \
                 AuthKey_*.p8 file Apple lets you download once."
                    .to_owned(),
            ));
        }
        FORGIVING.decode(body).map_err(|error| {
            self.config_error(format!(
                "the Apple private key (.p8) is not valid base64/PEM ({error})."
            ))
        })
    }

    fn import_key(&self, key_id: &str) -> Result<SigningKey, ExternalAuthError> {
        let der = self.pkcs8()?;
        let fail = |problem: &str| {
            self.config_error(format!(
                "the Apple private key (.p8) could not be imported as a P-256 (ES256) key \
                 ({problem}). Confirm you downloaded a \"Sign in with Apple\" key and pasted it \
                 unmodified."
            ))
        };
        let (d, point) = p256_from_pkcs8(&der).map_err(fail)?;
        let (x, y) = point.split_at(32);
        let mut jwk = Map::new();
        for (name, value) in [
            ("kty", "EC".to_owned()),
            ("crv", "P-256".to_owned()),
            ("alg", "ES256".to_owned()),
            ("kid", key_id.to_owned()),
            ("d", base64url_encode(d)),
            ("x", base64url_encode(x)),
            ("y", base64url_encode(y)),
        ] {
            jwk.insert(name.to_owned(), Value::String(value));
        }
        SigningKey::from_jwk(&jwk).map_err(|_| fail("the key does not verify its own signature"))
    }
}

const EC_PUBLIC_KEY_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256_OID: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];

/// One DER element: its tag, its contents and what follows it.
fn der_element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let count = usize::from(first & 0x7f);
        if count == 0 || count > 2 || rest.len() < count {
            return None;
        }
        let (bytes, rest) = rest.split_at(count);
        let length = bytes
            .iter()
            .fold(0usize, |length, byte| (length << 8) | usize::from(*byte));
        (length, rest)
    };
    if rest.len() < length {
        return None;
    }
    let (contents, rest) = rest.split_at(length);
    Some((tag, contents, rest))
}

fn der_expect(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (found, contents, rest) = der_element(input)?;
    (found == tag).then_some((contents, rest))
}

/// The private scalar and uncompressed public point of a PKCS#8
/// `PrivateKeyInfo` holding an RFC 5915 P-256 `ECPrivateKey`.
fn p256_from_pkcs8(der: &[u8]) -> Result<(&[u8], &[u8]), &'static str> {
    const MALFORMED: &str = "not a PKCS#8 EC private key";
    let (info, trailing) = der_expect(der, 0x30).ok_or(MALFORMED)?;
    if !trailing.is_empty() {
        return Err(MALFORMED);
    }
    let (_version, rest) = der_expect(info, 0x02).ok_or(MALFORMED)?;
    let (algorithm, rest) = der_expect(rest, 0x30).ok_or(MALFORMED)?;
    let (oid, parameters) = der_expect(algorithm, 0x06).ok_or(MALFORMED)?;
    if oid != EC_PUBLIC_KEY_OID {
        return Err("not an EC key");
    }
    let (curve, _) = der_expect(parameters, 0x06).ok_or(MALFORMED)?;
    if curve != P256_OID {
        return Err("the key is not on the P-256 curve");
    }
    let (private_key, _attributes) = der_expect(rest, 0x04).ok_or(MALFORMED)?;
    let (ec_key, _) = der_expect(private_key, 0x30).ok_or(MALFORMED)?;
    let (_version, rest) = der_expect(ec_key, 0x02).ok_or(MALFORMED)?;
    let (scalar, mut rest) = der_expect(rest, 0x04).ok_or(MALFORMED)?;
    if scalar.len() != 32 {
        return Err(MALFORMED);
    }
    while !rest.is_empty() {
        let (tag, contents, next) = der_element(rest).ok_or(MALFORMED)?;
        if tag == 0xa0 {
            let (curve, _) = der_expect(contents, 0x06).ok_or(MALFORMED)?;
            if curve != P256_OID {
                return Err("the key is not on the P-256 curve");
            }
        }
        if tag == 0xa1 {
            let (bits, _) = der_expect(contents, 0x03).ok_or(MALFORMED)?;
            return match bits {
                [0, 0x04, point @ ..] if point.len() == 64 => Ok((scalar, point)),
                _ => Err("the public key is not an uncompressed P-256 point"),
            };
        }
        rest = next;
    }
    Err("the key carries no public key")
}

/// Removes every `-----BEGIN …-----` and `-----END …-----` line marker.
fn strip_pem_armor(pem: &str) -> String {
    let mut out = String::with_capacity(pem.len());
    let mut rest = pem;
    while let Some(start) = rest.find("-----") {
        let after = &rest[start + 5..];
        let label = after
            .strip_prefix("BEGIN ")
            .or_else(|| after.strip_prefix("END "));
        let close = label.and_then(|label| {
            let end = label.find('-')?;
            (end > 0 && label[end..].starts_with("-----")).then_some(end)
        });
        match (label, close) {
            (Some(label), Some(end)) => {
                out.push_str(&rest[..start]);
                rest = &label[end + 5..];
            }
            _ => {
                out.push_str(&rest[..start + 5]);
                rest = after;
            }
        }
    }
    out.push_str(rest);
    out
}

/// Signs one Sign in with Apple client secret: an ES256 JWT with header
/// `alg`, `typ` (`JWT`) and `kid`, and claims `iss` (team id), `iat`, `exp`, `aud`
/// ([`APPLE_AUDIENCE`]) and `sub` (Services ID). In a long-lived process use
/// [`AppleClientSecretFactory`], which caches the secret.
///
/// # Errors
///
/// `configuration` naming the input at fault: an empty team id, key id or
/// client id, a `.p8` that is not a P-256 PKCS#8 key, or a lifetime under
/// one second or over [`APPLE_CLIENT_SECRET_MAX_TTL`].
///
/// # Examples
///
/// ```no_run
/// use udibo_oauth2_identity::external::{AppleClientSecretOptions, generate_apple_client_secret};
///
/// let pem = std::env::var("APPLE_PRIVATE_KEY")?;
/// let secret = generate_apple_client_secret(&AppleClientSecretOptions::new(
///     "ABCDE12345",
///     "KEY1234567",
///     "com.example.web",
///     pem,
/// ))?;
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn generate_apple_client_secret(
    options: &AppleClientSecretOptions,
) -> Result<String, ExternalAuthError> {
    sign(options).map(|(secret, _)| secret)
}

fn sign(options: &AppleClientSecretOptions) -> Result<(String, u64), ExternalAuthError> {
    let team_id = options.require_non_empty(&options.team_id, "team id")?;
    let key_id = options.require_non_empty(&options.key_id, "key id")?;
    let client_id = options.require_non_empty(&options.client_id, "client id (Services ID)")?;
    let ttl = options.expires_in;
    if ttl.as_secs() == 0 || ttl > APPLE_CLIENT_SECRET_MAX_TTL || ttl.subsec_nanos() != 0 {
        return Err(options.config_error(format!(
            "Apple client secret TTL must be a whole number of seconds between 1 and {} (6 \
             months); got {}.",
            APPLE_CLIENT_SECRET_MAX_TTL.as_secs(),
            ttl.as_secs_f64()
        )));
    }
    let key = options.import_key(key_id)?;
    let now = epoch_seconds(options.clock.as_ref());
    let exp = now.saturating_add(ttl.as_secs());
    let payload = json!({
        "iss": team_id,
        "iat": now,
        "exp": exp,
        "aud": APPLE_AUDIENCE,
        "sub": client_id,
    });
    let secret = key.sign_jwt(&payload, &Map::new()).map_err(|error| {
        options.config_error(format!(
            "the Apple private key (.p8) could not sign ({}).",
            error.description().unwrap_or_default()
        ))
    })?;
    Ok((secret, exp))
}

/// Where [`AppleProvider`](super::AppleProvider) gets the client secret for
/// each code exchange. [`AppleClientSecretFactory`] is the usual one; a test
/// can return a fixed string.
#[async_trait::async_trait]
pub trait AppleClientSecretSource: Send + Sync {
    /// The client-secret JWT for one exchange.
    async fn client_secret(&self) -> Result<String, ExternalAuthError>;
}

/// A client-secret source that signs on the first call, caches the secret,
/// and signs a new one once the cached one is within `renew_before` of
/// expiry. The key material is checked on the first call, not at
/// construction; a failed call caches nothing.
pub struct AppleClientSecretFactory {
    options: AppleClientSecretOptions,
    renew_before: Duration,
    cached: Mutex<Option<(String, u64)>>,
}

impl fmt::Debug for AppleClientSecretFactory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppleClientSecretFactory")
            .field("options", &self.options)
            .field("renew_before", &self.renew_before)
            .finish_non_exhaustive()
    }
}

impl AppleClientSecretFactory {
    /// A factory over `options`, renewing
    /// [`DEFAULT_APPLE_CLIENT_SECRET_RENEW_BEFORE`] before expiry.
    pub fn new(options: AppleClientSecretOptions) -> Self {
        Self {
            options,
            renew_before: DEFAULT_APPLE_CLIENT_SECRET_RENEW_BEFORE,
            cached: Mutex::new(None),
        }
    }

    /// How long before expiry to sign a new secret.
    #[must_use]
    pub fn with_renew_before(mut self, renew_before: Duration) -> Self {
        self.renew_before = renew_before;
        self
    }

    /// The cached secret, or a newly signed one.
    ///
    /// # Errors
    ///
    /// As [`generate_apple_client_secret`].
    pub fn get(&self) -> Result<String, ExternalAuthError> {
        let now = epoch_seconds(self.options.clock.as_ref());
        let mut cached = self
            .cached
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((secret, expires_at)) = cached.as_ref()
            && now < expires_at.saturating_sub(self.renew_before.as_secs())
        {
            return Ok(secret.clone());
        }
        let (secret, expires_at) = sign(&self.options)?;
        *cached = Some((secret.clone(), expires_at));
        Ok(secret)
    }
}

#[async_trait::async_trait]
impl AppleClientSecretSource for AppleClientSecretFactory {
    async fn client_secret(&self) -> Result<String, ExternalAuthError> {
        self.get()
    }
}

#[cfg(test)]
pub(crate) mod tests;
