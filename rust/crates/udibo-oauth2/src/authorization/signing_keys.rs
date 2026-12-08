//! OpenID Connect signing keys and compact JWS signing: the keys behind ID
//! tokens, the JWKS endpoint and [`JwtTokenGenerator`]'s signed access
//! tokens.
//!
//! Keys are ES256 by default. RS256 keys are there for relying parties that
//! need the algorithm OpenID Connect Core §15.1 makes mandatory to implement,
//! and ML-DSA-44, ML-DSA-65 and ML-DSA-87 keys (FIPS 204, RFC 9964) for
//! post-quantum signatures. A provider holds at most one current key per
//! algorithm.
//!
//! Generate a key once with [`SigningKey::generate`], store
//! [`SigningKey::to_jwk`] in a secret manager, and load it on every start
//! with [`SigningKey::from_jwk`], so every instance of a multi-instance
//! deployment signs with the same key.
//!
//! ```
//! use udibo_oauth2::authorization::signing_keys::{
//!     SigningKey, SigningKeyProvider, StaticSigningKeyProvider,
//! };
//! use udibo_oauth2::models::SigningAlgorithm;
//!
//! # futures_executor::block_on(async {
//! let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
//! let stored = key.to_jwk().unwrap();
//! let loaded = SigningKey::from_jwk(&stored).unwrap();
//! assert_eq!(loaded.kid(), key.kid());
//!
//! let provider = StaticSigningKeyProvider::new([loaded]).unwrap();
//! assert_eq!(provider.public_jwks().await.unwrap().keys.len(), 1);
//! # });
//! ```

use std::borrow::Cow;
use std::fmt;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::OAuth2Types;
use crate::clock::{Clock, SystemClock, epoch_seconds, is_jwt_expired};
use crate::crypto::{
    Active, Jwk, Provider, SignatureAlgorithm, base64url_decode, base64url_decode_canonical,
    base64url_encode, jwk_thumbprint, random_token,
};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::{AccessTokenFormat, AuthenticationContext, Client, SigningAlgorithm, User};
use crate::scope::Scope;
use crate::secret::SecretString;
use crate::services::{AccessTokenRequest, RefreshTokenRequest, TokenGenerator, random_uuid};

/// The default largest ID token, in bytes, the authorization server issues.
/// A browser only guarantees 4,096 bytes per cookie, name and attributes
/// included (RFC 6265 §6.1), so this leaves room for both. With typical
/// claims, ES256, RS256 and ML-DSA-44 ID tokens fit; ML-DSA-65 and ML-DSA-87
/// do not.
pub const DEFAULT_MAX_ID_TOKEN_BYTES: usize = 3900;

/// The default largest JWT access token, in bytes, that [`JwtTokenGenerator`]
/// issues. Common proxies cap one request header at 8 KB, and the token
/// travels in the `Authorization` header. Every algorithm fits with typical
/// claims.
pub const DEFAULT_MAX_ACCESS_TOKEN_BYTES: usize = 7900;

const MINIMUM_RSA_MODULUS_BYTES: usize = 256;
const DEFAULT_ACCESS_TOKEN_LIFETIME: Duration = Duration::from_secs(3600);

fn config_error(description: impl Into<Cow<'static, str>>) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::Server, description)
}

fn signature_algorithm(alg: SigningAlgorithm) -> SignatureAlgorithm {
    match alg {
        SigningAlgorithm::Es256 => SignatureAlgorithm::Es256,
        SigningAlgorithm::Rs256 => SignatureAlgorithm::Rs256,
        SigningAlgorithm::MlDsa44 => SignatureAlgorithm::MlDsa44,
        SigningAlgorithm::MlDsa65 => SignatureAlgorithm::MlDsa65,
        SigningAlgorithm::MlDsa87 => SignatureAlgorithm::MlDsa87,
    }
}

/// The key type JWKs of `alg` carry.
fn key_type(alg: SigningAlgorithm) -> &'static str {
    signature_algorithm(alg).key_type()
}

/// The algorithm of a JWK: its `alg`, else RS256 for an RSA key and ES256
/// otherwise.
fn algorithm_of_jwk(jwk: &Jwk) -> Result<SigningAlgorithm, OAuth2Error> {
    let alg = match jwk.alg.as_deref() {
        Some(alg) => alg
            .parse::<SigningAlgorithm>()
            .map_err(|_| config_error(format!("unsupported signing key algorithm: {alg}")))?,
        None if jwk.kty == "RSA" => SigningAlgorithm::Rs256,
        None => SigningAlgorithm::Es256,
    };
    if jwk.kty != key_type(alg) {
        return Err(config_error(format!(
            "a {alg} signing key must be a {} JWK",
            key_type(alg)
        )));
    }
    if alg == SigningAlgorithm::Rs256 {
        let modulus = jwk
            .n
            .as_deref()
            .and_then(|n| base64url_decode(n).ok())
            .map_or(0, |n| n.len());
        if modulus < MINIMUM_RSA_MODULUS_BYTES {
            return Err(config_error(
                "an RS256 signing key needs a modulus of at least 2048 bits",
            ));
        }
    }
    Ok(alg)
}

fn public_jwk_of(jwk: &Jwk, kid: &str, alg: SigningAlgorithm) -> Map<String, Value> {
    let mut public = Map::new();
    public.insert("kty".into(), Value::from(jwk.kty.clone()));
    let members: Vec<(&str, &Option<String>)> = match alg {
        SigningAlgorithm::Rs256 => vec![("n", &jwk.n), ("e", &jwk.e)],
        SigningAlgorithm::Es256 => vec![("crv", &jwk.crv), ("x", &jwk.x), ("y", &jwk.y)],
        SigningAlgorithm::MlDsa44 | SigningAlgorithm::MlDsa65 | SigningAlgorithm::MlDsa87 => {
            vec![("pub", &jwk.public)]
        }
    };
    for (name, value) in members {
        if let Some(value) = value {
            public.insert(name.into(), Value::from(value.clone()));
        }
    }
    public.insert("kid".into(), Value::from(kid));
    public.insert("alg".into(), Value::from(alg.as_str()));
    public.insert("use".into(), Value::from("sig"));
    public
}

fn jwk_from_map(jwk: &Map<String, Value>) -> Result<Jwk, OAuth2Error> {
    serde_json::from_value(Value::Object(jwk.clone()))
        .map_err(|_| config_error("the signing key is not a valid JWK"))
}

/// A ready-to-use signing key: the private half signs, and the public JWK is
/// published from the JWKS endpoint. Cloning shares the key.
#[derive(Clone)]
pub struct SigningKey {
    kid: String,
    alg: SigningAlgorithm,
    key: Arc<<Active as Provider>::SigningKey>,
    public_jwk: Map<String, Value>,
}

impl fmt::Debug for SigningKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigningKey")
            .field("kid", &self.kid)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
}

impl SigningKey {
    /// Generates a new key for `alg` with a random `kid`. RS256 keys are
    /// 2048-bit.
    ///
    /// # Errors
    ///
    /// `server_error` when the crypto backend cannot generate the key, such
    /// as RS256 with the `rust-crypto` backend.
    pub fn generate(alg: SigningAlgorithm) -> Result<Self, OAuth2Error> {
        let key = Active::generate_signing_key(signature_algorithm(alg)).map_err(|error| {
            config_error(format!("could not generate a {alg} signing key: {error}"))
        })?;
        let kid = random_uuid();
        let public_jwk = public_jwk_of(&Active::public_jwk(&key), &kid, alg);
        Ok(Self {
            kid,
            alg,
            key: Arc::new(key),
            public_jwk,
        })
    }

    /// Imports a key exported with [`to_jwk`](Self::to_jwk). The algorithm is
    /// the JWK's `alg`, or RS256 for an RSA key and ES256 otherwise when it
    /// has none; an ML-DSA key is an RFC 9964 `AKP` JWK, whose `alg` is
    /// required. A JWK with a `kid` keeps it. One without gets its RFC 7638
    /// thumbprint, so every instance importing the same key publishes and
    /// stamps the same `kid`.
    ///
    /// # Errors
    ///
    /// `server_error` when the `alg` is unsupported or does not match the key
    /// type, an RSA modulus is shorter than 2048 bits, `kid` is not a string,
    /// the key does not import, or its public members do not verify a
    /// signature its private key makes.
    pub fn from_jwk(jwk: &Map<String, Value>) -> Result<Self, OAuth2Error> {
        if jwk.get("kid").is_some_and(|kid| !kid.is_string()) {
            return Err(config_error("the signing key's kid must be a string"));
        }
        let parsed = jwk_from_map(jwk)?;
        let alg = algorithm_of_jwk(&parsed)?;
        let key =
            Active::signing_key_from_jwk(signature_algorithm(alg), &parsed).map_err(|error| {
                config_error(format!("could not import the {alg} signing key: {error}"))
            })?;
        let kid = match parsed.kid.clone() {
            Some(kid) => kid,
            None => jwk_thumbprint(jwk).map_err(|_| {
                config_error(format!(
                    "could not compute the {alg} signing key's thumbprint"
                ))
            })?,
        };
        let key = Self {
            public_jwk: public_jwk_of(&parsed, &kid, alg),
            kid,
            alg,
            key: Arc::new(key),
        };
        let probe = key.sign_jwt(&Map::new(), &Map::new())?;
        if verify_jwt(&probe, &key.public_jwk, &VerifyJwtOptions::default()).is_none() {
            return Err(config_error(format!(
                "the {alg} signing key's public half does not verify its own signature"
            )));
        }
        Ok(key)
    }

    /// Exports the key, private material included, as a JWK with its `kid`
    /// and `alg`, for storing in a secret manager. Guard it like any
    /// credential.
    ///
    /// # Errors
    ///
    /// `server_error` when the crypto backend cannot export the key.
    pub fn to_jwk(&self) -> Result<Map<String, Value>, OAuth2Error> {
        let jwk = Active::signing_key_to_jwk(&self.key).map_err(|error| {
            config_error(format!(
                "could not export the {} signing key: {error}",
                self.alg
            ))
        })?;
        let mut map = match serde_json::to_value(jwk).map_err(OAuth2Error::unexpected)? {
            Value::Object(map) => map,
            _ => Map::new(),
        };
        map.insert("kid".into(), Value::from(self.kid.clone()));
        map.insert("alg".into(), Value::from(self.alg.as_str()));
        Ok(map)
    }

    /// The key id, stamped into JWS headers and the JWKS entry.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The algorithm the key signs with.
    pub fn alg(&self) -> SigningAlgorithm {
        self.alg
    }

    /// The public JWK served from the JWKS endpoint: the key type's public
    /// members, `kid`, `alg` and `use: "sig"`.
    pub fn public_jwk(&self) -> &Map<String, Value> {
        &self.public_jwk
    }

    /// Signs a compact JWS (`header.payload.signature`), the primitive behind
    /// ID tokens and JWT access tokens. The header is `alg`, `typ: "JWT"` and
    /// `kid`, in that order, with `header`'s members replacing or following
    /// them.
    ///
    /// # Errors
    ///
    /// `server_error` when the payload does not serialize or the crypto
    /// backend cannot sign.
    pub fn sign_jwt<P: Serialize + ?Sized>(
        &self,
        payload: &P,
        header: &Map<String, Value>,
    ) -> Result<String, OAuth2Error> {
        let mut members: Vec<(String, Value)> = vec![
            ("alg".into(), Value::from(self.alg.as_str())),
            ("typ".into(), Value::from("JWT")),
            ("kid".into(), Value::from(self.kid.clone())),
        ];
        for (name, value) in header {
            match members.iter_mut().find(|(existing, _)| existing == name) {
                Some(member) => member.1 = value.clone(),
                None => members.push((name.clone(), value.clone())),
            }
        }
        let mut header_json = String::from("{");
        for (index, (name, value)) in members.iter().enumerate() {
            if index > 0 {
                header_json.push(',');
            }
            header_json.push_str(&Value::from(name.as_str()).to_string());
            header_json.push(':');
            header_json.push_str(&value.to_string());
        }
        header_json.push('}');
        let payload_json = serde_json::to_string(payload).map_err(OAuth2Error::unexpected)?;
        let input = format!(
            "{}.{}",
            base64url_encode(header_json.as_bytes()),
            base64url_encode(payload_json.as_bytes())
        );
        let signature = Active::sign(&self.key, input.as_bytes()).map_err(|error| {
            config_error(format!("could not sign with the {} key: {error}", self.alg))
        })?;
        Ok(format!("{input}.{}", base64url_encode(&signature)))
    }
}

/// A JSON Web Key Set (RFC 7517 §5), as the JWKS endpoint serves it.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Jwks {
    /// The public keys.
    pub keys: Vec<Map<String, Value>>,
}

/// Provides the server's signing keys. Key storage and rotation stay the
/// application's; [`StaticSigningKeyProvider`] and
/// [`RotatingSigningKeyProvider`] cover fixed keys and a rotation window.
///
/// Errors convert like a store's ([`ServiceError`]):
/// return an [`OAuth2Error`] itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait SigningKeyProvider: Send + Sync {
    /// The key new tokens are signed with: the default key for `None`, the
    /// current key for `alg` otherwise.
    ///
    /// # Errors
    ///
    /// An error when there is no current key for `alg`. A provider that
    /// ignores `alg` must list only its default key's algorithm in
    /// [`signing_algorithms`](Self::signing_algorithms).
    async fn signing_key(&self, alg: Option<SigningAlgorithm>) -> Result<SigningKey, ServiceError>;

    /// Every public key a verifier may need: the current keys and retired
    /// keys whose tokens have not all expired.
    ///
    /// # Errors
    ///
    /// Any error loading the keys.
    async fn public_jwks(&self) -> Result<Jwks, ServiceError>;

    /// The algorithms this provider has a current key for, default first.
    /// Discovery advertises them as `id_token_signing_alg_values_supported`,
    /// and a client may only choose one of them. Defaults to ES256 alone.
    fn signing_algorithms(&self) -> Cow<'_, [SigningAlgorithm]> {
        Cow::Borrowed(&[SigningAlgorithm::Es256])
    }
}

#[derive(Clone, Debug)]
struct CurrentKeys {
    keys: Vec<SigningKey>,
    algorithms: Vec<SigningAlgorithm>,
}

impl CurrentKeys {
    fn new(keys: impl IntoIterator<Item = SigningKey>) -> Result<Self, OAuth2Error> {
        let mut current: Vec<SigningKey> = Vec::new();
        for key in keys {
            if current.iter().any(|existing| existing.kid == key.kid) {
                return Err(config_error(format!(
                    "two current signing keys share the kid {}: give each key its own kid",
                    key.kid
                )));
            }
            if current.iter().any(|existing| existing.alg == key.alg) {
                return Err(config_error(format!(
                    "more than one current {} signing key: keep one current key per algorithm and publish retired ones as previous keys",
                    key.alg
                )));
            }
            current.push(key);
        }
        if current.is_empty() {
            return Err(config_error("at least one signing key is required"));
        }
        let algorithms = current.iter().map(|key| key.alg).collect();
        Ok(Self {
            keys: current,
            algorithms,
        })
    }

    fn select(&self, alg: Option<SigningAlgorithm>) -> Result<SigningKey, OAuth2Error> {
        let key = match alg {
            None => self.keys.first(),
            Some(alg) => self.keys.iter().find(|key| key.alg == alg),
        };
        key.cloned().ok_or_else(|| {
            config_error(match alg {
                Some(alg) => format!("no current {alg} signing key"),
                None => "no current signing key".to_owned(),
            })
        })
    }
}

/// A [`SigningKeyProvider`] over fixed keys: one key, or one per algorithm
/// with the first as the default.
///
/// ```
/// use udibo_oauth2::authorization::signing_keys::{
///     SigningKey, SigningKeyProvider, StaticSigningKeyProvider,
/// };
/// use udibo_oauth2::models::SigningAlgorithm;
///
/// let provider = StaticSigningKeyProvider::new([
///     SigningKey::generate(SigningAlgorithm::Es256).unwrap(),
///     SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap(),
/// ])
/// .unwrap();
/// assert_eq!(
///     provider.signing_algorithms().as_ref(),
///     [SigningAlgorithm::Es256, SigningAlgorithm::MlDsa44]
/// );
/// ```
#[derive(Clone, Debug)]
pub struct StaticSigningKeyProvider {
    current: CurrentKeys,
}

impl StaticSigningKeyProvider {
    /// Fixes the keys this provider signs with and publishes.
    ///
    /// # Errors
    ///
    /// `server_error` when no key is given, or two keys share an algorithm or
    /// a `kid`.
    pub fn new(keys: impl IntoIterator<Item = SigningKey>) -> Result<Self, OAuth2Error> {
        Ok(Self {
            current: CurrentKeys::new(keys)?,
        })
    }
}

#[async_trait]
impl SigningKeyProvider for StaticSigningKeyProvider {
    async fn signing_key(&self, alg: Option<SigningAlgorithm>) -> Result<SigningKey, ServiceError> {
        Ok(self.current.select(alg)?)
    }

    async fn public_jwks(&self) -> Result<Jwks, ServiceError> {
        Ok(Jwks {
            keys: self
                .current
                .keys
                .iter()
                .map(|key| key.public_jwk.clone())
                .collect(),
        })
    }

    fn signing_algorithms(&self) -> Cow<'_, [SigningAlgorithm]> {
        Cow::Borrowed(&self.current.algorithms)
    }
}

/// A [`SigningKeyProvider`] for rotating the signing key through a JWKS grace
/// window: it signs with the current keys only, while previous keys stay
/// published so outstanding tokens keep verifying until they expire and
/// every consumer has refetched the JWKS.
///
/// To rotate, make the new key current, move the old one to the previous
/// keys, and keep it there for at least the longest token lifetime. Keys are
/// published current first and de-duplicated by `kid`. With no previous keys
/// it behaves exactly as [`StaticSigningKeyProvider`].
///
/// ```
/// use udibo_oauth2::authorization::signing_keys::{
///     RotatingSigningKeyProvider, SigningKey, SigningKeyProvider,
/// };
/// use udibo_oauth2::models::SigningAlgorithm;
///
/// # futures_executor::block_on(async {
/// let new = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
/// let old = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
/// let provider = RotatingSigningKeyProvider::new([new.clone()], [old]).unwrap();
/// assert_eq!(provider.signing_key(None).await.unwrap().kid(), new.kid());
/// assert_eq!(provider.public_jwks().await.unwrap().keys.len(), 2);
/// # });
/// ```
#[derive(Clone, Debug)]
pub struct RotatingSigningKeyProvider {
    current: CurrentKeys,
    published: Jwks,
}

impl RotatingSigningKeyProvider {
    /// Signs with `current` (one key, or one per algorithm with the default
    /// first) and publishes `current` and `previous`.
    ///
    /// # Errors
    ///
    /// `server_error` when no current key is given, or two current keys share
    /// an algorithm or a `kid`.
    pub fn new(
        current: impl IntoIterator<Item = SigningKey>,
        previous: impl IntoIterator<Item = SigningKey>,
    ) -> Result<Self, OAuth2Error> {
        let current = CurrentKeys::new(current)?;
        let mut seen: Vec<String> = Vec::new();
        let mut keys = Vec::new();
        for key in current.keys.iter().cloned().chain(previous) {
            if seen.contains(&key.kid) {
                continue;
            }
            seen.push(key.kid.clone());
            keys.push(key.public_jwk);
        }
        Ok(Self {
            current,
            published: Jwks { keys },
        })
    }
}

#[async_trait]
impl SigningKeyProvider for RotatingSigningKeyProvider {
    async fn signing_key(&self, alg: Option<SigningAlgorithm>) -> Result<SigningKey, ServiceError> {
        Ok(self.current.select(alg)?)
    }

    async fn public_jwks(&self) -> Result<Jwks, ServiceError> {
        Ok(self.published.clone())
    }

    fn signing_algorithms(&self) -> Cow<'_, [SigningAlgorithm]> {
        Cow::Borrowed(&self.current.algorithms)
    }
}

/// Options for [`verify_jwt`].
#[derive(Clone, Copy, Debug, Default)]
#[non_exhaustive]
pub struct VerifyJwtOptions<'a> {
    /// Accept a payload whose `exp` has passed. Only for a token used as a
    /// hint rather than as authority, such as RP-initiated logout's
    /// `id_token_hint`; never for a token that authorizes something.
    pub ignore_expiration: bool,
    /// The time source for the `exp` check; the system clock when `None`.
    pub clock: Option<&'a dyn Clock>,
}

impl<'a> VerifyJwtOptions<'a> {
    /// Accepts a payload whose `exp` has passed.
    #[must_use]
    pub fn ignoring_expiration(mut self) -> Self {
        self.ignore_expiration = true;
        self
    }

    /// Checks `exp` against `clock`.
    #[must_use]
    pub fn with_clock(mut self, clock: &'a dyn Clock) -> Self {
        self.clock = Some(clock);
        self
    }
}

/// Verifies a compact JWS against a public JWK and returns its payload, or
/// `None` when the signature or shape is invalid, the header's `alg` is not
/// the key's algorithm, or a numeric `exp` is not in the future. The key's
/// algorithm is its JWK `alg`, else RS256 for an RSA key and ES256
/// otherwise. Nothing else is checked: a payload with no `exp` passes, and
/// `iss`, `aud` and `nbf` are the caller's to check. Resource servers should
/// use [`JwksTokenReader`](crate::resource::JwksTokenReader) instead.
pub fn verify_jwt(
    jwt: &str,
    public_jwk: &Map<String, Value>,
    options: &VerifyJwtOptions<'_>,
) -> Option<Map<String, Value>> {
    let mut parts = jwt.split('.');
    let (Some(header), Some(payload), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return None;
    };
    let jwk = jwk_from_map(public_jwk).ok()?;
    let alg = algorithm_of_jwk(&jwk).ok()?;
    let object = |part: &str| -> Option<Map<String, Value>> {
        match serde_json::from_slice(&base64url_decode_canonical(part).ok()?).ok()? {
            Value::Object(map) => Some(map),
            _ => None,
        }
    };
    if object(header)?.get("alg").and_then(Value::as_str) != Some(alg.as_str()) {
        return None;
    }
    let key = Active::verifying_key_from_jwk(signature_algorithm(alg), &jwk).ok()?;
    let signing_input = jwt.get(..header.len() + 1 + payload.len())?;
    if !Active::verify(
        &key,
        signing_input.as_bytes(),
        &base64url_decode_canonical(signature).ok()?,
    ) {
        return None;
    }
    let payload = object(payload)?;
    let now = options.clock.map_or_else(SystemTime::now, Clock::now);
    if !options.ignore_expiration && is_jwt_expired(now, payload.get("exp"), Duration::ZERO, false)
    {
        return None;
    }
    Some(payload)
}

/// The `sub` claim for `user`: its id.
///
/// # Errors
///
/// `server_error` when the id is empty.
pub(crate) fn subject_of<U: User + ?Sized>(user: &U) -> Result<String, OAuth2Error> {
    let id = user.id();
    if id.is_empty() {
        return Err(config_error("the user has no id to state as its subject"));
    }
    Ok(id.into_owned())
}

/// Extra claims for a user's tokens, such as `name` or `email` when the scope
/// allows. The authorization server merges them under the protocol claims of
/// its ID tokens and UserInfo responses, and [`JwtTokenGenerator`] under
/// those of its access tokens: a protocol claim of the same name always wins.
///
/// Errors convert like a store's ([`ServiceError`]):
/// return an [`OAuth2Error`] itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
///
/// Keep it free of side effects: the token endpoint calls it before the
/// token is saved, so it can run for a request that is then refused, such as
/// a code another request redeemed first, and can run twice for one response.
#[async_trait]
pub trait UserClaims<T: OAuth2Types>: Send + Sync {
    /// The claims for `user`'s token issued to `client` with `scope`.
    /// `authentication_context` is the credential's recorded authentication
    /// event: return its fields to emit them, never a newer session's.
    ///
    /// # Errors
    ///
    /// Any error, which fails the token request.
    async fn user_claims(
        &self,
        user: &T::User,
        scope: Option<&Scope>,
        client: &T::Client,
        authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError>;
}

/// The current key for a client's requested algorithm, or the provider's
/// default key when it requests none. `kind` names the tokens in errors,
/// such as `ID tokens`.
///
/// # Errors
///
/// `server_error` when the provider has no current key for `alg`, or returns
/// a key of another algorithm, and any error the provider returns.
pub async fn client_signing_key(
    signing_keys: &dyn SigningKeyProvider,
    client_id: &str,
    alg: Option<SigningAlgorithm>,
    kind: &str,
) -> Result<SigningKey, OAuth2Error> {
    let Some(alg) = alg else {
        return Ok(signing_keys.signing_key(None).await?);
    };
    if !signing_keys.signing_algorithms().contains(&alg) {
        return Err(config_error(format!(
            "client {client_id} requests {alg} {kind}, but no current {alg} signing key is configured"
        )));
    }
    let key = signing_keys.signing_key(Some(alg)).await?;
    if key.alg != alg {
        return Err(config_error(format!(
            "the signing key provider returned a {} key for {alg}",
            key.alg
        )));
    }
    Ok(key)
}

/// What a token over its size budget is, for the error that refuses it.
pub(crate) struct TokenBudget<'a> {
    pub(crate) kind: &'a str,
    pub(crate) client_id: &'a str,
    pub(crate) option: &'a str,
    pub(crate) advice: &'a str,
}

/// Refuses `token` when it is longer than `budget` bytes.
pub(crate) fn assert_token_within_budget(
    token: &str,
    alg: SigningAlgorithm,
    budget: Option<NonZeroUsize>,
    description: &TokenBudget<'_>,
) -> Result<(), OAuth2Error> {
    let Some(budget) = budget.filter(|budget| token.len() > budget.get()) else {
        return Ok(());
    };
    Err(config_error(format!(
        "the {alg} {} for client {} is {} bytes, over the {budget}-byte {} budget: release fewer claims, sign with a smaller algorithm, or {}",
        description.kind,
        description.client_id,
        token.len(),
        description.option,
        description.advice
    )))
}

fn epoch_seconds_of(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

const ACCESS_TOKEN_PROTOCOL_CLAIMS: &[&str] = &["scope", "scp", "act", "cnf"];

/// A [`TokenGenerator`] that issues signed JWT access tokens (RFC 9068
/// `at+jwt`), which resource servers can verify offline against the JWKS
/// endpoint, and opaque refresh tokens. A client whose
/// [`access_token_format`](Client::access_token_format) is
/// [`Opaque`](AccessTokenFormat::Opaque) gets an opaque access token
/// instead.
///
/// The token store keeps the JWT like any access token, so revocation and
/// introspection work for readers that consult the store. A resource server
/// that verifies the JWT offline does not see a revocation and accepts the
/// token until its `exp`.
///
/// ```
/// use std::sync::Arc;
/// use udibo_oauth2::OAuth2Types;
/// use udibo_oauth2::authorization::signing_keys::{
///     JwtTokenGenerator, SigningKey, StaticSigningKeyProvider,
/// };
/// use udibo_oauth2::models::SigningAlgorithm;
///
/// fn token_generator<T: OAuth2Types>() -> JwtTokenGenerator<T> {
///     let keys = StaticSigningKeyProvider::new([
///         SigningKey::generate(SigningAlgorithm::Es256).unwrap(),
///     ])
///     .unwrap();
///     JwtTokenGenerator::new(Arc::new(keys), "https://auth.example.com")
///         .with_audience("https://api.example.com")
/// }
/// ```
pub struct JwtTokenGenerator<T: OAuth2Types> {
    signing_keys: Arc<dyn SigningKeyProvider>,
    issuer: String,
    audience: Option<String>,
    lifetime: Duration,
    max_token_bytes: Option<NonZeroUsize>,
    clock: Arc<dyn Clock>,
    user_claims: Option<Arc<dyn UserClaims<T>>>,
}

impl<T: OAuth2Types> fmt::Debug for JwtTokenGenerator<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("JwtTokenGenerator")
            .field("issuer", &self.issuer)
            .field("audience", &self.audience)
            .field("lifetime", &self.lifetime)
            .field("max_token_bytes", &self.max_token_bytes)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> JwtTokenGenerator<T> {
    /// A generator signing with `signing_keys` and stating `issuer` as `iss`,
    /// which must match the advertised issuer. Tokens last at most an hour
    /// and at most [`DEFAULT_MAX_ACCESS_TOKEN_BYTES`].
    pub fn new(signing_keys: Arc<dyn SigningKeyProvider>, issuer: impl Into<String>) -> Self {
        Self {
            signing_keys,
            issuer: issuer.into(),
            audience: None,
            lifetime: DEFAULT_ACCESS_TOKEN_LIFETIME,
            max_token_bytes: NonZeroUsize::new(DEFAULT_MAX_ACCESS_TOKEN_BYTES),
            clock: Arc::new(SystemClock),
            user_claims: None,
        }
    }

    /// The `aud` claim when the request names no `resource`: per RFC 9068
    /// an identifier of the resource servers the token is for. Defaults to
    /// the client id, which single-resource validators must then accept.
    #[must_use]
    pub fn with_audience(mut self, audience: impl Into<String>) -> Self {
        self.audience = Some(audience.into());
        self
    }

    /// The longest a token lasts. Its `exp` is the earlier of this and the
    /// expiry the grant stores, so an offline verifier never accepts it past
    /// the server's own expiry. Defaults to an hour; whole seconds count.
    #[must_use]
    pub fn with_lifetime(mut self, lifetime: Duration) -> Self {
        self.lifetime = lifetime;
        self
    }

    /// The largest access token, in bytes, the generator issues. A larger
    /// token fails with `server_error` naming its size instead of reaching a
    /// client or API that cannot carry it. Defaults to
    /// [`DEFAULT_MAX_ACCESS_TOKEN_BYTES`].
    #[must_use]
    pub fn with_max_token_bytes(mut self, bytes: NonZeroUsize) -> Self {
        self.max_token_bytes = Some(bytes);
        self
    }

    /// Issues tokens of any size.
    #[must_use]
    pub fn without_max_token_bytes(mut self) -> Self {
        self.max_token_bytes = None;
        self
    }

    /// The time source for `iat` and the default `exp`.
    #[must_use]
    pub fn with_clock(mut self, clock: impl Clock + 'static) -> Self {
        self.clock = Arc::new(clock);
        self
    }

    /// Extra claims for a user's tokens; a client credentials token has no
    /// user and never carries them. The protocol claims (`iss`, `sub`, `aud`,
    /// `client_id`, `iat`, `exp`, `jti`, `scope`, `act`, `cnf`) always win,
    /// and `scp`, which readers take as the scope, is never emitted: a
    /// returned claim of one of those names is dropped.
    #[must_use]
    pub fn with_user_claims(mut self, claims: impl UserClaims<T> + 'static) -> Self {
        self.user_claims = Some(Arc::new(claims));
        self
    }
}

#[async_trait]
impl<T: OAuth2Types> TokenGenerator<T> for JwtTokenGenerator<T> {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError> {
        let client = request.client;
        if client.access_token_format() == AccessTokenFormat::Opaque {
            return Ok(random_token(32).into());
        }
        let key = client_signing_key(
            self.signing_keys.as_ref(),
            client.id(),
            client.access_token_signed_response_alg(),
            "access tokens",
        )
        .await?;
        let now = epoch_seconds(self.clock.as_ref());
        let mut payload = match (request.user, &self.user_claims) {
            (Some(user), Some(claims)) => {
                claims
                    .user_claims(user, request.scope, client, request.authentication_context)
                    .await?
            }
            _ => Map::new(),
        };
        let limit = now.saturating_add(self.lifetime.as_secs());
        let exp = request
            .expires_at
            .map_or(limit, |expires_at| limit.min(epoch_seconds_of(expires_at)));
        let subject = match request.user {
            Some(user) => subject_of(user)?,
            None => client.id().to_owned(),
        };
        let audience = request
            .resource
            .or(self.audience.as_deref())
            .unwrap_or(client.id());
        for claim in ACCESS_TOKEN_PROTOCOL_CLAIMS {
            payload.remove(*claim);
        }
        payload.insert("iss".into(), Value::from(self.issuer.clone()));
        payload.insert("sub".into(), Value::from(subject));
        payload.insert("client_id".into(), Value::from(client.id()));
        payload.insert("aud".into(), Value::from(audience));
        payload.insert("iat".into(), Value::from(now));
        payload.insert("exp".into(), Value::from(exp));
        payload.insert("jti".into(), Value::from(random_uuid()));
        if let Some(scope) = request.scope.map(ToString::to_string)
            && !scope.is_empty()
        {
            payload.insert("scope".into(), Value::from(scope));
        }
        if let Some(actor) = &request.extensions.actor {
            payload.insert(
                "act".into(),
                serde_json::to_value(actor).map_err(OAuth2Error::unexpected)?,
            );
        }
        if let Some(confirmation) = &request.extensions.confirmation {
            let mut cnf = Map::new();
            cnf.insert("jkt".into(), Value::from(confirmation.jkt.clone()));
            payload.insert("cnf".into(), Value::Object(cnf));
        }
        let mut header = Map::new();
        header.insert("typ".into(), Value::from("at+jwt"));
        let token = key.sign_jwt(&payload, &header)?;
        assert_token_within_budget(
            &token,
            key.alg,
            self.max_token_bytes,
            &TokenBudget {
                kind: "access token",
                client_id: client.id(),
                option: "max_token_bytes",
                advice: "raise max_token_bytes if every resource server accepts larger headers",
            },
        )?;
        Ok(token.into())
    }

    async fn generate_refresh_token(
        &self,
        _request: &RefreshTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError> {
        Ok(random_token(32).into())
    }
}

/// The algorithm and expected length of one token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenSize {
    /// The algorithm the token is signed with.
    pub alg: SigningAlgorithm,
    /// The token's expected length in bytes.
    pub bytes: usize,
}

/// The expected sizes [`check_client_token_sizes`] reports.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ClientTokenSizes {
    /// The client's ID token; `None` when the check skipped it.
    pub id_token: Option<TokenSize>,
    /// The client's JWT access token; `None` when it gets opaque tokens.
    pub access_token: Option<TokenSize>,
}

/// Options for [`check_client_token_sizes`].
#[derive(Clone, Debug)]
pub struct CheckClientTokenSizesOptions<'a> {
    signing_keys: &'a dyn SigningKeyProvider,
    issuer: &'a str,
    clock: Option<&'a dyn Clock>,
    id_token: bool,
    id_token_claims: Map<String, Value>,
    access_token_claims: Map<String, Value>,
    subject: Option<&'a str>,
    audience: Option<&'a str>,
    scope: Option<&'a str>,
    max_id_token_bytes: usize,
    max_access_token_bytes: usize,
}

impl fmt::Debug for dyn SigningKeyProvider + '_ {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SigningKeyProvider")
            .field("signing_algorithms", &self.signing_algorithms())
            .finish_non_exhaustive()
    }
}

impl<'a> CheckClientTokenSizesOptions<'a> {
    /// A check of tokens signed by `signing_keys` and issued by `issuer`,
    /// against the default budgets.
    pub fn new(signing_keys: &'a dyn SigningKeyProvider, issuer: &'a str) -> Self {
        Self {
            signing_keys,
            issuer,
            clock: None,
            id_token: true,
            id_token_claims: Map::new(),
            access_token_claims: Map::new(),
            subject: None,
            audience: None,
            scope: None,
            max_id_token_bytes: DEFAULT_MAX_ID_TOKEN_BYTES,
            max_access_token_bytes: DEFAULT_MAX_ACCESS_TOKEN_BYTES,
        }
    }

    /// The time source for the sample tokens' `iat`.
    #[must_use]
    pub fn with_clock(mut self, clock: &'a dyn Clock) -> Self {
        self.clock = Some(clock);
        self
    }

    /// Skips the ID token, for a client whose grants never issue one, such
    /// as a client credentials client.
    #[must_use]
    pub fn without_id_token(mut self) -> Self {
        self.id_token = false;
        self
    }

    /// The claims a typical user of this client receives in the ID token,
    /// as [`UserClaims`] returns them. Use the largest realistic values.
    #[must_use]
    pub fn with_id_token_claims(mut self, claims: Map<String, Value>) -> Self {
        self.id_token_claims = claims;
        self
    }

    /// The extra claims a typical user receives in the access token.
    #[must_use]
    pub fn with_access_token_claims(mut self, claims: Map<String, Value>) -> Self {
        self.access_token_claims = claims;
        self
    }

    /// The `sub` the tokens carry. Defaults to a 36-character placeholder.
    #[must_use]
    pub fn with_subject(mut self, subject: &'a str) -> Self {
        self.subject = Some(subject);
        self
    }

    /// The access token's `aud`. Defaults to the client id.
    #[must_use]
    pub fn with_audience(mut self, audience: &'a str) -> Self {
        self.audience = Some(audience);
        self
    }

    /// The `scope` the access token carries.
    #[must_use]
    pub fn with_scope(mut self, scope: &'a str) -> Self {
        self.scope = Some(scope);
        self
    }

    /// The ID token budget. Defaults to [`DEFAULT_MAX_ID_TOKEN_BYTES`].
    #[must_use]
    pub fn with_max_id_token_bytes(mut self, bytes: NonZeroUsize) -> Self {
        self.max_id_token_bytes = bytes.get();
        self
    }

    /// The access token budget. Defaults to
    /// [`DEFAULT_MAX_ACCESS_TOKEN_BYTES`].
    #[must_use]
    pub fn with_max_access_token_bytes(mut self, bytes: NonZeroUsize) -> Self {
        self.max_access_token_bytes = bytes.get();
        self
    }
}

const PLACEHOLDER_ID: &str = "00000000-0000-0000-0000-000000000000";
const PLACEHOLDER_43: &str = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";

/// Checks, when a client is created or its settings change, that the tokens
/// it would receive fit their size budgets, so a choice such as ML-DSA-65 ID
/// tokens is refused at configuration time instead of failing every
/// sign-in.
///
/// Signs representative tokens with the client's algorithms and returns
/// their expected sizes. The estimate assumes a 43-character nonce,
/// `auth_time` and a DPoP binding; a longer nonce, an `acr` claim or a token
/// exchange `act` claim makes the issued token larger, and issuance still
/// enforces the budget then.
///
/// # Errors
///
/// `server_error` when an algorithm the client requests has no current key,
/// or a token would exceed its budget, naming the expected size.
///
/// ```
/// use udibo_oauth2::authorization::signing_keys::{
///     CheckClientTokenSizesOptions, SigningKey, StaticSigningKeyProvider,
///     check_client_token_sizes,
/// };
/// use udibo_oauth2::models::{Client, SigningAlgorithm};
///
/// struct Dashboard;
///
/// impl Client for Dashboard {
///     fn id(&self) -> &str {
///         "dashboard"
///     }
/// }
///
/// # futures_executor::block_on(async {
/// let keys = StaticSigningKeyProvider::new([
///     SigningKey::generate(SigningAlgorithm::Es256).unwrap(),
/// ])
/// .unwrap();
/// let client = Dashboard;
/// let sizes = check_client_token_sizes(
///     &client,
///     &CheckClientTokenSizesOptions::new(&keys, "https://auth.example.com"),
/// )
/// .await
/// .unwrap();
/// assert!(sizes.id_token.unwrap().bytes < 1000);
/// # });
/// ```
pub async fn check_client_token_sizes<C: Client + ?Sized>(
    client: &C,
    options: &CheckClientTokenSizesOptions<'_>,
) -> Result<ClientTokenSizes, OAuth2Error> {
    let subject = options.subject.unwrap_or(PLACEHOLDER_ID);
    let now = options
        .clock
        .map_or_else(|| epoch_seconds(&SystemClock), epoch_seconds);
    let mut sizes = ClientTokenSizes::default();
    if options.id_token {
        let key = client_signing_key(
            options.signing_keys,
            client.id(),
            client.id_token_signed_response_alg(),
            "ID tokens",
        )
        .await?;
        let mut payload = Map::new();
        payload.insert("sub".into(), Value::from(subject));
        payload.extend(options.id_token_claims.clone());
        payload.insert("iss".into(), Value::from(options.issuer));
        payload.insert("aud".into(), Value::from(client.id()));
        payload.insert("iat".into(), Value::from(now));
        payload.insert("exp".into(), Value::from(now.saturating_add(3600)));
        payload.insert("nonce".into(), Value::from(PLACEHOLDER_43));
        payload.insert("auth_time".into(), Value::from(now));
        let token = key.sign_jwt(&payload, &Map::new())?;
        let size = TokenSize {
            alg: key.alg,
            bytes: token.len(),
        };
        sizes.id_token = Some(size);
        assert_expected_size(
            client.id(),
            "ID token",
            size,
            options.max_id_token_bytes,
            "max_id_token_bytes",
        )?;
    }
    if client.access_token_format() == AccessTokenFormat::Opaque {
        return Ok(sizes);
    }
    let key = client_signing_key(
        options.signing_keys,
        client.id(),
        client.access_token_signed_response_alg(),
        "access tokens",
    )
    .await?;
    let mut payload = options.access_token_claims.clone();
    payload.insert("iss".into(), Value::from(options.issuer));
    payload.insert("sub".into(), Value::from(subject));
    payload.insert("client_id".into(), Value::from(client.id()));
    payload.insert(
        "aud".into(),
        Value::from(options.audience.unwrap_or(client.id())),
    );
    payload.insert("iat".into(), Value::from(now));
    payload.insert("exp".into(), Value::from(now.saturating_add(3600)));
    payload.insert("jti".into(), Value::from(PLACEHOLDER_ID));
    let mut cnf = Map::new();
    cnf.insert("jkt".into(), Value::from(PLACEHOLDER_43));
    payload.insert("cnf".into(), Value::Object(cnf));
    if let Some(scope) = options.scope.filter(|scope| !scope.is_empty()) {
        payload.insert("scope".into(), Value::from(scope));
    }
    let mut header = Map::new();
    header.insert("typ".into(), Value::from("at+jwt"));
    let token = key.sign_jwt(&payload, &header)?;
    let size = TokenSize {
        alg: key.alg,
        bytes: token.len(),
    };
    sizes.access_token = Some(size);
    assert_expected_size(
        client.id(),
        "access token",
        size,
        options.max_access_token_bytes,
        "max_access_token_bytes",
    )?;
    Ok(sizes)
}

fn assert_expected_size(
    client_id: &str,
    kind: &str,
    size: TokenSize,
    budget: usize,
    option: &str,
) -> Result<(), OAuth2Error> {
    if size.bytes <= budget {
        return Ok(());
    }
    Err(config_error(format!(
        "the {} {kind} for client {client_id} would be about {} bytes, over the {budget}-byte {option} budget",
        size.alg, size.bytes
    )))
}

#[cfg(test)]
mod tests;
