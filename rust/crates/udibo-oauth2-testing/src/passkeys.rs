//! A software WebAuthn authenticator for tests: it answers
//! [`PasskeyService`](udibo_oauth2_identity::passkeys::PasskeyService)
//! registration and authentication options with real, signed responses, the
//! way a browser and a platform authenticator would.

use std::fmt;
use std::sync::{Mutex, PoisonError};

use serde_json::{Map, Value, json};
use udibo_oauth2::crypto::{
    HashAlgorithm, PrivateKey, PublicKeyAlgorithm, base64url_decode, base64url_encode, digest,
    fill_random,
};
use udibo_oauth2_identity::passkeys::{
    AuthenticatorAssertionResponseJson, AuthenticatorAttestationResponseJson,
    PasskeyAuthenticationOptions, PasskeyAuthenticationResponse, PasskeyRegistrationOptions,
    PasskeyRegistrationResponse, UserHandle,
};

/// A signature algorithm [`TestPasskeyAuthenticator`] can create passkeys
/// with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TestPasskeyAlgorithm {
    /// ECDSA P-256; assertions carry ASN.1 DER signatures, as browsers send.
    Es256,
    /// Ed25519.
    EdDsa,
    /// RSASSA-PKCS1-v1_5 with SHA-256, 2048-bit. Not with RustCrypto.
    Rs256,
    /// ML-DSA-44.
    MlDsa44,
    /// ML-DSA-65.
    MlDsa65,
    /// ML-DSA-87.
    MlDsa87,
}

impl TestPasskeyAlgorithm {
    /// The COSE algorithm id.
    pub fn cose_id(self) -> i64 {
        match self {
            Self::Es256 => -7,
            Self::EdDsa => -8,
            Self::Rs256 => -257,
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
        }
    }

    fn key_algorithm(self) -> PublicKeyAlgorithm {
        match self {
            Self::Es256 => PublicKeyAlgorithm::Es256,
            Self::EdDsa => PublicKeyAlgorithm::EdDsa,
            Self::Rs256 => PublicKeyAlgorithm::Rs256,
            Self::MlDsa44 => PublicKeyAlgorithm::MlDsa44,
            Self::MlDsa65 => PublicKeyAlgorithm::MlDsa65,
            Self::MlDsa87 => PublicKeyAlgorithm::MlDsa87,
        }
    }
}

/// A CBOR value, for an attestation statement a test sends.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TestCbor {
    /// An integer.
    Int(i64),
    /// A text string.
    Text(String),
    /// A byte string.
    Bytes(Vec<u8>),
    /// A map, in the order given.
    Map(Vec<(TestCbor, TestCbor)>),
}

impl TestCbor {
    /// The value's CBOR encoding, minimal.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        self.encode_into(&mut out);
        out
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Int(value) if *value >= 0 => head(out, 0, value.unsigned_abs()),
            Self::Int(value) => head(out, 1, value.unsigned_abs() - 1),
            Self::Text(text) => {
                head(out, 3, text.len() as u64);
                out.extend_from_slice(text.as_bytes());
            }
            Self::Bytes(bytes) => {
                head(out, 2, bytes.len() as u64);
                out.extend_from_slice(bytes);
            }
            Self::Map(entries) => {
                head(out, 5, entries.len() as u64);
                for (key, value) in entries {
                    key.encode_into(out);
                    value.encode_into(out);
                }
            }
        }
    }
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    match value {
        0..24 => out.push(major | value as u8),
        24..0x100 => out.extend_from_slice(&[major | 24, value as u8]),
        0x100..0x1_0000 => {
            out.push(major | 25);
            out.extend_from_slice(&(value as u16).to_be_bytes());
        }
        0x1_0000..0x1_0000_0000 => {
            out.push(major | 26);
            out.extend_from_slice(&(value as u32).to_be_bytes());
        }
        _ => {
            out.push(major | 27);
            out.extend_from_slice(&value.to_be_bytes());
        }
    }
}

/// [`TestPasskeyAuthenticator`] could not answer the options.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TestPasskeyError(String);

impl fmt::Display for TestPasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TestPasskeyError {}

fn error(message: &str) -> TestPasskeyError {
    TestPasskeyError(message.to_owned())
}

/// Per-call overrides for [`TestPasskeyAuthenticator::register`].
#[derive(Clone, Debug, Default)]
pub struct TestPasskeyRegisterOptions {
    /// Report this origin instead of the authenticator's, as a phishing page
    /// would.
    pub origin: Option<String>,
    /// Create the passkey with this algorithm even when the relying party
    /// did not ask for it, as a misbehaving client could.
    pub algorithm: Option<TestPasskeyAlgorithm>,
    /// Declare this COSE algorithm id in the public key instead of the key's
    /// real one, as a malformed or hostile client could.
    pub cose_algorithm: Option<i64>,
    /// Send this attestation format and statement instead of `none`, as an
    /// authenticator that volunteers one would.
    pub attestation: Option<(String, TestCbor)>,
    /// Report a cross-origin ceremony (`crossOrigin` true) run in an iframe
    /// under this top-level origin.
    pub top_origin: Option<String>,
    /// Report this `crossOrigin` value instead of the one `top_origin`
    /// implies, as a browser that omits `topOrigin` or a misbehaving client
    /// would.
    pub cross_origin: Option<bool>,
}

/// Per-call overrides for [`TestPasskeyAuthenticator::authenticate`].
#[derive(Clone, Debug, Default)]
pub struct TestPasskeyAuthenticateOptions {
    /// Use this credential instead of the first one the options allow.
    pub credential_id: Option<String>,
    /// Report this origin instead of the authenticator's.
    pub origin: Option<String>,
    /// Override the UV flag for this assertion.
    pub user_verified: Option<bool>,
    /// Report this sign count instead of the next one.
    pub sign_count: Option<u32>,
    /// Report the passkey as synced or not for this assertion, as an
    /// authenticator whose backup eligibility changed would.
    pub synced: Option<bool>,
    /// Report only the backed-up flag (BS) this way, keeping backup
    /// eligibility, as a passkey whose backup lapsed or completed would.
    pub backed_up: Option<bool>,
    /// Report a cross-origin ceremony (`crossOrigin` true) run in an iframe
    /// under this top-level origin.
    pub top_origin: Option<String>,
    /// Report this `crossOrigin` value instead of the one `top_origin`
    /// implies, as a browser that omits `topOrigin` or a misbehaving client
    /// would.
    pub cross_origin: Option<bool>,
}

/// A credential a [`TestPasskeyAuthenticator`] holds.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct TestPasskeyCredential {
    /// The credential id, base64url.
    pub credential_id: String,
    /// The RP ID it was created for.
    pub rp_id: String,
    /// The user handle, base64url.
    pub user_handle: String,
    /// The current signature counter.
    pub sign_count: u32,
    /// The algorithm the credential signs with.
    pub algorithm: TestPasskeyAlgorithm,
}

struct Held {
    credential: TestPasskeyCredential,
    key: PrivateKey,
}

/// A software authenticator for tests. [`register`](Self::register) answers
/// `start_registration` options and [`authenticate`](Self::authenticate)
/// answers `start_authentication` options with responses the passkey service
/// verifies like a browser's. Keys are P-256 (ES256) unless
/// [`with_algorithms`](Self::with_algorithms) says otherwise, and the
/// attestation format is `none`.
///
/// ```
/// use udibo_oauth2_testing::passkeys::TestPasskeyAuthenticator;
///
/// let authenticator = TestPasskeyAuthenticator::new("https://login.example.com")
///     .with_synced(false)
///     .with_count_signatures(true);
/// assert!(authenticator.credentials().is_empty());
/// ```
pub struct TestPasskeyAuthenticator {
    origin: String,
    user_verified: bool,
    synced: bool,
    count_signatures: bool,
    algorithms: Vec<TestPasskeyAlgorithm>,
    credentials: Mutex<Vec<Held>>,
}

impl fmt::Debug for TestPasskeyAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TestPasskeyAuthenticator")
            .field("origin", &self.origin)
            .field("algorithms", &self.algorithms)
            .finish_non_exhaustive()
    }
}

impl TestPasskeyAuthenticator {
    /// An authenticator with no credentials, reporting `origin`: it verifies
    /// the person, syncs its passkeys and reports a zero counter.
    pub fn new(origin: impl Into<String>) -> Self {
        Self {
            origin: origin.into(),
            user_verified: true,
            synced: true,
            count_signatures: false,
            algorithms: vec![TestPasskeyAlgorithm::Es256],
            credentials: Mutex::new(Vec::new()),
        }
    }

    /// The algorithms it can create passkeys with. Like a real
    /// authenticator, it uses the first of the relying party's
    /// `pubKeyCredParams` it supports.
    #[must_use]
    pub fn with_algorithms(mut self, algorithms: &[TestPasskeyAlgorithm]) -> Self {
        self.algorithms = algorithms.to_vec();
        self
    }

    /// Whether it verifies the person (the UV flag).
    #[must_use]
    pub fn with_user_verified(mut self, user_verified: bool) -> Self {
        self.user_verified = user_verified;
        self
    }

    /// Whether passkeys are synced (backup-eligible and backed up), like a
    /// password manager's; `false` behaves like a security key.
    #[must_use]
    pub fn with_synced(mut self, synced: bool) -> Self {
        self.synced = synced;
        self
    }

    /// Whether the signature counter increases on each use, like a
    /// security key's.
    #[must_use]
    pub fn with_count_signatures(mut self, count_signatures: bool) -> Self {
        self.count_signatures = count_signatures;
        self
    }

    /// The credentials created so far.
    pub fn credentials(&self) -> Vec<TestPasskeyCredential> {
        self.held()
            .iter()
            .map(|held| held.credential.clone())
            .collect()
    }

    fn held(&self) -> std::sync::MutexGuard<'_, Vec<Held>> {
        self.credentials
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Creates a credential for the options' RP ID and user, and answers
    /// what `navigator.credentials.create()` would.
    ///
    /// # Errors
    ///
    /// When it supports none of the options' `pubKeyCredParams`, as
    /// `navigator.credentials.create()` would, or cannot make the key.
    pub fn register(
        &self,
        options: &PasskeyRegistrationOptions,
        overrides: TestPasskeyRegisterOptions,
    ) -> Result<PasskeyRegistrationResponse, TestPasskeyError> {
        let rp_id = options.rp.id.as_str();
        if rp_id.is_empty() {
            return Err(error("registration options carry no rp.id"));
        }
        let algorithm = match overrides.algorithm {
            Some(algorithm) => algorithm,
            None => self.choose(options)?,
        };
        let key = PrivateKey::generate(algorithm.key_algorithm())
            .map_err(|_| error("the crypto backend cannot generate this key"))?;
        let cose_key = cose_key(
            algorithm,
            overrides.cose_algorithm.unwrap_or(algorithm.cose_id()),
            &key.public_jwk(),
        )?;
        let mut id = [0u8; 16];
        fill_random(&mut id);
        let credential_id = base64url_encode(&id);
        let sign_count = u32::from(self.count_signatures);
        let mut auth_data = authenticator_data(
            rp_id,
            sign_count,
            self.user_verified,
            (self.synced, self.synced),
            true,
        );
        auth_data.extend_from_slice(&[0; 16]);
        auth_data.extend_from_slice(&(id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(&id);
        auth_data.extend_from_slice(&cose_key);
        let client_data = client_data(
            "webauthn.create",
            &options.challenge,
            overrides.origin.as_deref().unwrap_or(&self.origin),
            overrides.top_origin.as_deref(),
            overrides.cross_origin,
        );
        let (format, statement) = overrides
            .attestation
            .unwrap_or_else(|| ("none".to_owned(), TestCbor::Map(Vec::new())));
        let attestation_object = TestCbor::Map(vec![
            (TestCbor::Text("fmt".to_owned()), TestCbor::Text(format)),
            (TestCbor::Text("attStmt".to_owned()), statement),
            (
                TestCbor::Text("authData".to_owned()),
                TestCbor::Bytes(auth_data),
            ),
        ])
        .encode();
        self.held().push(Held {
            credential: TestPasskeyCredential {
                credential_id: credential_id.clone(),
                rp_id: rp_id.to_owned(),
                user_handle: options.user.id.clone(),
                sign_count,
                algorithm,
            },
            key,
        });
        Ok(PasskeyRegistrationResponse {
            id: credential_id.clone(),
            raw_id: credential_id,
            response: AuthenticatorAttestationResponseJson {
                client_data_json: base64url_encode(&client_data),
                attestation_object: base64url_encode(&attestation_object),
                transports: Some(vec!["internal".to_owned(), "hybrid".to_owned()]),
            },
            authenticator_attachment: Some("platform".to_owned()),
            client_extension_results: Map::new(),
            kind: "public-key".to_owned(),
        })
    }

    /// Signs the options' challenge with a held credential and answers what
    /// `navigator.credentials.get()` would.
    ///
    /// # Errors
    ///
    /// When no held credential matches the options.
    pub fn authenticate(
        &self,
        options: &PasskeyAuthenticationOptions,
        overrides: TestPasskeyAuthenticateOptions,
    ) -> Result<PasskeyAuthenticationResponse, TestPasskeyError> {
        let allowed: Vec<&str> = options
            .allow_credentials
            .iter()
            .flatten()
            .map(|credential| credential.id.as_str())
            .collect();
        let mut held = self.held();
        let credential = held
            .iter_mut()
            .find(|candidate| {
                let id = candidate.credential.credential_id.as_str();
                candidate.credential.rp_id == options.rp_id
                    && match &overrides.credential_id {
                        Some(wanted) => wanted == id,
                        None => allowed.is_empty() || allowed.contains(&id),
                    }
            })
            .ok_or_else(|| error("no matching test passkey"))?;
        if self.count_signatures {
            credential.credential.sign_count = credential.credential.sign_count.saturating_add(1);
        }
        let synced = overrides.synced.unwrap_or(self.synced);
        let auth_data = authenticator_data(
            &credential.credential.rp_id,
            overrides
                .sign_count
                .unwrap_or(credential.credential.sign_count),
            overrides.user_verified.unwrap_or(self.user_verified),
            (synced, overrides.backed_up.unwrap_or(synced)),
            false,
        );
        let client_data = client_data(
            "webauthn.get",
            &options.challenge,
            overrides.origin.as_deref().unwrap_or(&self.origin),
            overrides.top_origin.as_deref(),
            overrides.cross_origin,
        );
        let mut signed = auth_data.clone();
        signed.extend_from_slice(&digest(HashAlgorithm::Sha256, &client_data));
        let signature = credential
            .key
            .sign(&signed)
            .map_err(|_| error("the crypto backend failed to sign"))?;
        let signature = match credential.credential.algorithm {
            TestPasskeyAlgorithm::Es256 => der_signature(&signature),
            _ => signature,
        };
        Ok(PasskeyAuthenticationResponse {
            id: credential.credential.credential_id.clone(),
            raw_id: credential.credential.credential_id.clone(),
            response: AuthenticatorAssertionResponseJson {
                client_data_json: base64url_encode(&client_data),
                authenticator_data: base64url_encode(&auth_data),
                signature: base64url_encode(&signature),
                user_handle: UserHandle::Present(credential.credential.user_handle.clone()),
            },
            authenticator_attachment: Some("platform".to_owned()),
            client_extension_results: Map::new(),
            kind: "public-key".to_owned(),
        })
    }

    fn choose(
        &self,
        options: &PasskeyRegistrationOptions,
    ) -> Result<TestPasskeyAlgorithm, TestPasskeyError> {
        options
            .pub_key_cred_params
            .iter()
            .find_map(|param| {
                self.algorithms
                    .iter()
                    .copied()
                    .find(|algorithm| algorithm.cose_id() == param.alg)
            })
            .ok_or_else(|| {
                error("the test authenticator supports none of the requested algorithms")
            })
    }
}

fn jwk_bytes(jwk: &Map<String, Value>, member: &str) -> Result<Vec<u8>, TestPasskeyError> {
    jwk.get(member)
        .and_then(Value::as_str)
        .and_then(|value| base64url_decode(value).ok())
        .ok_or_else(|| error("the generated key has no public key"))
}

fn cose_key(
    algorithm: TestPasskeyAlgorithm,
    declared: i64,
    jwk: &Map<String, Value>,
) -> Result<Vec<u8>, TestPasskeyError> {
    use TestCbor::{Bytes, Int};
    let entries = match algorithm {
        TestPasskeyAlgorithm::Es256 => vec![
            (Int(1), Int(2)),
            (Int(3), Int(declared)),
            (Int(-1), Int(1)),
            (Int(-2), Bytes(jwk_bytes(jwk, "x")?)),
            (Int(-3), Bytes(jwk_bytes(jwk, "y")?)),
        ],
        TestPasskeyAlgorithm::EdDsa => vec![
            (Int(1), Int(1)),
            (Int(3), Int(declared)),
            (Int(-1), Int(6)),
            (Int(-2), Bytes(jwk_bytes(jwk, "x")?)),
        ],
        TestPasskeyAlgorithm::Rs256 => vec![
            (Int(1), Int(3)),
            (Int(3), Int(declared)),
            (Int(-1), Bytes(jwk_bytes(jwk, "n")?)),
            (Int(-2), Bytes(jwk_bytes(jwk, "e")?)),
        ],
        _ => vec![
            (Int(1), Int(7)),
            (Int(3), Int(declared)),
            (Int(-1), Bytes(jwk_bytes(jwk, "pub")?)),
        ],
    };
    Ok(TestCbor::Map(entries).encode())
}

fn authenticator_data(
    rp_id: &str,
    sign_count: u32,
    user_verified: bool,
    (eligible, backed_up): (bool, bool),
    attested: bool,
) -> Vec<u8> {
    let mut flags = 0x01;
    if user_verified {
        flags |= 0x04;
    }
    if eligible {
        flags |= 0x08;
    }
    if backed_up {
        flags |= 0x10;
    }
    if attested {
        flags |= 0x40;
    }
    let mut out = digest(HashAlgorithm::Sha256, rp_id.as_bytes());
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());
    out
}

fn client_data(
    kind: &str,
    challenge: &str,
    origin: &str,
    top_origin: Option<&str>,
    cross_origin: Option<bool>,
) -> Vec<u8> {
    let mut data = json!({
        "type": kind,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": cross_origin.unwrap_or(top_origin.is_some()),
    });
    if let (Some(top_origin), Some(fields)) = (top_origin, data.as_object_mut()) {
        fields.insert("topOrigin".to_owned(), json!(top_origin));
    }
    data.to_string().into_bytes()
}

fn der_integer(bytes: &[u8]) -> Vec<u8> {
    let start = bytes
        .iter()
        .position(|byte| *byte != 0)
        .unwrap_or(bytes.len().saturating_sub(1));
    let trimmed = bytes.get(start..).unwrap_or_default();
    let mut out = vec![0x02];
    if trimmed.first().is_some_and(|byte| byte & 0x80 != 0) {
        out.push(trimmed.len() as u8 + 1);
        out.push(0);
    } else {
        out.push(trimmed.len() as u8);
    }
    out.extend_from_slice(trimmed);
    out
}

fn der_signature(raw: &[u8]) -> Vec<u8> {
    let (r, s) = raw.split_at(raw.len().min(32));
    let mut body = der_integer(r);
    body.extend(der_integer(s));
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    out
}
