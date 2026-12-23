//! [`PasskeyService`]: registration, sign-in and management over the
//! application's [`PasskeyStore`] and [`PasskeyChallengeStore`].

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Map, Value};
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::{base64url_encode, fill_random, random_token};

use super::json::{
    AuthenticatorSelectionCriteria, PasskeyAuthenticationOptions, PasskeyAuthenticationResponse,
    PasskeyRegistrationOptions, PasskeyRegistrationResponse, PublicKeyCredentialDescriptor,
    PublicKeyCredentialParameters, PublicKeyCredentialRpEntity, PublicKeyCredentialUserEntity,
    UserHandle,
};
use super::store::{
    Passkey, PasskeyAddResult, PasskeyCeremonyKind, PasskeyChallenge, PasskeyChallengeStore,
    PasskeyStore, PasskeyUse,
};
use super::webauthn::{self, AssertionInput, Expected, RegistrationInput};
use crate::encoding::js_trim;
use crate::error::{IdentityError, IdentityErrorCode};
use crate::events::{
    IdentityEvent, IdentityEventHook, PasskeyRegistrationFailureReason, PasskeyVerifyFailureReason,
    dispatch_identity_event,
};
use crate::rate_limit::{ProtectionMode, RateLimitReport, RateLimiter, enforce_rate_limit};

/// The RFC 8176 `amr` value for a passkey: proof of possession of a key.
/// `hwk` and `swk` would claim to know where the key lives, which an
/// unattested passkey cannot show.
pub const PASSKEY_AMR: &str = "pop";

const DEFAULT_MAX_PASSKEYS: u32 = 25;
const DEFAULT_CHALLENGE_TTL: Duration = Duration::from_secs(5 * 60);
const MAX_NAME_CHARS: usize = 64;
const MAX_USER_HANDLE_BYTES: usize = 64;
const MAX_CREDENTIAL_ID_CHARS: usize = 1366;
const PUBLIC_KEY: &str = "public-key";

/// A signature algorithm a passkey may use, by its COSE name.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PasskeyAlgorithm {
    /// ML-DSA-44 (FIPS 204), post-quantum.
    MlDsa44,
    /// ML-DSA-65 (FIPS 204), post-quantum.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204), post-quantum.
    MlDsa87,
    /// Ed25519.
    EdDsa,
    /// ECDSA on P-256 with SHA-256.
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    Rs256,
}

impl PasskeyAlgorithm {
    /// The COSE algorithm id.
    pub fn cose_id(self) -> i64 {
        match self {
            Self::MlDsa44 => -48,
            Self::MlDsa65 => -49,
            Self::MlDsa87 => -50,
            Self::EdDsa => -8,
            Self::Es256 => -7,
            Self::Rs256 => -257,
        }
    }

    /// The algorithm with this COSE id.
    pub fn from_cose(id: i64) -> Option<Self> {
        [
            Self::MlDsa44,
            Self::MlDsa65,
            Self::MlDsa87,
            Self::EdDsa,
            Self::Es256,
            Self::Rs256,
        ]
        .into_iter()
        .find(|algorithm| algorithm.cose_id() == id)
    }

    /// The COSE name, such as `ES256` or `ML-DSA-44`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
            Self::EdDsa => "EdDSA",
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
        }
    }
}

/// The algorithms offered when [`PasskeyService::with_algorithms`] is not
/// called, most preferred first.
pub const DEFAULT_PASSKEY_ALGORITHMS: &[PasskeyAlgorithm] = &[
    PasskeyAlgorithm::EdDsa,
    PasskeyAlgorithm::Es256,
    PasskeyAlgorithm::Rs256,
];

/// A passkey configuration value that cannot work. Separate from
/// [`IdentityError`], so a deploy mistake is never mistaken for a store
/// outage.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyConfigError {
    /// The relying party has no id or no origin.
    RelyingParty,
    /// The user id is empty or longer than 64 UTF-8 bytes.
    UserHandle,
    /// The algorithm list is empty.
    NoAlgorithms,
    /// The algorithm list names one algorithm twice.
    RepeatedAlgorithm(PasskeyAlgorithm),
    /// A top origin is not a serialised http or https origin, such as
    /// `https://app.example.net` with no path or trailing slash.
    TopOrigin(String),
    /// An origin is not a serialised https origin (or http on `localhost` or
    /// a `*.localhost` host) whose host is the RP ID or a subdomain of it.
    Origin(String),
    /// A related origin is not a serialised https origin (or http on
    /// `localhost` or a `*.localhost` host).
    RelatedOrigin(String),
}

impl fmt::Display for PasskeyConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::RelyingParty => f.write_str("relyingParty needs an id and at least one origin"),
            Self::UserHandle => f.write_str("user.id must be 1 to 64 UTF-8 bytes"),
            Self::NoAlgorithms => {
                f.write_str("algorithms must list at least one passkey algorithm")
            }
            Self::Origin(origin) => write!(
                f,
                "relyingParty.origins must hold serialised https origins (or http on localhost or *.localhost) on the RP ID or a subdomain of it: {origin}"
            ),
            Self::RelatedOrigin(origin) => write!(
                f,
                "relyingParty.relatedOrigins must hold serialised https origins (or http on localhost or *.localhost): {origin}"
            ),
            Self::TopOrigin(origin) => write!(
                f,
                "relyingParty.topOrigins must hold serialised origins such as https://app.example.net: {origin}"
            ),
            Self::RepeatedAlgorithm(algorithm) => {
                write!(f, "passkey algorithm listed twice: {}", algorithm.as_str())
            }
        }
    }
}

impl std::error::Error for PasskeyConfigError {}

/// Who a ceremony is for. A passkey is bound to the RP ID forever: pass it as
/// explicit configuration, never from a request's `Host` header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyRelyingParty {
    id: String,
    name: String,
    origins: Vec<String>,
    related_origins: Vec<String>,
    allowed_origins: Vec<String>,
    top_origins: Vec<String>,
}

impl PasskeyRelyingParty {
    /// A relying party: the RP ID (a host such as `login.example.com`), the
    /// name a browser may show, and every origin a response may come from.
    /// A response from any other origin is refused; that check is what makes
    /// a passkey phishing-resistant.
    ///
    /// # Errors
    ///
    /// [`PasskeyConfigError::RelyingParty`] for an empty id or no origins;
    /// [`PasskeyConfigError::Origin`] for an origin that is not a serialised
    /// https origin (or http on `localhost` or a `*.localhost` host) whose
    /// host is the RP ID or a subdomain of it, such as `https://login.example.com` for the RP ID
    /// `example.com`.
    pub fn new(
        id: impl Into<String>,
        name: impl Into<String>,
        origins: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, PasskeyConfigError> {
        let id = id.into();
        let origins: Vec<String> = origins.into_iter().map(Into::into).collect();
        if id.is_empty() || origins.is_empty() {
            return Err(PasskeyConfigError::RelyingParty);
        }
        if let Some(bad) = origins
            .iter()
            .find(|origin| !is_relying_party_origin(origin, &id))
        {
            return Err(PasskeyConfigError::Origin(bad.clone()));
        }
        Ok(Self {
            id,
            name: name.into(),
            allowed_origins: origins.clone(),
            origins,
            related_origins: Vec::new(),
            top_origins: Vec::new(),
        })
    }

    /// Origins on other domains that may use this RP ID through WebAuthn
    /// related origin requests, such as a customer's own domain
    /// `https://login.shop.example` for the RP ID `login.example.com`. A
    /// response from one of these is accepted like one from the origins.
    /// Browsers allow such a ceremony only when
    /// `https://{id}/.well-known/webauthn` lists the origin, so publish that
    /// document with the same list. None by default.
    ///
    /// # Errors
    ///
    /// [`PasskeyConfigError::RelatedOrigin`] for an entry that is not a
    /// serialised https origin (or http on `localhost` or a `*.localhost`
    /// host).
    pub fn with_related_origins(
        mut self,
        related_origins: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, PasskeyConfigError> {
        let related_origins: Vec<String> = related_origins.into_iter().map(Into::into).collect();
        if let Some(bad) = related_origins
            .iter()
            .find(|origin| !is_secure_origin(origin))
        {
            return Err(PasskeyConfigError::RelatedOrigin(bad.clone()));
        }
        self.allowed_origins = self
            .origins
            .iter()
            .chain(&related_origins)
            .cloned()
            .collect();
        self.related_origins = related_origins;
        Ok(self)
    }

    /// The top-level origins a cross-origin ceremony may run under: a
    /// response from an iframe (`crossOrigin` true) is accepted only when its
    /// `topOrigin` is one of these. None by default, so a ceremony embedded
    /// in another site's page is refused. A browser that does not report
    /// `topOrigin` cannot complete a cross-origin ceremony at all. The
    /// browser's permissions policy must also allow the embedded ceremony;
    /// this check is a second layer on what the browser reports.
    ///
    /// # Errors
    ///
    /// [`PasskeyConfigError::TopOrigin`] for an entry that is not a
    /// serialised http or https origin (`https://app.example.net`, with no
    /// path or trailing slash), since the match is exact.
    pub fn with_top_origins(
        mut self,
        top_origins: impl IntoIterator<Item = impl Into<String>>,
    ) -> Result<Self, PasskeyConfigError> {
        let top_origins: Vec<String> = top_origins.into_iter().map(Into::into).collect();
        if let Some(bad) = top_origins
            .iter()
            .find(|origin| !is_serialised_origin(origin))
        {
            return Err(PasskeyConfigError::TopOrigin(bad.clone()));
        }
        self.top_origins = top_origins;
        Ok(self)
    }

    /// The RP ID.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The display name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The allowed origins.
    pub fn origins(&self) -> &[String] {
        &self.origins
    }

    /// The related origins on other domains.
    pub fn related_origins(&self) -> &[String] {
        &self.related_origins
    }

    /// The top-level origins a cross-origin ceremony may run under.
    pub fn top_origins(&self) -> &[String] {
        &self.top_origins
    }

    fn expect<'a>(&'a self, challenge: &'a str) -> Expected<'a> {
        Expected {
            challenge,
            origins: &self.allowed_origins,
            top_origins: &self.top_origins,
            rp_id: &self.id,
        }
    }
}

/// The account a new passkey is created for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyUser {
    id: String,
    name: String,
    display_name: Option<String>,
}

impl PasskeyUser {
    /// Your stable user id, which becomes the credential's user handle (so do
    /// not put personal data in it), and the account name a passkey manager
    /// shows.
    ///
    /// # Errors
    ///
    /// [`PasskeyConfigError::UserHandle`] when the id is empty or longer than
    /// 64 UTF-8 bytes.
    pub fn new(id: impl Into<String>, name: impl Into<String>) -> Result<Self, PasskeyConfigError> {
        let id = id.into();
        if id.is_empty() || id.len() > MAX_USER_HANDLE_BYTES {
            return Err(PasskeyConfigError::UserHandle);
        }
        Ok(Self {
            id,
            name: name.into(),
            display_name: None,
        })
    }

    /// A friendlier name a passkey manager may show; defaults to the name.
    #[must_use]
    pub fn with_display_name(mut self, display_name: impl Into<String>) -> Self {
        self.display_name = Some(display_name.into());
        self
    }

    /// The user id.
    pub fn id(&self) -> &str {
        &self.id
    }
}

/// A started ceremony: send `options` to the browser and keep `ceremony_id`
/// bound to it (an HttpOnly cookie or server session) for the `finish_*` call.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct PasskeyCeremony<O> {
    /// The key the challenge is stored under.
    pub ceremony_id: String,
    /// What the browser needs for `navigator.credentials`.
    pub options: O,
}

/// What [`PasskeyService::finish_registration`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyRegistration {
    /// Stored.
    Registered {
        /// The stored passkey.
        passkey: Box<Passkey>,
        /// Whether the person was verified (PIN or biometric) while creating it.
        user_verified: bool,
    },
    /// Refused.
    Failed(PasskeyRegistrationFailureReason),
}

/// What [`PasskeyService::finish_authentication`] answers.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyVerification {
    /// The passkey signed in; its use is recorded.
    Verified {
        /// The account the passkey belongs to.
        user_id: String,
        /// The passkey, with this use recorded.
        passkey: Box<Passkey>,
        /// Whether the authenticator verified the person. A user-verified
        /// passkey is a multi-factor authenticator on its own; without it,
        /// the passkey proves possession only.
        user_verified: bool,
    },
    /// Refused. Tell the person only that the passkey did not work.
    Failed(PasskeyVerifyFailureReason),
}

/// The optional inputs of [`PasskeyService::finish_authentication`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct FinishPasskeyAuthentication<'a> {
    /// The user this sign-in must belong to: required whenever a user is
    /// already identified (a second factor, a re-authentication). The
    /// ceremony must have been started for exactly this user.
    pub user_id: Option<&'a str>,
    /// The rate-limit key for a sign-in with no identified user, such as
    /// `<tenant>:<client ip>`. Credential ids are never used as keys.
    pub rate_limit_key: Option<&'a str>,
}

impl<'a> FinishPasskeyAuthentication<'a> {
    /// Requires the sign-in to belong to `user_id`.
    #[must_use]
    pub fn for_user(mut self, user_id: &'a str) -> Self {
        self.user_id = Some(user_id);
        self
    }

    /// Throttles a sign-in with no identified user under `key`.
    #[must_use]
    pub fn with_rate_limit_key(mut self, key: &'a str) -> Self {
        self.rate_limit_key = Some(key);
        self
    }
}

/// Passkey registration, sign-in and management over application-owned
/// stores. Every passkey is discoverable, attestation is never requested,
/// and user verification is preferred and reported rather than required
/// (unless [`PasskeyService::with_user_verification`] says otherwise), so
/// security keys without a PIN still work as a second factor. Deciding what
/// a verified passkey is worth, and minting the session, are the
/// application's job.
pub struct PasskeyService {
    store: Arc<dyn PasskeyStore>,
    challenges: Arc<dyn PasskeyChallengeStore>,
    max_passkeys: u32,
    challenge_ttl: Duration,
    algorithms: Vec<PasskeyAlgorithm>,
    rate_limiter: Option<Arc<dyn RateLimiter>>,
    enforce: bool,
    event_hook: Option<Arc<dyn IdentityEventHook>>,
    clock: Arc<dyn Clock>,
    user_verification: UserVerification,
}

/// Whether a ceremony must verify the user (a PIN, biometric or device
/// unlock), not just their presence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum UserVerification {
    /// Ask for user verification, accept a passkey without it, and report
    /// whether it happened. Security keys without a PIN still work.
    #[default]
    Preferred,
    /// Ask for user verification and refuse a registration or sign-in whose
    /// authenticator did not verify the user. Use it when a passkey is the
    /// only sign-in factor.
    Required,
}

impl UserVerification {
    fn as_str(self) -> &'static str {
        match self {
            Self::Preferred => "preferred",
            Self::Required => "required",
        }
    }
}

impl fmt::Debug for PasskeyService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasskeyService")
            .field("max_passkeys", &self.max_passkeys)
            .field("challenge_ttl", &self.challenge_ttl)
            .field("algorithms", &self.algorithms)
            .field("rate_limiter", &self.rate_limiter.is_some())
            .field("enforce", &self.enforce)
            .field("user_verification", &self.user_verification)
            .finish_non_exhaustive()
    }
}

impl PasskeyService {
    /// A service over the passkey and challenge stores: at most 25 passkeys
    /// per user, five-minute ceremonies, [`DEFAULT_PASSKEY_ALGORITHMS`].
    pub fn new(store: Arc<dyn PasskeyStore>, challenges: Arc<dyn PasskeyChallengeStore>) -> Self {
        Self {
            store,
            challenges,
            max_passkeys: DEFAULT_MAX_PASSKEYS,
            challenge_ttl: DEFAULT_CHALLENGE_TTL,
            algorithms: DEFAULT_PASSKEY_ALGORITHMS.to_vec(),
            rate_limiter: None,
            enforce: true,
            event_hook: None,
            clock: Arc::new(SystemClock),
            user_verification: UserVerification::Preferred,
        }
    }

    /// The most passkeys one user may register.
    #[must_use]
    pub fn with_max_passkeys_per_user(mut self, max: std::num::NonZeroU32) -> Self {
        self.max_passkeys = max.get();
        self
    }

    /// How long a ceremony stays open; also the timeout sent to the browser.
    /// A zero duration is ignored.
    #[must_use]
    pub fn with_challenge_ttl(mut self, ttl: Duration) -> Self {
        if !ttl.is_zero() {
            self.challenge_ttl = ttl;
        }
        self
    }

    /// The algorithms a new passkey may use, most preferred first; a
    /// registration with any other is refused. Passkeys already stored keep
    /// signing in whatever their algorithm, so changing the list never locks
    /// anyone out.
    ///
    /// # Errors
    ///
    /// [`PasskeyConfigError::NoAlgorithms`] or
    /// [`PasskeyConfigError::RepeatedAlgorithm`].
    pub fn with_algorithms(
        mut self,
        algorithms: &[PasskeyAlgorithm],
    ) -> Result<Self, PasskeyConfigError> {
        if algorithms.is_empty() {
            return Err(PasskeyConfigError::NoAlgorithms);
        }
        for (index, algorithm) in algorithms.iter().enumerate() {
            if algorithms
                .get(..index)
                .is_some_and(|seen| seen.contains(algorithm))
            {
                return Err(PasskeyConfigError::RepeatedAlgorithm(*algorithm));
            }
        }
        self.algorithms = algorithms.to_vec();
        Ok(self)
    }

    /// Throttles [`finish_authentication`](Self::finish_authentication): per
    /// user for a ceremony bound to one, per the caller's `rate_limit_key`
    /// for passkey sign-in (unthrottled here without one). Every finish
    /// counts, including one naming no live ceremony.
    #[must_use]
    pub fn with_rate_limiter(mut self, limiter: Arc<dyn RateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// [`ProtectionMode::LogOnly`] reports the limit without refusing.
    #[must_use]
    pub fn with_protection_mode(mut self, mode: ProtectionMode) -> Self {
        self.enforce = mode == ProtectionMode::Enforce;
        self
    }

    /// Receives the `passkey.*` events.
    #[must_use]
    pub fn with_event_hook(mut self, hook: Arc<dyn IdentityEventHook>) -> Self {
        self.event_hook = Some(hook);
        self
    }

    /// The time source for ceremony expiry and passkey timestamps.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Whether registration and sign-in require user verification.
    /// [`UserVerification::Preferred`] by default.
    #[must_use]
    pub fn with_user_verification(mut self, user_verification: UserVerification) -> Self {
        self.user_verification = user_verification;
        self
    }

    /// The most passkeys one user may register.
    pub fn max_passkeys_per_user(&self) -> u32 {
        self.max_passkeys
    }

    /// Begins adding a passkey to a signed-in account, excluding the user's
    /// passkeys under this relying party. Call it only after confirming it is
    /// really the account holder.
    ///
    /// # Errors
    ///
    /// `passkey_limit_reached` when the user holds the maximum, or a store
    /// failure.
    pub async fn start_registration(
        &self,
        relying_party: &PasskeyRelyingParty,
        user: &PasskeyUser,
    ) -> Result<PasskeyCeremony<PasskeyRegistrationOptions>, IdentityError> {
        let existing = self.store.list_passkeys(&user.id, None).await?;
        if existing.len() >= self.max_passkeys as usize {
            return Err(
                IdentityError::new(IdentityErrorCode::PasskeyLimitReached).with_message(format!(
                    "a user may register at most {} passkeys",
                    self.max_passkeys
                )),
            );
        }
        let challenge = new_challenge();
        let mut extensions = Map::new();
        extensions.insert("credProps".to_owned(), Value::Bool(true));
        let options = PasskeyRegistrationOptions {
            challenge: challenge.clone(),
            rp: PublicKeyCredentialRpEntity {
                name: relying_party.name.clone(),
                id: relying_party.id.clone(),
            },
            user: PublicKeyCredentialUserEntity {
                id: base64url_encode(user.id.as_bytes()),
                name: user.name.clone(),
                display_name: user
                    .display_name
                    .clone()
                    .unwrap_or_else(|| user.name.clone()),
            },
            pub_key_cred_params: self
                .algorithms
                .iter()
                .map(|algorithm| PublicKeyCredentialParameters {
                    alg: algorithm.cose_id(),
                    kind: PUBLIC_KEY.to_owned(),
                })
                .collect(),
            timeout: self.timeout_ms(),
            attestation: "none".to_owned(),
            exclude_credentials: existing
                .iter()
                .filter(|passkey| passkey.rp_id == relying_party.id)
                .map(descriptor)
                .collect(),
            authenticator_selection: AuthenticatorSelectionCriteria {
                resident_key: "required".to_owned(),
                require_resident_key: true,
                user_verification: self.user_verification.as_str().to_owned(),
            },
            extensions,
            hints: Vec::new(),
        };
        let ceremony_id = self
            .put_challenge(
                challenge,
                PasskeyCeremonyKind::Registration,
                relying_party,
                Some(user.id.clone()),
            )
            .await?;
        Ok(PasskeyCeremony {
            ceremony_id,
            options,
        })
    }

    /// Verifies the browser's response and stores the new passkey. The
    /// challenge is spent whatever the outcome. An attestation statement the
    /// authenticator volunteers is ignored whatever its format; the
    /// attestation object only has to be well-formed CBOR. `name` defaults
    /// to `Passkey`.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn finish_registration(
        &self,
        relying_party: &PasskeyRelyingParty,
        ceremony_id: &str,
        user_id: &str,
        response: &PasskeyRegistrationResponse,
        name: Option<&str>,
    ) -> Result<PasskeyRegistration, IdentityError> {
        let Some(challenge) = self.take_challenge(ceremony_id).await? else {
            return self
                .registration_failed(user_id, PasskeyRegistrationFailureReason::ExpiredChallenge)
                .await;
        };
        if challenge.ceremony != PasskeyCeremonyKind::Registration
            || challenge.rp_id != relying_party.id
            || challenge.user_id.as_deref() != Some(user_id)
        {
            return self
                .registration_failed(user_id, PasskeyRegistrationFailureReason::Invalid)
                .await;
        }
        let input = RegistrationInput {
            id: &response.id,
            raw_id: &response.raw_id,
            kind: &response.kind,
            client_data_json: &response.response.client_data_json,
            attestation_object: &response.response.attestation_object,
            transports: response.response.transports.as_deref().unwrap_or_default(),
        };
        let Ok(verified) = webauthn::verify_registration(
            &input,
            &relying_party.expect(&challenge.challenge),
            &self.algorithms,
        ) else {
            return self
                .registration_failed(user_id, PasskeyRegistrationFailureReason::Invalid)
                .await;
        };
        if self.user_verification == UserVerification::Required && !verified.user_verified {
            return self
                .registration_failed(user_id, PasskeyRegistrationFailureReason::Invalid)
                .await;
        }
        let passkey = Passkey {
            credential_id: verified.credential_id,
            user_id: user_id.to_owned(),
            rp_id: relying_party.id.clone(),
            public_key: verified.public_key,
            sign_count: verified.sign_count,
            transports: verified.transports,
            aaguid: verified.aaguid,
            multi_device: verified.multi_device,
            backed_up: verified.backed_up,
            name: normalize_name(name),
            created_at: self.clock.now(),
            last_used_at: None,
        };
        match self.store.add_passkey(&passkey, self.max_passkeys).await? {
            PasskeyAddResult::Added => {}
            PasskeyAddResult::Duplicate => {
                return self
                    .registration_failed(user_id, PasskeyRegistrationFailureReason::Duplicate)
                    .await;
            }
            PasskeyAddResult::LimitReached => {
                return self
                    .registration_failed(user_id, PasskeyRegistrationFailureReason::LimitReached)
                    .await;
            }
        }
        self.emit(IdentityEvent::PasskeyRegistered {
            user_id: user_id.to_owned(),
            credential_id: passkey.credential_id.clone(),
            multi_device: passkey.multi_device,
        })
        .await;
        Ok(PasskeyRegistration::Registered {
            passkey: Box::new(passkey),
            user_verified: verified.user_verified,
        })
    }

    /// Begins a passkey sign-in. Without `user_id` the browser offers every
    /// passkey it holds for this relying party, which cannot reveal whether
    /// an account exists; with it, only that user's passkeys are allowed.
    ///
    /// # Errors
    ///
    /// `passkey_not_registered` when `user_id` has no passkey under this
    /// relying party, or a store failure.
    pub async fn start_authentication(
        &self,
        relying_party: &PasskeyRelyingParty,
        user_id: Option<&str>,
    ) -> Result<PasskeyCeremony<PasskeyAuthenticationOptions>, IdentityError> {
        let mut allow_credentials = None;
        if let Some(user_id) = user_id {
            let passkeys = self
                .store
                .list_passkeys(user_id, Some(&relying_party.id))
                .await?;
            if passkeys.is_empty() {
                return Err(IdentityError::new(IdentityErrorCode::PasskeyNotRegistered)
                    .with_message("the user has no passkey for this relying party"));
            }
            allow_credentials = Some(passkeys.iter().map(descriptor).collect());
        }
        let challenge = new_challenge();
        let options = PasskeyAuthenticationOptions {
            rp_id: relying_party.id.clone(),
            challenge: challenge.clone(),
            allow_credentials,
            timeout: self.timeout_ms(),
            user_verification: self.user_verification.as_str().to_owned(),
        };
        let ceremony_id = self
            .put_challenge(
                challenge,
                PasskeyCeremonyKind::Authentication,
                relying_party,
                user_id.map(str::to_owned),
            )
            .await?;
        Ok(PasskeyCeremony {
            ceremony_id,
            options,
        })
    }

    /// Verifies a sign-in response. The challenge is spent whatever the
    /// outcome; on success the passkey's sign count and last-used time are
    /// recorded and the rate-limit window resets. This never starts a
    /// session: apply your account checks and MFA policy to the user first.
    ///
    /// # Errors
    ///
    /// `rate_limited` when enforcing a hit limit, or a store failure.
    pub async fn finish_authentication(
        &self,
        relying_party: &PasskeyRelyingParty,
        ceremony_id: &str,
        response: &PasskeyAuthenticationResponse,
        options: FinishPasskeyAuthentication<'_>,
    ) -> Result<PasskeyVerification, IdentityError> {
        let challenge = self.take_challenge(ceremony_id).await?;
        let credential_id = credential_id_of(response);
        let expected_user_id = options.user_id;
        let bound_user_id = challenge.as_ref().and_then(|c| c.user_id.as_deref());
        let throttled_user_id = expected_user_id.or(bound_user_id);
        let rate_key = match (throttled_user_id, options.rate_limit_key) {
            (Some(user_id), _) => Some(format!("passkey:verify:{user_id}")),
            (None, Some(key)) => Some(format!("passkey:verify:anonymous:{key}")),
            (None, None) => None,
        };
        if let Some(rate_key) = &rate_key {
            self.throttle(rate_key, throttled_user_id, credential_id)
                .await?;
        }
        let Some(challenge) = &challenge else {
            return Ok(self
                .verify_failed(
                    PasskeyVerifyFailureReason::ExpiredChallenge,
                    credential_id,
                    expected_user_id,
                )
                .await);
        };
        if challenge.ceremony != PasskeyCeremonyKind::Authentication
            || challenge.rp_id != relying_party.id
            || expected_user_id.is_some_and(|expected| bound_user_id != Some(expected))
        {
            return Ok(self
                .verify_failed(
                    PasskeyVerifyFailureReason::Invalid,
                    credential_id,
                    throttled_user_id,
                )
                .await);
        }
        let passkey = match credential_id {
            Some(id) => self.store.find_passkey(id).await?,
            None => None,
        };
        let Some(passkey) = passkey.filter(|passkey| passkey.rp_id == relying_party.id) else {
            return Ok(self
                .verify_failed(
                    PasskeyVerifyFailureReason::UnknownPasskey,
                    credential_id,
                    bound_user_id,
                )
                .await);
        };
        if bound_user_id.is_some_and(|bound| passkey.user_id != bound)
            || !user_handle_matches(&response.response.user_handle, &passkey.user_id)
        {
            let named = bound_user_id.unwrap_or(&passkey.user_id);
            return Ok(self
                .verify_failed(
                    PasskeyVerifyFailureReason::Invalid,
                    credential_id,
                    Some(named),
                )
                .await);
        }
        let failed = |reason| self.verify_failed(reason, credential_id, Some(&passkey.user_id));
        let input = AssertionInput {
            id: &response.id,
            raw_id: &response.raw_id,
            kind: &response.kind,
            client_data_json: &response.response.client_data_json,
            authenticator_data: &response.response.authenticator_data,
            signature: &response.response.signature,
        };
        let Ok(verified) = webauthn::verify_assertion(
            &input,
            &relying_party.expect(&challenge.challenge),
            &passkey.public_key,
        ) else {
            return Ok(failed(PasskeyVerifyFailureReason::Invalid).await);
        };
        if self.user_verification == UserVerification::Required && !verified.user_verified {
            return Ok(failed(PasskeyVerifyFailureReason::Invalid).await);
        }
        if verified.multi_device != passkey.multi_device {
            return Ok(failed(PasskeyVerifyFailureReason::Invalid).await);
        }
        if (verified.sign_count > 0 || passkey.sign_count > 0)
            && verified.sign_count <= passkey.sign_count
        {
            return Ok(failed(PasskeyVerifyFailureReason::SignCount).await);
        }
        let used_at = self.clock.now();
        let recorded = self
            .store
            .record_use(
                &passkey.credential_id,
                &PasskeyUse {
                    previous_sign_count: passkey.sign_count,
                    sign_count: verified.sign_count,
                    backed_up: verified.backed_up,
                    used_at,
                },
            )
            .await?;
        if !recorded {
            return Ok(failed(PasskeyVerifyFailureReason::Replayed).await);
        }
        if let Some(rate_key) = &rate_key {
            self.reset_throttle(rate_key).await;
        }
        self.emit(IdentityEvent::PasskeyVerifySucceeded {
            user_id: passkey.user_id.clone(),
            credential_id: passkey.credential_id.clone(),
            user_verified: verified.user_verified,
        })
        .await;
        let user_id = passkey.user_id.clone();
        Ok(PasskeyVerification::Verified {
            user_id,
            passkey: Box::new(Passkey {
                sign_count: verified.sign_count,
                backed_up: verified.backed_up,
                last_used_at: Some(used_at),
                ..passkey
            }),
            user_verified: verified.user_verified,
        })
    }

    /// The user's passkeys, oldest first; only those under `rp_id` when given.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn list_passkeys(
        &self,
        user_id: &str,
        rp_id: Option<&str>,
    ) -> Result<Vec<Passkey>, IdentityError> {
        self.store.list_passkeys(user_id, rp_id).await
    }

    /// Renames one of the user's passkeys: trimmed, cut at 64 characters, and
    /// `Passkey` when empty. Answers `false` when it is not theirs.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn rename_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
        name: &str,
    ) -> Result<bool, IdentityError> {
        let renamed = self
            .store
            .rename_passkey(user_id, credential_id, &normalize_name(Some(name)))
            .await?;
        if renamed {
            self.emit(IdentityEvent::PasskeyRenamed {
                user_id: user_id.to_owned(),
                credential_id: credential_id.to_owned(),
            })
            .await;
        }
        Ok(renamed)
    }

    /// Removes one of the user's passkeys; `false` when it is not theirs. Gate
    /// the route behind a fresh confirmation, and refuse it yourself when it
    /// would leave the account with no way to sign in.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn remove_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
    ) -> Result<bool, IdentityError> {
        let removed = self.store.remove_passkey(user_id, credential_id).await?;
        if removed {
            self.emit(IdentityEvent::PasskeyRemoved {
                user_id: user_id.to_owned(),
                credential_id: credential_id.to_owned(),
            })
            .await;
        }
        Ok(removed)
    }

    fn timeout_ms(&self) -> u64 {
        u64::try_from(self.challenge_ttl.as_millis()).unwrap_or(u64::MAX)
    }

    async fn put_challenge(
        &self,
        challenge: String,
        ceremony: PasskeyCeremonyKind,
        relying_party: &PasskeyRelyingParty,
        user_id: Option<String>,
    ) -> Result<String, IdentityError> {
        let ceremony_id = random_token(32);
        let now = self.clock.now();
        let expires_at = now.checked_add(self.challenge_ttl).unwrap_or(now);
        self.challenges
            .put(
                &ceremony_id,
                &PasskeyChallenge {
                    challenge,
                    ceremony,
                    rp_id: relying_party.id.clone(),
                    user_id,
                    expires_at,
                },
            )
            .await?;
        Ok(ceremony_id)
    }

    async fn take_challenge(
        &self,
        ceremony_id: &str,
    ) -> Result<Option<PasskeyChallenge>, IdentityError> {
        if ceremony_id.is_empty() {
            return Ok(None);
        }
        let challenge = self.challenges.take(ceremony_id).await?;
        Ok(challenge.filter(|challenge| challenge.expires_at > self.clock.now()))
    }

    async fn registration_failed(
        &self,
        user_id: &str,
        reason: PasskeyRegistrationFailureReason,
    ) -> Result<PasskeyRegistration, IdentityError> {
        self.emit(IdentityEvent::PasskeyRegistrationFailed {
            user_id: user_id.to_owned(),
            reason,
        })
        .await;
        Ok(PasskeyRegistration::Failed(reason))
    }

    async fn verify_failed(
        &self,
        reason: PasskeyVerifyFailureReason,
        credential_id: Option<&str>,
        user_id: Option<&str>,
    ) -> PasskeyVerification {
        self.emit(IdentityEvent::PasskeyVerifyFailed {
            reason,
            user_id: user_id.map(str::to_owned),
            credential_id: credential_id.map(str::to_owned),
        })
        .await;
        PasskeyVerification::Failed(reason)
    }

    async fn throttle(
        &self,
        key: &str,
        user_id: Option<&str>,
        credential_id: Option<&str>,
    ) -> Result<(), IdentityError> {
        let event = |retry_after, enforced| IdentityEvent::PasskeyVerifyRateLimited {
            user_id: user_id.map(str::to_owned),
            credential_id: credential_id.map(str::to_owned),
            retry_after,
            enforced,
        };
        enforce_rate_limit(
            self.rate_limiter.as_deref(),
            key,
            "too many passkey attempts",
            self.enforce,
            Some(RateLimitReport {
                event: &event,
                hook: self.event_hook.as_deref(),
                label: "passkeys",
            }),
        )
        .await
    }

    async fn reset_throttle(&self, key: &str) {
        let Some(limiter) = &self.rate_limiter else {
            return;
        };
        if let Err(error) = limiter.reset(key).await {
            tracing::error!(
                %error,
                "[@udibo/oauth2] passkey rate-limit reset failed; the window stays filled until it lapses"
            );
        }
    }

    async fn emit(&self, event: IdentityEvent) {
        dispatch_identity_event(self.event_hook.as_deref(), "passkeys", &event).await;
    }
}

fn new_challenge() -> String {
    let mut bytes = [0; 32];
    fill_random(&mut bytes);
    base64url_encode(&bytes)
}

fn descriptor(passkey: &Passkey) -> PublicKeyCredentialDescriptor {
    PublicKeyCredentialDescriptor {
        id: passkey.credential_id.clone(),
        kind: PUBLIC_KEY.to_owned(),
        transports: Some(passkey.transports.clone()),
    }
}

/// Trimmed, cut at 64 Unicode scalar values without splitting one, and
/// `Passkey` when empty.
fn is_serialised_origin(origin: &str) -> bool {
    url::Url::parse(origin).is_ok_and(|url| {
        matches!(url.scheme(), "http" | "https") && url.origin().ascii_serialization() == origin
    })
}

fn is_secure_origin(origin: &str) -> bool {
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    url.origin().ascii_serialization() == origin
        && (url.scheme() == "https"
            || (url.scheme() == "http" && (host == "localhost" || host.ends_with(".localhost"))))
}

fn is_relying_party_origin(origin: &str, rp_id: &str) -> bool {
    let Ok(url) = url::Url::parse(origin) else {
        return false;
    };
    let host = url.host_str().unwrap_or_default();
    let id = rp_id.to_ascii_lowercase();
    is_secure_origin(origin)
        && (host == id
            || host
                .strip_suffix(id.as_str())
                .is_some_and(|rest| rest.ends_with('.')))
}

fn normalize_name(name: Option<&str>) -> String {
    let trimmed: String = js_trim(name.unwrap_or_default())
        .chars()
        .take(MAX_NAME_CHARS)
        .collect();
    if trimmed.is_empty() {
        "Passkey".to_owned()
    } else {
        trimmed
    }
}

/// The response's credential id when it is short canonical base64url;
/// anything else is never looked up or reported.
fn credential_id_of(response: &PasskeyAuthenticationResponse) -> Option<&str> {
    let id = response.id.as_str();
    (!id.is_empty()
        && id.len() <= MAX_CREDENTIAL_ID_CHARS
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
        && webauthn::is_canonical_base64url(id))
    .then_some(id)
}

fn user_handle_matches(user_handle: &UserHandle, user_id: &str) -> bool {
    match user_handle {
        UserHandle::Absent => true,
        UserHandle::Null => false,
        UserHandle::Present(handle) => {
            handle.is_empty() || *handle == base64url_encode(user_id.as_bytes())
        }
    }
}
