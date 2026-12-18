//! The identity flows an application that owns its login composes: sign-up,
//! sign-in, password reset, email verification and passwordless sign-in,
//! over an application-owned [`IdentityUserStore`].

use std::error::Error as StdError;
use std::fmt;
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::pin::Pin;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use async_trait::async_trait;
use serde_json::{Map, Value};
pub use udibo_oauth2::client::Sleep;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::models::User;
use udibo_oauth2::secret::SecretString;
use url::Url;

use crate::delivery::{
    CodeDeliveryMessage, DeliveryHooks, DeliveryMessage, build_reset_url, build_sign_in_url,
    build_unlock_url, build_verification_url, set_query_param,
};
use crate::encoding::js_trim;
use crate::error::{IdentityError, IdentityErrorCode};
use crate::events::{
    CredentialMintFlow, DeliveryHookName, IdentityEvent, IdentityEventHook, LinkFailureReason,
    PasswordResetFailureReason, SignInCodeFailureReason, SignInFailureReason,
    SignInLinkFailureReason, dispatch_identity_event,
};
use crate::lockout::{AccountLockout, LockoutFailureResult};
use crate::migration::{LegacyPasswordVerifier, PasswordNotCheckedError, find_legacy_verifier};
use crate::otp::{
    EmailOtpService, OtpDelivery, OtpStore, VerifyOtpResult, fold_email, otp_rate_key,
};
use crate::password::{PasswordCredential, PasswordHasher, PasswordIdentityService};
use crate::password_policy::{PasswordPolicy, assert_password_policy};
use crate::rate_limit::{
    DefaultRateLimiter, MemoryRateLimitStore, ProtectionMode, RateLimitReport, RateLimiter,
    enforce_rate_limit,
};
use crate::session::RevocableSessionService;
use crate::sign_in_link_binding::{SIGN_IN_LINK_BINDING_PARAM, verify_sign_in_link_binding};
use crate::token_flow::{
    CreateTokenOptions, ResolvedToken, TokenFlowService, TokenPurpose, TokenStatus,
};

/// Extra state a [`IdentityUserStore::replace_credential`] write must still
/// find, compared in the same database operation as the credential.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReplaceCredentialBinding {
    /// The imported foreign hash an upgrade-on-login verified, present only
    /// when `expected` is `None`: the write must fail unless
    /// [`get_legacy_credential`](IdentityUserStore::get_legacy_credential)
    /// would still answer exactly this value.
    pub legacy_credential: Option<String>,
}

impl ReplaceCredentialBinding {
    /// No binding: the write compares the credential alone.
    pub fn none() -> Self {
        Self::default()
    }

    /// Binds an imported-password upgrade to the hash it verified.
    pub fn legacy(legacy_credential: impl Into<String>) -> Self {
        Self {
            legacy_credential: Some(legacy_credential.into()),
        }
    }
}

/// Application-owned user storage the identity flows orchestrate, over your
/// own database. The flows address users by their opaque
/// [`id`](udibo_oauth2::models::User::id). Check an implementation with the
/// `identity-user-store` contract suite in `udibo-oauth2-testing`.
#[async_trait]
pub trait IdentityUserStore: Send + Sync {
    /// The application's user; the authorization server's user trait, so one
    /// type serves both.
    type User: udibo_oauth2::models::User + Clone + Send + Sync;
    /// The application's sign-up fields.
    type Profile: Send;

    /// Creates a user from a sign-up `profile` (validate it) and the hashed
    /// password credential.
    ///
    /// # Errors
    ///
    /// `identifier_taken` when the identifier is in use, or a store failure.
    /// Validate the profile's own fields before calling
    /// [`IdentityService::sign_up`]; no error code covers them.
    async fn create(
        &self,
        profile: Self::Profile,
        credential: PasswordCredential,
    ) -> Result<Self::User, IdentityError>;

    /// Finds a user by a sign-in identifier (email, username or phone). An
    /// identifier must reach at most one account: when one account's login
    /// may equal another's email, refuse that in
    /// [`create`](Self::create) with `identifier_taken`, or the winner is
    /// whichever row the query returns first. The service never calls this
    /// with an empty identifier.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn find_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<Self::User>, IdentityError>;

    /// Finds a user by email. Also called when a mailed reset, sign-in or
    /// unlock link is redeemed: the link works only while this still finds
    /// the same user for the address it was sent to. Normalize as at write
    /// time.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn find_by_email(&self, email: &str) -> Result<Option<Self::User>, IdentityError>;

    /// The address stored for `user`, the one
    /// [`find_by_email`](Self::find_by_email) matched. Mail and the
    /// credentials it carries are bound to this address, never the string
    /// the requester typed. `None` when the user has none; nothing is mailed
    /// then.
    ///
    /// # Errors
    ///
    /// A store failure, treated like a failed mint: nothing is sent.
    async fn email_of(&self, user: &Self::User) -> Result<Option<String>, IdentityError>;

    /// The user's password credential. Must reflect every write committed
    /// before a [`replace_credential`](Self::replace_credential) answered
    /// `false`: read the primary, never a cache or lagging replica, since
    /// sign-in re-reads through this to decide a lost compare-and-set.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError>;

    /// Replaces the user's password credential.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError>;

    /// Completes a password reset in one transaction: replaces the
    /// credential, drops any imported hash and revokes every session of the
    /// user, answering how many sessions it revoked.
    ///
    /// # Errors
    ///
    /// A store failure, after which none of the three may have happened.
    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError>;

    /// Replaces the credential only if it still equals `expected` (`None`
    /// expects no native credential, for an imported-password upgrade, which
    /// `binding` ties to the imported hash it verified). Compare every stored
    /// field in the same operation as the write, never read then write, and
    /// answer `false` without writing if anything changed.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError>;

    /// Marks the user's email verified, only while their current email still
    /// equals `email`, the address the link was issued for, when given
    /// (`WHERE id = $user_id AND email = $email`). Must be idempotent: it
    /// runs before the single-use link is spent.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError>;

    /// The user's imported foreign password hash, or `None` once migrated
    /// or never imported. Consulted only while the user has no native
    /// credential and legacy verifiers are configured. The default answers
    /// `None`, for a store that never imported passwords.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn get_legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        let _ = user_id;
        Ok(None)
    }

    /// Drops the user's imported hash once superseded (after an upgrade or a
    /// reset). The default does nothing.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn clear_legacy_credential(&self, user_id: &str) -> Result<(), IdentityError> {
        let _ = user_id;
        Ok(())
    }
}

/// Finds an account for an identifier that matched none, such as a user an
/// application imports on first sign-in from a legacy system. Configure with
/// [`IdentityServiceBuilder::unknown_identifier_resolver`].
#[async_trait]
pub trait UnknownIdentifierResolver<U>: Send + Sync {
    /// Answers the account `identifier` and `password` sign in to, or `None`
    /// to refuse. The service then requires that
    /// [`find_by_identifier`](IdentityUserStore::find_by_identifier) finds
    /// the same id and that its stored credential accepts `password`, so a
    /// resolver cannot sign anyone into an account the password does not
    /// open. Answer `Ok(None)` for any failure after the password left the
    /// process, and never log the password.
    ///
    /// # Errors
    ///
    /// [`PasswordNotCheckedError`] when the password could not be checked
    /// (the legacy system was unreachable): the sign-in fails as
    /// `not_checked`.
    async fn resolve(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Option<U>, PasswordNotCheckedError>;
}

/// Per-flow rate limiters. A flow left `None` uses the shared limiter from
/// [`IdentityServiceBuilder::rate_limiter`], whichever order the two are set
/// in.
#[derive(Clone, Default)]
#[non_exhaustive]
pub struct IdentityRateLimiters {
    /// `signin:<identifier>`.
    pub sign_in: Option<Arc<dyn RateLimiter>>,
    /// `pwreset:<email>`.
    pub password_reset: Option<Arc<dyn RateLimiter>>,
    /// `verifyemail:<user id>`.
    pub email_verification: Option<Arc<dyn RateLimiter>>,
    /// `unlock:<user id>`.
    pub account_unlock: Option<Arc<dyn RateLimiter>>,
    /// `pwless:<email>`.
    pub sign_in_link: Option<Arc<dyn RateLimiter>>,
    /// `otp:signin:<email>`, shared by requesting and verifying a code.
    pub sign_in_code: Option<Arc<dyn RateLimiter>>,
}

impl fmt::Debug for IdentityRateLimiters {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityRateLimiters")
            .field("sign_in", &self.sign_in.is_some())
            .field("password_reset", &self.password_reset.is_some())
            .field("email_verification", &self.email_verification.is_some())
            .field("account_unlock", &self.account_unlock.is_some())
            .field("sign_in_link", &self.sign_in_link.is_some())
            .field("sign_in_code", &self.sign_in_code.is_some())
            .finish()
    }
}

/// How long each emailed link lives.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct IdentityTtls {
    /// A password-reset link. One hour by default.
    pub password_reset: Duration,
    /// An email-verification link. 24 hours by default.
    pub email_verification: Duration,
    /// An account-unlock link. One hour by default.
    pub account_unlock: Duration,
    /// A passwordless sign-in link. 15 minutes by default.
    pub sign_in_link: Duration,
}

impl Default for IdentityTtls {
    fn default() -> Self {
        Self {
            password_reset: Duration::from_secs(60 * 60),
            email_verification: Duration::from_secs(24 * 60 * 60),
            account_unlock: Duration::from_secs(60 * 60),
            sign_in_link: Duration::from_secs(15 * 60),
        }
    }
}

/// One-time sign-in code settings. The service builds its own code service
/// from these so no caller-supplied throttle can answer only for known
/// addresses.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInCodes {
    /// Code length. 6 by default.
    pub digits: NonZeroUsize,
    /// How long a code lives. Ten minutes by default; must not be zero.
    pub ttl: Duration,
    /// Wrong guesses a code survives. 5 by default.
    pub max_attempts: NonZeroU32,
}

impl Default for SignInCodes {
    fn default() -> Self {
        Self {
            digits: NonZeroUsize::new(6).unwrap_or(NonZeroUsize::MIN),
            ttl: Duration::from_secs(10 * 60),
            max_attempts: NonZeroU32::new(5).unwrap_or(NonZeroU32::MIN),
        }
    }
}

/// The failed-sign-in floor used unless
/// [`IdentityServiceBuilder::failed_sign_in_floor`] sets another.
pub const DEFAULT_FAILED_SIGN_IN_FLOOR: Duration = Duration::from_millis(250);

/// The outcome of [`IdentityService::verify_email`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifyEmailResult {
    /// The email is verified.
    Success {
        /// The verified account.
        user_id: String,
        /// The address the link was issued for.
        email: Option<String>,
    },
    /// The link is past its lifetime.
    Expired,
    /// An unknown, spent or re-addressed link.
    Invalid,
    /// No session: sign in, then open the link again. The link stays unspent.
    SignInRequired,
    /// The session belongs to another account. The link stays unspent.
    WrongAccount,
}

/// The outcome of [`IdentityService::unlock_account`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnlockAccountResult {
    /// The lockout is cleared.
    Success {
        /// The unlocked account.
        user_id: String,
    },
    /// The link is past its lifetime.
    Expired,
    /// An unknown, spent or re-addressed link.
    Invalid,
}

/// The outcome of [`IdentityService::consume_sign_in_link`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ConsumeSignInLinkResult {
    /// The link signs the user in; establish the session.
    Success {
        /// The account.
        user_id: String,
        /// The address the link was mailed to.
        email: Option<String>,
    },
    /// The link is past its lifetime.
    Expired,
    /// An unknown, spent or re-addressed link.
    Invalid,
    /// The link was requested from another browser. It stays unspent.
    OtherBrowser,
}

/// The outcome of [`IdentityService::verify_sign_in_code`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerifySignInCodeResult {
    /// The code signs the user in; establish the session.
    Success {
        /// The account.
        user_id: String,
    },
    /// Wrong, expired, spent or unknown; indistinguishable on purpose.
    Invalid,
}

/// Options for [`IdentityService::request_sign_in_link`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SignInLinkRequest {
    /// The link's lifetime, instead of [`IdentityTtls::sign_in_link`].
    pub ttl: Option<Duration>,
    /// The browser binding from
    /// [`create_sign_in_link_binding`](crate::sign_in_link_binding::create_sign_in_link_binding),
    /// added to the link and checked when it is consumed.
    pub binding: Option<String>,
}

impl SignInLinkRequest {
    /// No binding, the default lifetime.
    pub fn new() -> Self {
        Self::default()
    }

    /// Sets the link's lifetime.
    #[must_use]
    pub fn with_ttl(mut self, ttl: Duration) -> Self {
        self.ttl = Some(ttl);
        self
    }

    /// Binds the link to the requesting browser.
    #[must_use]
    pub fn with_binding(mut self, binding: impl Into<String>) -> Self {
        self.binding = Some(binding.into());
        self
    }
}

/// Options for [`IdentityService::consume_sign_in_link`]. `Debug` prints the
/// nonce as `[redacted]`.
#[derive(Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct ConsumeSignInLinkOptions<'a> {
    /// The nonce the consuming browser holds.
    pub nonce: Option<&'a str>,
    /// Refuses a link minted without a binding.
    pub require_binding: bool,
}

impl fmt::Debug for ConsumeSignInLinkOptions<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConsumeSignInLinkOptions")
            .field("nonce", &self.nonce.map(|_| "[redacted]"))
            .field("require_binding", &self.require_binding)
            .finish()
    }
}

impl<'a> ConsumeSignInLinkOptions<'a> {
    /// No nonce; an unbound link is accepted.
    pub fn new() -> Self {
        Self::default()
    }

    /// The nonce the consuming browser holds.
    #[must_use]
    pub fn with_nonce(mut self, nonce: Option<&'a str>) -> Self {
        self.nonce = nonce;
        self
    }

    /// Refuses a link minted without a binding.
    #[must_use]
    pub fn requiring_binding(mut self) -> Self {
        self.require_binding = true;
        self
    }
}

type NormalizeIdentifier = Arc<dyn Fn(&str) -> String + Send + Sync>;
type Monotonic = Arc<dyn Fn() -> Instant + Send + Sync>;

/// Configures an [`IdentityService`]. The order of calls does not matter;
/// [`build`](Self::build) checks the combination.
pub struct IdentityServiceBuilder<S: IdentityUserStore> {
    users: Arc<S>,
    sleep: Sleep,
    tokens: Option<TokenFlowService>,
    passwords: Option<Arc<dyn PasswordHasher>>,
    legacy_verifiers: Vec<Arc<dyn LegacyPasswordVerifier>>,
    failed_sign_in_floor: Duration,
    normalize_identifier: Option<NormalizeIdentifier>,
    unknown_identifier_resolver: Option<Arc<dyn UnknownIdentifierResolver<S::User>>>,
    sessions: Option<Arc<dyn RevocableSessionService>>,
    delivery: Option<DeliveryHooks>,
    base_url: Option<String>,
    ttls: Option<IdentityTtls>,
    sign_in_codes: Option<(Arc<dyn OtpStore>, SignInCodes)>,
    password_policy: PasswordPolicy,
    rate_limiter: Option<Arc<dyn RateLimiter>>,
    rate_limiters: IdentityRateLimiters,
    lockout: Option<Arc<dyn AccountLockout>>,
    protection_mode: ProtectionMode,
    event_hook: Option<Arc<dyn IdentityEventHook>>,
    clock: Option<Arc<dyn Clock>>,
    monotonic: Monotonic,
}

impl<S: IdentityUserStore> fmt::Debug for IdentityServiceBuilder<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityServiceBuilder")
            .field("tokens", &self.tokens.is_some())
            .field("failed_sign_in_floor", &self.failed_sign_in_floor)
            .field("delivery", &self.delivery)
            .field("base_url", &self.base_url)
            .field("ttls", &self.ttls)
            .field(
                "sign_in_codes",
                &self.sign_in_codes.as_ref().map(|(_, codes)| codes),
            )
            .field("rate_limiters", &self.rate_limiters)
            .field("protection_mode", &self.protection_mode)
            .finish_non_exhaustive()
    }
}

impl<S: IdentityUserStore> IdentityServiceBuilder<S> {
    /// Single-use tokens for the emailed links: password reset, email
    /// verification, account unlock and sign-in links. Without them those
    /// methods fail.
    #[must_use]
    pub fn tokens(mut self, tokens: TokenFlowService) -> Self {
        self.tokens = Some(tokens);
        self
    }

    /// The password hasher. [`PasswordIdentityService`] by default.
    #[must_use]
    pub fn passwords(mut self, hasher: Arc<dyn PasswordHasher>) -> Self {
        self.passwords = Some(hasher);
        self
    }

    /// Verifiers for imported foreign hashes, upgraded to the native hash on
    /// the first successful sign-in. Without any, imported hashes are never
    /// read.
    #[must_use]
    pub fn legacy_verifiers(mut self, verifiers: Vec<Arc<dyn LegacyPasswordVerifier>>) -> Self {
        self.legacy_verifiers = verifiers;
        self
    }

    /// Holds every rejected sign-in to at least `floor` from entry, so an
    /// unknown identifier, a locked account and a wrong password take the
    /// same time while each finishes under it. 250 ms by default;
    /// [`Duration::ZERO`] disables it. Password reset and sign-in link requests,
    /// plus sign-in code requests and invalid checks, are held to it too, known
    /// email or not, so their hooks should hand off and return within it.
    #[must_use]
    pub fn failed_sign_in_floor(mut self, floor: Duration) -> Self {
        self.failed_sign_in_floor = floor;
        self
    }

    /// Canonicalizes an identifier (after trimming) before any lookup, and
    /// keys the sign-in throttle on the result. Without it the throttle keys
    /// on the lowercased identifier.
    #[must_use]
    pub fn normalize_identifier(
        mut self,
        normalize: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.normalize_identifier = Some(Arc::new(normalize));
        self
    }

    /// Offers identifiers that find no account to `resolver` first.
    #[must_use]
    pub fn unknown_identifier_resolver(
        mut self,
        resolver: Arc<dyn UnknownIdentifierResolver<S::User>>,
    ) -> Self {
        self.unknown_identifier_resolver = Some(resolver);
        self
    }

    /// Sessions a password reset revokes, beyond those
    /// [`reset_credential`](IdentityUserStore::reset_credential) revokes.
    #[must_use]
    pub fn sessions(mut self, sessions: Arc<dyn RevocableSessionService>) -> Self {
        self.sessions = Some(sessions);
        self
    }

    /// How links and codes reach the user. Link hooks need
    /// [`tokens`](Self::tokens); the code hook needs
    /// [`sign_in_codes`](Self::sign_in_codes).
    #[must_use]
    pub fn delivery(mut self, hooks: DeliveryHooks) -> Self {
        self.delivery = Some(hooks);
        self
    }

    /// The application's base URL; links are built against it. Without it a
    /// delivery hook gets the raw token and no URL.
    #[must_use]
    pub fn base_url(mut self, base_url: impl Into<String>) -> Self {
        self.base_url = Some(base_url.into());
        self
    }

    /// Link lifetimes.
    #[must_use]
    pub fn ttls(mut self, ttls: IdentityTtls) -> Self {
        self.ttls = Some(ttls);
        self
    }

    /// Enables one-time sign-in codes over `store`. Requesting and checking a
    /// code are throttled together per email under the `sign_in_code`
    /// limiter, or the shared one; with neither, in the process-local limiter
    /// every mail flow falls back to, because a new code resets the per-code
    /// guess cap and nothing else would bound guessing. Behind a
    /// load balancer, pass a limiter over a store every instance shares.
    #[must_use]
    pub fn sign_in_codes(mut self, store: Arc<dyn OtpStore>, codes: SignInCodes) -> Self {
        self.sign_in_codes = Some((store, codes));
        self
    }

    /// The password policy for sign-up and reset. [`PasswordPolicy::default`]
    /// (8 to 256 characters) unless set.
    #[must_use]
    pub fn password_policy(mut self, policy: PasswordPolicy) -> Self {
        self.password_policy = policy;
        self
    }

    /// One limiter for every flow that has no limiter of its own in
    /// [`rate_limiters`](Self::rate_limiters). With neither, the five mail
    /// flows (password reset, email verification, account unlock, sign-in
    /// links and codes) still count 10 per address or user per 15 minutes in
    /// one process-local limiter, so no configuration drives unbounded sends;
    /// behind a load balancer, pass a limiter over a shared store. Sign-in
    /// stays unthrottled without one, because a per-identifier limit lets
    /// anyone hold a known account out and the service has no client address
    /// to key on: throttle it here or at the route.
    #[must_use]
    pub fn rate_limiter(mut self, limiter: Arc<dyn RateLimiter>) -> Self {
        self.rate_limiter = Some(limiter);
        self
    }

    /// Per-flow limiters, which win over [`rate_limiter`](Self::rate_limiter).
    #[must_use]
    pub fn rate_limiters(mut self, limiters: IdentityRateLimiters) -> Self {
        self.rate_limiters = limiters;
        self
    }

    /// Counts wrong passwords per account and locks it.
    #[must_use]
    pub fn lockout(mut self, lockout: Arc<dyn AccountLockout>) -> Self {
        self.lockout = Some(lockout);
        self
    }

    /// [`ProtectionMode::LogOnly`] reports limits and locks without refusing.
    #[must_use]
    pub fn protection_mode(mut self, mode: ProtectionMode) -> Self {
        self.protection_mode = mode;
        self
    }

    /// Receives every identity event.
    #[must_use]
    pub fn event_hook(mut self, hook: Arc<dyn IdentityEventHook>) -> Self {
        self.event_hook = Some(hook);
        self
    }

    /// The sign-in code service's clock.
    #[must_use]
    pub fn clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = Some(clock);
        self
    }

    #[cfg(test)]
    pub(crate) fn monotonic(mut self, monotonic: Monotonic) -> Self {
        self.monotonic = monotonic;
        self
    }

    /// The service.
    ///
    /// # Errors
    ///
    /// `server_error` naming the conflict when delivery hooks, a base URL or
    /// link lifetimes are set without [`tokens`](Self::tokens), when a
    /// sign-in code hook is set without [`sign_in_codes`](Self::sign_in_codes),
    /// or when sign-in codes live for zero time.
    pub fn build(self) -> Result<IdentityService<S>, IdentityError> {
        let misconfigured = |message: &str| {
            Err(IdentityError::unexpected(message.to_owned()).with_message(message))
        };
        let link_hooks = self.delivery.as_ref().is_some_and(|hooks| {
            hooks.send_email_verification.is_some()
                || hooks.send_password_reset.is_some()
                || hooks.send_account_unlock.is_some()
                || hooks.send_sign_in_link.is_some()
        });
        if self.tokens.is_none() && (link_hooks || self.base_url.is_some() || self.ttls.is_some()) {
            return misconfigured(
                "IdentityServiceBuilder: link delivery, base_url and ttls need tokens()",
            );
        }
        let code_hook = self
            .delivery
            .as_ref()
            .is_some_and(|hooks| hooks.send_sign_in_code.is_some());
        if code_hook && self.sign_in_codes.is_none() {
            return misconfigured(
                "IdentityServiceBuilder: delivery.send_sign_in_code needs sign_in_codes()",
            );
        }
        if self
            .sign_in_codes
            .as_ref()
            .is_some_and(|(_, codes)| codes.ttl.is_zero())
        {
            return misconfigured("IdentityServiceBuilder: sign-in codes need a nonzero ttl");
        }
        let enforce = self.protection_mode == ProtectionMode::Enforce;
        let shared = self.rate_limiter;
        let pick = |own: Option<Arc<dyn RateLimiter>>| own.or_else(|| shared.clone());
        // Every mail flow sends to an address the caller names, and a new code
        // resets its own guess count, so each is bounded per address by default.
        let mail_default: Arc<dyn RateLimiter> = shared.clone().unwrap_or_else(|| {
            let limiter = DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()));
            Arc::new(match &self.clock {
                Some(clock) => limiter.with_clock(Arc::clone(clock)),
                None => limiter,
            })
        });
        let mail = |own: Option<Arc<dyn RateLimiter>>| own.or_else(|| Some(mail_default.clone()));
        let limiters = self.rate_limiters;
        let otp = self.sign_in_codes.map(|(store, codes)| {
            let service = EmailOtpService::new(store)
                .with_digits(codes.digits)
                .with_ttl(codes.ttl)
                .with_max_attempts(codes.max_attempts.get());
            match &self.clock {
                Some(clock) => service.with_clock(clock.clone()),
                None => service,
            }
        });
        Ok(IdentityService {
            users: self.users,
            sleep: self.sleep,
            tokens: self.tokens,
            passwords: self
                .passwords
                .unwrap_or_else(|| Arc::new(PasswordIdentityService::new())),
            legacy_verifiers: self.legacy_verifiers,
            failed_sign_in_floor: self.failed_sign_in_floor,
            normalize_identifier: self.normalize_identifier,
            unknown_identifier_resolver: self.unknown_identifier_resolver,
            sessions: self.sessions,
            delivery: self.delivery.unwrap_or_default(),
            base_url: self.base_url,
            ttls: self.ttls.unwrap_or_default(),
            otp,
            password_policy: self.password_policy,
            limiters: Limiters {
                sign_in: pick(limiters.sign_in),
                password_reset: mail(limiters.password_reset),
                email_verification: mail(limiters.email_verification),
                account_unlock: mail(limiters.account_unlock),
                sign_in_link: mail(limiters.sign_in_link),
                sign_in_code: mail(limiters.sign_in_code),
            },
            lockout: self.lockout,
            enforce,
            event_hook: self.event_hook,
            monotonic: self.monotonic,
        })
    }
}

struct Limiters {
    sign_in: Option<Arc<dyn RateLimiter>>,
    password_reset: Option<Arc<dyn RateLimiter>>,
    email_verification: Option<Arc<dyn RateLimiter>>,
    account_unlock: Option<Arc<dyn RateLimiter>>,
    sign_in_link: Option<Arc<dyn RateLimiter>>,
    sign_in_code: Option<Arc<dyn RateLimiter>>,
}

/// The identity flows over an application-owned [`IdentityUserStore`]:
/// sign-up, sign-in with throttling and lockout, password reset, email
/// verification, account unlock, and passwordless links and codes.
///
/// Establishing a session is the application's job: do it on a successful
/// result.
///
/// # Cancel safety
///
/// Every method orders its writes so that a future dropped at any await
/// (a client disconnect, a timeout layer) leaves the conservative state:
/// a sign-in attempt is counted before the password is checked, and a
/// single-use link is spent before the work it authorizes. What a drop can
/// lose is named on each method; no method relies on `Drop` to clean up.
pub struct IdentityService<S: IdentityUserStore> {
    users: Arc<S>,
    sleep: Sleep,
    tokens: Option<TokenFlowService>,
    passwords: Arc<dyn PasswordHasher>,
    legacy_verifiers: Vec<Arc<dyn LegacyPasswordVerifier>>,
    failed_sign_in_floor: Duration,
    normalize_identifier: Option<NormalizeIdentifier>,
    unknown_identifier_resolver: Option<Arc<dyn UnknownIdentifierResolver<S::User>>>,
    sessions: Option<Arc<dyn RevocableSessionService>>,
    delivery: DeliveryHooks,
    base_url: Option<String>,
    ttls: IdentityTtls,
    otp: Option<EmailOtpService>,
    password_policy: PasswordPolicy,
    limiters: Limiters,
    lockout: Option<Arc<dyn AccountLockout>>,
    enforce: bool,
    event_hook: Option<Arc<dyn IdentityEventHook>>,
    monotonic: Monotonic,
}

impl<S: IdentityUserStore> fmt::Debug for IdentityService<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("IdentityService")
            .field("tokens", &self.tokens.is_some())
            .field("failed_sign_in_floor", &self.failed_sign_in_floor)
            .field("delivery", &self.delivery)
            .field("base_url", &self.base_url)
            .field("ttls", &self.ttls)
            .field("sign_in_codes", &self.otp.is_some())
            .field("lockout", &self.lockout.is_some())
            .field("enforce", &self.enforce)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
enum Flow {
    SignIn,
    PasswordReset,
    EmailVerification,
    AccountUnlock,
    SignInLink,
    SignInCode,
}

impl Flow {
    fn key(self, value: &str) -> String {
        match self {
            Self::SignIn => format!("signin:{value}"),
            Self::PasswordReset => format!("pwreset:{}", fold_email(value)),
            Self::EmailVerification => format!("verifyemail:{value}"),
            Self::AccountUnlock => format!("unlock:{value}"),
            Self::SignInLink => format!("pwless:{}", fold_email(value)),
            Self::SignInCode => otp_rate_key(TokenPurpose::SIGN_IN, value),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Authenticated,
    NoPassword,
    WrongPassword,
    NotChecked,
    Refused,
}

enum LegacyCheck {
    Verified,
    Rejected,
    NotChecked,
}

enum Consumed<R> {
    Success(ResolvedToken),
    Expired,
    Invalid,
    Refused(R),
}

#[derive(Clone, Copy)]
enum LinkHook {
    PasswordReset,
    AccountUnlock,
    EmailVerification,
    SignInLink,
}

impl LinkHook {
    fn name(self) -> DeliveryHookName {
        match self {
            Self::PasswordReset => DeliveryHookName::SendPasswordReset,
            Self::AccountUnlock => DeliveryHookName::SendAccountUnlock,
            Self::EmailVerification => DeliveryHookName::SendEmailVerification,
            Self::SignInLink => DeliveryHookName::SendSignInLink,
        }
    }

    fn purpose(self) -> &'static str {
        match self {
            Self::PasswordReset => TokenPurpose::PASSWORD_RESET,
            Self::AccountUnlock => TokenPurpose::ACCOUNT_UNLOCK,
            Self::EmailVerification => TokenPurpose::EMAIL_VERIFICATION,
            Self::SignInLink => TokenPurpose::SIGN_IN,
        }
    }

    fn url(self, base: &str, token: &str) -> Result<String, url::ParseError> {
        match self {
            Self::PasswordReset => build_reset_url(base, token),
            Self::AccountUnlock => build_unlock_url(base, token),
            Self::EmailVerification => build_verification_url(base, token),
            Self::SignInLink => build_sign_in_url(base, token),
        }
    }
}

struct LinkRequest {
    hook: LinkHook,
    to: String,
    subject: String,
    ttl: Duration,
    requested: IdentityEvent,
    binding: Option<String>,
}

/// The lockout reservation one sign-in holds: `admit` counts the attempt
/// before the password is checked, so dropping the sign-in future at any
/// later await leaves it counted.
struct SignInAttempt<'a> {
    lockout: Option<&'a dyn AccountLockout>,
    user_id: &'a str,
    identifier: &'a str,
    lock_reported: bool,
    reservation: Option<LockoutFailureResult>,
}

fn user_id<U: User>(user: &U) -> String {
    user.id().into_owned()
}

fn email_from_data(data: Option<&Map<String, Value>>) -> Option<String> {
    data.and_then(|data| data.get("email"))
        .and_then(Value::as_str)
        .map(str::to_owned)
}

fn failure_message(error: &IdentityError) -> String {
    match (error.code(), StdError::source(error)) {
        (IdentityErrorCode::Unexpected, Some(source)) if error.message() == "server_error" => {
            source.to_string()
        }
        _ => error.message().to_owned(),
    }
}

fn log_persist_failure(operation: &str, error: &IdentityError) {
    tracing::error!(
        error = %failure_message(error),
        "[@udibo/oauth2] {operation} persist failed"
    );
}

fn with_binding(url: String, binding: Option<&str>) -> Result<String, url::ParseError> {
    let Some(binding) = binding else {
        return Ok(url);
    };
    let mut bound = Url::parse(&url)?;
    set_query_param(&mut bound, SIGN_IN_LINK_BINDING_PARAM, binding);
    Ok(bound.into())
}

fn other_browser(data: Option<&Map<String, Value>>, options: ConsumeSignInLinkOptions<'_>) -> bool {
    match data
        .and_then(|data| data.get("binding"))
        .and_then(Value::as_str)
    {
        None => options.require_binding,
        Some(binding) => !verify_sign_in_link_binding(options.nonce, Some(binding)),
    }
}

fn unparsable_url(error: url::ParseError) -> IdentityError {
    IdentityError::unexpected(error).with_message("Invalid URL")
}

impl<S: IdentityUserStore> IdentityService<S> {
    /// A builder over `users`. `sleep` waits out the failed-sign-in floor:
    /// the crate has no runtime of its own, so pass your runtime's timer
    /// (`Arc::new(|d| Box::pin(tokio::time::sleep(d)))`). A `sleep` that
    /// returns at once turns the floor off, so a failed sign-in answers
    /// faster than a successful one; keep that to tests
    /// (`udibo_oauth2_testing::identity::instant_sleep`).
    pub fn builder(users: Arc<S>, sleep: Sleep) -> IdentityServiceBuilder<S> {
        IdentityServiceBuilder {
            users,
            sleep,
            tokens: None,
            passwords: None,
            legacy_verifiers: Vec::new(),
            failed_sign_in_floor: DEFAULT_FAILED_SIGN_IN_FLOOR,
            normalize_identifier: None,
            unknown_identifier_resolver: None,
            sessions: None,
            delivery: None,
            base_url: None,
            ttls: None,
            sign_in_codes: None,
            password_policy: PasswordPolicy::default(),
            rate_limiter: None,
            rate_limiters: IdentityRateLimiters::default(),
            lockout: None,
            protection_mode: ProtectionMode::Enforce,
            event_hook: None,
            clock: None,
            monotonic: Arc::new(Instant::now),
        }
    }

    /// Creates a user with a hashed password. `profile` is the application's
    /// own sign-up fields, validated by the store.
    ///
    /// # Errors
    ///
    /// `weak_password` when the password fails the policy, or the store's
    /// error (`identifier_taken`, a failure).
    ///
    /// # Cancel safety
    ///
    /// A drop after `create` loses only the `sign_up` event.
    pub async fn sign_up(
        &self,
        password: &str,
        profile: S::Profile,
    ) -> Result<S::User, IdentityError> {
        assert_password_policy(password, &self.password_policy).await?;
        let credential = self.passwords.hash(password).await;
        let user = self.users.create(profile, credential).await?;
        self.emit(IdentityEvent::SignUp {
            user_id: user_id(&user),
        })
        .await;
        Ok(user)
    }

    /// Checks credentials: the user, or `None` for an unknown identifier, an
    /// account with no password, a wrong password or (when enforcing) a
    /// locked account, without saying which.
    ///
    /// The identifier is trimmed and normalized before anything reads it.
    /// Every rejection is held to the failed-sign-in floor from entry; a
    /// success returns as soon as it is done.
    ///
    /// # Errors
    ///
    /// `rate_limited` (with a retry delay) when the identifier's limit is hit
    /// and enforcing, before the account lookup and not held to the floor; a
    /// store failure.
    ///
    /// # Cancel safety
    ///
    /// The throttle counts the attempt on entry and the lockout reserves a
    /// failure before the password is checked, so a dropped sign-in counts
    /// as a failed one. The floor is the last await, after every write. A
    /// drop can lose the `sign_in.failed`/`sign_in.locked` events and, on a
    /// correct password, the rehash and the lockout reset.
    pub async fn sign_in(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Option<S::User>, IdentityError> {
        let started = (self.monotonic)();
        let identifier = self.canonical_identifier(identifier);
        let window = self.sign_in_window(&identifier);
        self.throttle(
            Flow::SignIn,
            &window,
            "too many sign-in attempts",
            |retry_after, enforced| IdentityEvent::SignInRateLimited {
                identifier: identifier.clone(),
                retry_after,
                enforced,
            },
        )
        .await?;
        // An empty identifier names no account, even one a store keeps under "".
        let found = if identifier.is_empty() {
            None
        } else {
            self.users.find_by_identifier(&identifier).await?
        };
        let Some(user) = found else {
            return self
                .sign_in_unknown_identifier(&identifier, password, started)
                .await;
        };
        let id = user_id(&user);
        let lock_reported = self.report_lock(&id, &identifier).await?;
        if lock_reported && self.enforce {
            self.equalize_timing(password).await;
            return Ok(self.reject_sign_in(started).await);
        }
        let mut attempt = SignInAttempt {
            lockout: self.lockout.as_deref(),
            user_id: &id,
            identifier: &identifier,
            lock_reported,
            reservation: None,
        };
        let outcome = match self.authenticate(&id, password, &mut attempt).await {
            Ok(outcome) => outcome,
            Err(error) => {
                self.announce_lock(&attempt).await;
                return Err(error);
            }
        };
        if outcome == Outcome::Refused {
            return Ok(self.reject_sign_in(started).await);
        }
        if outcome != Outcome::Authenticated {
            let reason = match outcome {
                Outcome::NoPassword => SignInFailureReason::NoPassword,
                Outcome::NotChecked => SignInFailureReason::NotChecked,
                _ => SignInFailureReason::WrongPassword,
            };
            self.emit(IdentityEvent::SignInFailed {
                identifier: identifier.clone(),
                reason,
                user_id: Some(id.clone()),
            })
            .await;
            match outcome {
                Outcome::WrongPassword => self.announce_lock(&attempt).await,
                Outcome::NotChecked => self.release_attempt(&attempt).await?,
                _ => {}
            }
            return Ok(self.reject_sign_in(started).await);
        }
        self.complete_sign_in(user, &identifier).await.map(Some)
    }

    async fn sign_in_unknown_identifier(
        &self,
        identifier: &str,
        password: &str,
        started: Instant,
    ) -> Result<Option<S::User>, IdentityError> {
        let resolved = self
            .try_resolve_unknown_identifier(identifier, password)
            .await;
        let user = match &resolved {
            Ok(Some(resolved)) => {
                self.bind_resolved_user(resolved, identifier, password)
                    .await?
            }
            _ => None,
        };
        if let Some(user) = user {
            let id = user_id(&user);
            if self.report_lock(&id, identifier).await? && self.enforce {
                self.equalize_timing(password).await;
                return Ok(self.reject_sign_in(started).await);
            }
            return self.complete_sign_in(user, identifier).await.map(Some);
        }
        self.equalize_timing(password).await;
        self.emit(IdentityEvent::SignInFailed {
            identifier: identifier.to_owned(),
            reason: if resolved.is_err() {
                SignInFailureReason::NotChecked
            } else {
                SignInFailureReason::UnknownIdentifier
            },
            user_id: None,
        })
        .await;
        Ok(self.reject_sign_in(started).await)
    }

    async fn try_resolve_unknown_identifier(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Option<S::User>, PasswordNotCheckedError> {
        match &self.unknown_identifier_resolver {
            Some(resolver) if !identifier.is_empty() => {
                resolver.resolve(identifier, password).await
            }
            _ => Ok(None),
        }
    }

    async fn bind_resolved_user(
        &self,
        resolved: &S::User,
        identifier: &str,
        password: &str,
    ) -> Result<Option<S::User>, IdentityError> {
        let found = self.users.find_by_identifier(identifier).await?;
        if let Some(found) = found
            && found.id() == resolved.id()
            && let Some(credential) = self.users.get_credential(&found.id()).await?
            && self.passwords.verify(password, &credential).await
        {
            return Ok(Some(found));
        }
        tracing::error!(
            "[@udibo/oauth2] resolveUnknownIdentifier returned an account the identifier and password do not sign in to; refused"
        );
        Ok(None)
    }

    async fn complete_sign_in(
        &self,
        user: S::User,
        identifier: &str,
    ) -> Result<S::User, IdentityError> {
        self.reset_throttle(Flow::SignIn, &self.sign_in_window(identifier))
            .await?;
        let id = user_id(&user);
        if let Some(lockout) = &self.lockout {
            lockout.reset(&id).await?;
        }
        self.emit(IdentityEvent::SignInSucceeded {
            user_id: id,
            identifier: identifier.to_owned(),
        })
        .await;
        Ok(user)
    }

    /// Clears the sign-in rate-limit window for one identifier. Call it after
    /// a flow that proves ownership (account unlock, password reset) with each
    /// identifier the user signs in with, or the failures that caused the
    /// lockout still fill the window. A no-op without a limiter.
    ///
    /// # Errors
    ///
    /// The limiter's failure.
    pub async fn reset_sign_in_throttle(&self, identifier: &str) -> Result<(), IdentityError> {
        let identifier = self.canonical_identifier(identifier);
        self.reset_throttle(Flow::SignIn, &self.sign_in_window(&identifier))
            .await
    }

    fn sign_in_window(&self, canonical: &str) -> String {
        if self.normalize_identifier.is_some() {
            canonical.to_owned()
        } else {
            canonical.to_lowercase()
        }
    }

    fn canonical_identifier(&self, identifier: &str) -> String {
        let trimmed = js_trim(identifier);
        match &self.normalize_identifier {
            Some(normalize) => js_trim(&normalize(trimmed)).to_owned(),
            None => trimmed.to_owned(),
        }
    }

    /// Mints a single-use reset link for the account `email` finds, voiding
    /// outstanding ones, and sends it. Answers the same `Ok(())` whether or
    /// not the email finds a user; a failure to mint or send is reported only
    /// through events.
    ///
    /// # Errors
    ///
    /// `server_error` without [`tokens`](IdentityServiceBuilder::tokens);
    /// `rate_limited` when enforcing; a lookup failure; an identity-coded
    /// error from the token store or hooks.
    ///
    /// # Cancel safety
    ///
    /// A drop after the new link is stored leaves it stored and unsent, with
    /// the previous link already voided.
    pub async fn request_password_reset(&self, email: &str) -> Result<(), IdentityError> {
        let tokens = self.require_tokens("request_password_reset")?;
        let normalized = js_trim(email).to_owned();
        self.throttle(
            Flow::PasswordReset,
            &normalized,
            "too many password reset requests",
            |retry_after, enforced| IdentityEvent::PasswordResetRateLimited {
                email: normalized.clone(),
                retry_after,
                enforced,
            },
        )
        .await?;
        let started = (self.monotonic)();
        self.hold_to_floor(started, async {
            let unmailed = IdentityEvent::PasswordResetRequested {
                email: normalized.clone(),
                user_id: None,
            };
            let Some(user) = self.users.find_by_email(&normalized).await? else {
                self.emit(unmailed).await;
                return Ok(());
            };
            let id = user_id(&user);
            self.trap_mint_failure(CredentialMintFlow::PasswordReset, async {
                let Some(to) = self.mail_address(&user).await? else {
                    self.emit(unmailed).await;
                    return Ok(());
                };
                self.issue_and_deliver(
                    tokens,
                    LinkRequest {
                        hook: LinkHook::PasswordReset,
                        to,
                        subject: id.clone(),
                        ttl: self.ttls.password_reset,
                        requested: IdentityEvent::PasswordResetRequested {
                            email: normalized.clone(),
                            user_id: Some(id.clone()),
                        },
                        binding: None,
                    },
                )
                .await
            })
            .await
        })
        .await
    }
}

impl<S: IdentityUserStore> IdentityService<S> {
    /// Redeems a reset link: checks the password policy first (so a weak
    /// password does not burn the link), spends the link, then sets the
    /// password, voids outstanding sign-in links and codes, revokes the
    /// user's sessions and clears the lockout. `None` for an unknown,
    /// expired, spent or re-addressed link.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; `weak_password`; a failed credential
    /// write, session revocation or lockout reset, each reported first as a
    /// `password_reset.failed` event.
    ///
    /// # Cancel safety
    ///
    /// The link is spent before the password changes, so a drop leaves at
    /// worst a spent link and an unchanged password. A drop after the
    /// credential write can skip the revocation by
    /// [`sessions`](IdentityServiceBuilder::sessions) and the lockout reset,
    /// as their failure would; the store's own
    /// [`reset_credential`](IdentityUserStore::reset_credential) has already
    /// revoked its sessions.
    pub async fn reset_password(
        &self,
        token: &str,
        password: &str,
    ) -> Result<Option<String>, IdentityError> {
        let tokens = self.require_tokens("reset_password")?;
        assert_password_policy(password, &self.password_policy).await?;
        let consumed = self
            .consume_token(
                tokens,
                TokenPurpose::PASSWORD_RESET,
                token,
                |_| IdentityEvent::PasswordResetFailed {
                    reason: PasswordResetFailureReason::InvalidToken,
                    user_id: None,
                },
                true,
                |_, _| None::<()>,
                None,
            )
            .await?;
        let Consumed::Success(resolved) = consumed else {
            return Ok(None);
        };
        let id = resolved.subject.clone();
        let credential = self.passwords.hash(password).await;
        let mut sessions_revoked = self
            .fail_reset_on_err(
                &id,
                PasswordResetFailureReason::CredentialWriteFailed,
                self.users.reset_credential(&id, credential),
            )
            .await?;
        self.void_passwordless_credentials(tokens, &id, email_from_data(resolved.data.as_ref()))
            .await;
        if let Some(sessions) = &self.sessions {
            sessions_revoked += self
                .fail_reset_on_err(
                    &id,
                    PasswordResetFailureReason::SessionRevocationFailed,
                    sessions.revoke_all_by_user(&id),
                )
                .await?;
        }
        if let Some(lockout) = &self.lockout {
            self.fail_reset_on_err(
                &id,
                PasswordResetFailureReason::LockoutResetFailed,
                lockout.reset(&id),
            )
            .await?;
        }
        self.emit(IdentityEvent::PasswordResetCompleted {
            user_id: id.clone(),
            sessions_revoked,
        })
        .await;
        Ok(Some(id))
    }

    async fn fail_reset_on_err<T>(
        &self,
        user_id: &str,
        reason: PasswordResetFailureReason,
        step: impl Future<Output = Result<T, IdentityError>>,
    ) -> Result<T, IdentityError> {
        match step.await {
            Ok(value) => Ok(value),
            Err(error) => {
                self.emit(IdentityEvent::PasswordResetFailed {
                    reason,
                    user_id: Some(user_id.to_owned()),
                })
                .await;
                Err(error)
            }
        }
    }

    /// Mints and sends an email-verification link for a user, typically
    /// right after sign-up or from an authenticated resend; never expose it
    /// unauthenticated.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; `rate_limited` when enforcing; a token
    /// store failure or an unusable base URL.
    ///
    /// # Cancel safety
    ///
    /// A drop after the link is stored leaves it unsent, with the previous
    /// link already voided.
    pub async fn request_email_verification(
        &self,
        user_id: &str,
        email: &str,
    ) -> Result<(), IdentityError> {
        let tokens = self.require_tokens("request_email_verification")?;
        self.throttle(
            Flow::EmailVerification,
            user_id,
            "too many verification email requests",
            |retry_after, enforced| IdentityEvent::EmailVerificationRateLimited {
                user_id: user_id.to_owned(),
                email: email.to_owned(),
                retry_after,
                enforced,
            },
        )
        .await?;
        self.issue_and_deliver(
            tokens,
            LinkRequest {
                hook: LinkHook::EmailVerification,
                to: email.to_owned(),
                subject: user_id.to_owned(),
                ttl: self.ttls.email_verification,
                requested: IdentityEvent::EmailVerificationRequested {
                    user_id: user_id.to_owned(),
                    email: email.to_owned(),
                },
                binding: None,
            },
        )
        .await
    }

    /// Redeems an email-verification link for the signed-in user
    /// (`session_user_id`): marks the address it was issued for verified,
    /// then spends the link. Without a session, or for another account's
    /// session, the link stays unspent.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; a store failure.
    ///
    /// # Cancel safety
    ///
    /// Marking is idempotent and address-guarded, so a drop before the link
    /// is spent leaves the email verified and the link usable once more,
    /// with the same effect.
    pub async fn verify_email(
        &self,
        token: &str,
        session_user_id: Option<&str>,
    ) -> Result<VerifyEmailResult, IdentityError> {
        let tokens = self.require_tokens("verify_email")?;
        let users = &self.users;
        let consumed = self
            .consume_token(
                tokens,
                TokenPurpose::EMAIL_VERIFICATION,
                token,
                |reason| IdentityEvent::EmailVerificationFailed { reason },
                false,
                |subject, _| match session_user_id {
                    None | Some("") => Some(VerifyEmailResult::SignInRequired),
                    Some(session) if session == subject => None,
                    Some(_) => Some(VerifyEmailResult::WrongAccount),
                },
                Some(&|subject: &str, data: Option<&Map<String, Value>>| {
                    let email = email_from_data(data);
                    let subject = subject.to_owned();
                    Box::pin(
                        async move { users.mark_email_verified(&subject, email.as_deref()).await },
                    ) as BoxFuture<'_, Result<(), IdentityError>>
                }),
            )
            .await?;
        match consumed {
            Consumed::Success(resolved) => {
                let email = email_from_data(resolved.data.as_ref());
                self.emit(IdentityEvent::EmailVerificationCompleted {
                    user_id: resolved.subject.clone(),
                    email: email.clone(),
                })
                .await;
                Ok(VerifyEmailResult::Success {
                    user_id: resolved.subject,
                    email,
                })
            }
            Consumed::Expired => Ok(VerifyEmailResult::Expired),
            Consumed::Invalid => Ok(VerifyEmailResult::Invalid),
            Consumed::Refused(refusal) => Ok(refusal),
        }
    }

    /// Mints and sends a single-use account-unlock link after a lockout.
    /// `email` must be the address stored for the account (what
    /// [`email_of`](IdentityUserStore::email_of) answers) and one
    /// [`find_by_email`](IdentityUserStore::find_by_email) resolves to
    /// `user_id`, or the link is refused when redeemed.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; `rate_limited` when enforcing; a token
    /// store failure or an unusable base URL.
    ///
    /// # Cancel safety
    ///
    /// A drop after the link is stored leaves it unsent, with the previous
    /// link already voided.
    pub async fn request_account_unlock(
        &self,
        user_id: &str,
        email: &str,
    ) -> Result<(), IdentityError> {
        let tokens = self.require_tokens("request_account_unlock")?;
        self.throttle(
            Flow::AccountUnlock,
            user_id,
            "too many account unlock requests",
            |retry_after, enforced| IdentityEvent::AccountUnlockRateLimited {
                user_id: user_id.to_owned(),
                email: email.to_owned(),
                retry_after,
                enforced,
            },
        )
        .await?;
        self.issue_and_deliver(
            tokens,
            LinkRequest {
                hook: LinkHook::AccountUnlock,
                to: email.to_owned(),
                subject: user_id.to_owned(),
                ttl: self.ttls.account_unlock,
                requested: IdentityEvent::AccountUnlockRequested {
                    user_id: user_id.to_owned(),
                    email: email.to_owned(),
                },
                binding: None,
            },
        )
        .await
    }

    /// Redeems an unlock link and clears the account's lockout state. A link
    /// whose address no longer finds this user is `Invalid` and stays
    /// unspent.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; a store failure.
    ///
    /// # Cancel safety
    ///
    /// The link is spent before the lockout is cleared; a drop between the
    /// two leaves the account locked and the link spent.
    pub async fn unlock_account(&self, token: &str) -> Result<UnlockAccountResult, IdentityError> {
        let tokens = self.require_tokens("unlock_account")?;
        let consumed = self
            .consume_token(
                tokens,
                TokenPurpose::ACCOUNT_UNLOCK,
                token,
                |reason| IdentityEvent::AccountUnlockFailed { reason },
                true,
                |_, _| None::<()>,
                None,
            )
            .await?;
        match consumed {
            Consumed::Success(resolved) => {
                if let Some(lockout) = &self.lockout {
                    lockout.reset(&resolved.subject).await?;
                }
                self.emit(IdentityEvent::AccountUnlockCompleted {
                    user_id: resolved.subject.clone(),
                })
                .await;
                Ok(UnlockAccountResult::Success {
                    user_id: resolved.subject,
                })
            }
            Consumed::Expired => Ok(UnlockAccountResult::Expired),
            Consumed::Invalid | Consumed::Refused(()) => Ok(UnlockAccountResult::Invalid),
        }
    }

    /// Mints and sends a passwordless sign-in link for the account `email`
    /// finds. Answers the same `Ok(())` whether or not it finds one; a failure
    /// to mint or send is reported only through events. Both branches are
    /// held to the [failed sign-in floor](IdentityServiceBuilder::failed_sign_in_floor)
    /// from the lookup on, so send from a background queue (time spent above
    /// the floor stays visible) and throttle by IP at the route.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; `rate_limited` when enforcing; a lookup
    /// failure; an identity-coded error from the token store or hook.
    ///
    /// # Cancel safety
    ///
    /// A drop after the link is stored leaves it unsent, with the previous
    /// link already voided.
    pub async fn request_sign_in_link(
        &self,
        email: &str,
        options: SignInLinkRequest,
    ) -> Result<(), IdentityError> {
        let tokens = self.require_tokens("request_sign_in_link")?;
        let normalized = js_trim(email).to_owned();
        self.throttle(
            Flow::SignInLink,
            &normalized,
            "too many sign-in link requests",
            |retry_after, enforced| IdentityEvent::SigninLinkRateLimited {
                email: normalized.clone(),
                retry_after: Some(retry_after),
                enforced,
            },
        )
        .await?;
        let started = (self.monotonic)();
        self.hold_to_floor(started, async {
            let unmailed = IdentityEvent::SigninLinkRequested {
                email: normalized.clone(),
                user_id: None,
            };
            let Some(user) = self.users.find_by_email(&normalized).await? else {
                self.emit(unmailed).await;
                return Ok(());
            };
            let id = user_id(&user);
            self.trap_mint_failure(CredentialMintFlow::SigninLink, async {
                let Some(to) = self.mail_address(&user).await? else {
                    self.emit(unmailed).await;
                    return Ok(());
                };
                self.issue_and_deliver(
                    tokens,
                    LinkRequest {
                        hook: LinkHook::SignInLink,
                        to,
                        subject: id.clone(),
                        ttl: options.ttl.unwrap_or(self.ttls.sign_in_link),
                        requested: IdentityEvent::SigninLinkRequested {
                            email: normalized.clone(),
                            user_id: Some(id.clone()),
                        },
                        binding: options.binding.clone(),
                    },
                )
                .await
            })
            .await
        })
        .await
    }

    /// Redeems a sign-in link. A link bound to another browser is
    /// `OtherBrowser` and stays unspent; a link whose address no longer finds
    /// this user is `Invalid` and stays unspent.
    ///
    /// # Errors
    ///
    /// `server_error` without tokens; a store failure.
    ///
    /// # Cancel safety
    ///
    /// A drop after the link is spent loses the sign-in; the link is gone.
    pub async fn consume_sign_in_link(
        &self,
        token: &str,
        options: ConsumeSignInLinkOptions<'_>,
    ) -> Result<ConsumeSignInLinkResult, IdentityError> {
        let tokens = self.require_tokens("consume_sign_in_link")?;
        let consumed = self
            .consume_token(
                tokens,
                TokenPurpose::SIGN_IN,
                token,
                |reason| IdentityEvent::SigninLinkFailed {
                    reason: match reason {
                        LinkFailureReason::Expired => SignInLinkFailureReason::Expired,
                        _ => SignInLinkFailureReason::Invalid,
                    },
                },
                true,
                |_, data| other_browser(data, options).then_some(()),
                None,
            )
            .await?;
        match consumed {
            Consumed::Success(resolved) => {
                self.emit(IdentityEvent::SigninLinkConsumed {
                    user_id: resolved.subject.clone(),
                })
                .await;
                Ok(ConsumeSignInLinkResult::Success {
                    email: email_from_data(resolved.data.as_ref()),
                    user_id: resolved.subject,
                })
            }
            Consumed::Refused(()) => {
                self.emit(IdentityEvent::SigninLinkFailed {
                    reason: SignInLinkFailureReason::OtherBrowser,
                })
                .await;
                Ok(ConsumeSignInLinkResult::OtherBrowser)
            }
            Consumed::Expired => Ok(ConsumeSignInLinkResult::Expired),
            Consumed::Invalid => Ok(ConsumeSignInLinkResult::Invalid),
        }
    }

    /// Mints a one-time numeric code for the account `email` finds, voiding
    /// any outstanding one, and sends it. Answers the same `Ok(())` whether
    /// or not it finds one; a failure to mint or send is reported only
    /// through events.
    ///
    /// # Errors
    ///
    /// `server_error` without [`sign_in_codes`](IdentityServiceBuilder::sign_in_codes);
    /// `rate_limited` when enforcing; a lookup failure; an identity-coded
    /// error from the code store or hook.
    ///
    /// # Cancel safety
    ///
    /// A drop after the code is stored leaves it unsent, with the previous
    /// code already voided.
    pub async fn request_sign_in_code(&self, email: &str) -> Result<(), IdentityError> {
        let otp = self.require_otp("request_sign_in_code")?;
        let normalized = js_trim(email).to_owned();
        self.throttle(
            Flow::SignInCode,
            &normalized,
            "too many sign-in code requests",
            |retry_after, enforced| IdentityEvent::SigninCodeRateLimited {
                email: normalized.clone(),
                retry_after: Some(retry_after),
                enforced,
            },
        )
        .await?;
        let started = (self.monotonic)();
        self.hold_to_floor(started, async {
            let unmailed = IdentityEvent::SigninCodeRequested {
                email: normalized.clone(),
                user_id: None,
            };
            let Some(user) = self.users.find_by_email(&normalized).await? else {
                self.emit(unmailed).await;
                return Ok(());
            };
            let id = user_id(&user);
            self.trap_mint_failure(CredentialMintFlow::SigninCode, async {
                let Some(to) = self.mail_address(&user).await? else {
                    self.emit(unmailed).await;
                    return Ok(());
                };
                let sender = CodeSender {
                    service: self,
                    to: &to,
                    subject: &id,
                };
                otp.request_for_subject(&to, TokenPurpose::SIGN_IN, Some(&id), &sender)
                    .await?;
                self.emit(IdentityEvent::SigninCodeRequested {
                    email: normalized.clone(),
                    user_id: Some(id.clone()),
                })
                .await;
                Ok(())
            })
            .await
        })
        .await
    }

    /// Checks a sign-in code. Throttled under the same window as
    /// [`request_sign_in_code`](Self::request_sign_in_code). Every invalid
    /// result is held to the failed-sign-in floor from account lookup through
    /// failure-event dispatch; a successful claim is not delayed.
    ///
    /// # Errors
    ///
    /// `server_error` without sign-in codes; `rate_limited` when enforcing; a
    /// store failure.
    ///
    /// # Cancel safety
    ///
    /// The code store counts the attempt before comparing, so a dropped
    /// verify counts as a guess.
    pub async fn verify_sign_in_code(
        &self,
        email: &str,
        code: &str,
    ) -> Result<VerifySignInCodeResult, IdentityError> {
        let otp = self.require_otp("verify_sign_in_code")?;
        let email = js_trim(email).to_owned();
        self.throttle(
            Flow::SignInCode,
            &email,
            "too many sign-in code attempts",
            |retry_after, enforced| IdentityEvent::SigninCodeRateLimited {
                email: email.clone(),
                retry_after: Some(retry_after),
                enforced,
            },
        )
        .await?;
        let started = (self.monotonic)();
        let user = self.users.find_by_email(&email).await?;
        let code_address = match &user {
            Some(user) => self.code_address(user).await,
            None => None,
        };
        let subject = user.as_ref().map(user_id);
        let result = otp
            .verify_for_subject(
                code_address.as_deref().unwrap_or(&email),
                TokenPurpose::SIGN_IN,
                subject.as_deref(),
                code,
            )
            .await?;
        let (Some(user), Some(_)) = (user, code_address) else {
            self.hold_to_floor(started, async {
                self.emit(IdentityEvent::SigninCodeFailed {
                    email,
                    reason: SignInCodeFailureReason::UnknownEmail,
                })
                .await;
                Ok(())
            })
            .await?;
            return Ok(VerifySignInCodeResult::Invalid);
        };
        let reason = match result {
            VerifyOtpResult::Success => None,
            VerifyOtpResult::Expired => Some(SignInCodeFailureReason::Expired),
            VerifyOtpResult::Locked => Some(SignInCodeFailureReason::Locked),
            VerifyOtpResult::Invalid => Some(SignInCodeFailureReason::Invalid),
        };
        if let Some(reason) = reason {
            self.hold_to_floor(started, async {
                self.emit(IdentityEvent::SigninCodeFailed { email, reason })
                    .await;
                Ok(())
            })
            .await?;
            return Ok(VerifySignInCodeResult::Invalid);
        }
        if let Err(error) = self.reset_throttle(Flow::SignInCode, &email).await {
            log_persist_failure("sign-in code throttle reset", &error);
        }
        let id = user_id(&user);
        self.emit(IdentityEvent::SigninCodeVerified {
            user_id: id.clone(),
        })
        .await;
        Ok(VerifySignInCodeResult::Success { user_id: id })
    }
}

struct CodeSender<'a, S: IdentityUserStore> {
    service: &'a IdentityService<S>,
    to: &'a str,
    subject: &'a str,
}

#[async_trait]
impl<S: IdentityUserStore> OtpDelivery for CodeSender<'_, S> {
    async fn deliver(
        &self,
        code: &SecretString,
        expires_at: SystemTime,
        code_id: &str,
    ) -> Result<(), IdentityError> {
        let Some(send) = &self.service.delivery.send_sign_in_code else {
            return Ok(());
        };
        let message = CodeDeliveryMessage::new(self.to, code.clone(), self.subject, expires_at);
        let Err(error) = send.deliver(&message).await else {
            return Ok(());
        };
        let invalidate = async {
            match &self.service.otp {
                Some(otp) => otp.invalidate_code(code_id).await,
                None => Ok(()),
            }
        };
        self.service
            .report_failed_delivery(DeliveryHookName::SendSignInCode, &error, invalidate)
            .await;
        Ok(())
    }
}

type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;
type BeforeConsume<'a> = &'a (
        dyn Fn(&str, Option<&Map<String, Value>>) -> BoxFuture<'a, Result<(), IdentityError>>
            + Send
            + Sync
    );

impl<S: IdentityUserStore> IdentityService<S> {
    async fn throttle(
        &self,
        flow: Flow,
        value: &str,
        message: &str,
        event: impl Fn(Duration, bool) -> IdentityEvent + Send + Sync,
    ) -> Result<(), IdentityError> {
        let limiter = match flow {
            Flow::SignIn => &self.limiters.sign_in,
            Flow::PasswordReset => &self.limiters.password_reset,
            Flow::EmailVerification => &self.limiters.email_verification,
            Flow::AccountUnlock => &self.limiters.account_unlock,
            Flow::SignInLink => &self.limiters.sign_in_link,
            Flow::SignInCode => &self.limiters.sign_in_code,
        };
        enforce_rate_limit(
            limiter.as_deref(),
            &flow.key(value),
            message,
            self.enforce,
            Some(RateLimitReport {
                event: &event,
                hook: self.event_hook.as_deref(),
                label: "identity",
            }),
        )
        .await
    }

    async fn reset_throttle(&self, flow: Flow, value: &str) -> Result<(), IdentityError> {
        let limiter = match flow {
            Flow::SignIn => &self.limiters.sign_in,
            Flow::SignInCode => &self.limiters.sign_in_code,
            _ => return Ok(()),
        };
        match limiter {
            Some(limiter) => limiter.reset(&flow.key(value)).await,
            None => Ok(()),
        }
    }

    async fn equalize_timing(&self, password: &str) {
        let _ = self.passwords.hash(password).await;
    }

    async fn hold_to_floor(
        &self,
        started: Instant,
        work: impl Future<Output = Result<(), IdentityError>>,
    ) -> Result<(), IdentityError> {
        let result = work.await;
        let remaining = self
            .failed_sign_in_floor
            .saturating_sub((self.monotonic)().saturating_duration_since(started));
        if !remaining.is_zero() {
            (self.sleep)(remaining).await;
        }
        result
    }

    async fn reject_sign_in(&self, started: Instant) -> Option<S::User> {
        let remaining = self
            .failed_sign_in_floor
            .saturating_sub((self.monotonic)().saturating_duration_since(started));
        if !remaining.is_zero() {
            (self.sleep)(remaining).await;
        }
        None
    }

    async fn report_lock(&self, user_id: &str, identifier: &str) -> Result<bool, IdentityError> {
        let Some(lockout) = &self.lockout else {
            return Ok(false);
        };
        if !lockout.status(user_id).await?.locked {
            return Ok(false);
        }
        self.emit_sign_in_locked(user_id, identifier).await;
        Ok(true)
    }

    async fn emit_sign_in_locked(&self, user_id: &str, identifier: &str) {
        self.emit(IdentityEvent::SignInLocked {
            user_id: user_id.to_owned(),
            identifier: identifier.to_owned(),
            enforced: self.enforce,
        })
        .await;
    }

    async fn admit(&self, attempt: &mut SignInAttempt<'_>) -> Result<bool, IdentityError> {
        let Some(lockout) = attempt.lockout else {
            return Ok(true);
        };
        let reservation = lockout.reserve_attempt(attempt.user_id).await?;
        attempt.reservation = Some(reservation);
        if !reservation.locked || reservation.just_locked {
            return Ok(true);
        }
        if !attempt.lock_reported {
            self.emit_sign_in_locked(attempt.user_id, attempt.identifier)
                .await;
        }
        if !self.enforce {
            return Ok(true);
        }
        lockout.release_attempt(attempt.user_id).await?;
        Ok(false)
    }

    async fn announce_lock(&self, attempt: &SignInAttempt<'_>) {
        if let Some(reservation) = attempt.reservation {
            self.emit_lockout(attempt.user_id, attempt.identifier, reservation)
                .await;
        }
    }

    async fn release_attempt(&self, attempt: &SignInAttempt<'_>) -> Result<(), IdentityError> {
        let Some(lockout) = attempt.lockout else {
            return Ok(());
        };
        let released = match lockout.release_attempt(attempt.user_id).await {
            Ok(released) => released,
            Err(error) => {
                self.announce_lock(attempt).await;
                return Err(error);
            }
        };
        if !released {
            self.announce_lock(attempt).await;
        } else if attempt.reservation.is_some_and(|r| r.just_locked) {
            let status = lockout.status(attempt.user_id).await?;
            if status.locked {
                self.emit_lockout(
                    attempt.user_id,
                    attempt.identifier,
                    LockoutFailureResult::new(status.failures, true, true, status.locked_until),
                )
                .await;
            }
        }
        Ok(())
    }

    async fn emit_lockout(&self, user_id: &str, identifier: &str, result: LockoutFailureResult) {
        if !result.just_locked {
            return;
        }
        self.emit(IdentityEvent::Lockout {
            user_id: user_id.to_owned(),
            identifier: identifier.to_owned(),
            failures: result.failures,
            locked_until: result.locked_until,
            enforced: self.enforce,
        })
        .await;
    }

    async fn authenticate(
        &self,
        user_id: &str,
        password: &str,
        attempt: &mut SignInAttempt<'_>,
    ) -> Result<Outcome, IdentityError> {
        let credential = self.users.get_credential(user_id).await?;
        let legacy_hash = match credential {
            Some(_) => None,
            None => self.legacy_credential(user_id).await?,
        };
        if credential.is_none() && legacy_hash.is_none() {
            self.equalize_timing(password).await;
            return Ok(Outcome::NoPassword);
        }
        if !self.admit(attempt).await? {
            self.equalize_timing(password).await;
            return Ok(Outcome::Refused);
        }
        if let Some(credential) = &credential
            && self.passwords.verify(password, credential).await
        {
            return Ok(
                if self
                    .rehash_credential(user_id, password, credential)
                    .await?
                {
                    Outcome::Authenticated
                } else {
                    Outcome::WrongPassword
                },
            );
        }
        let Some(legacy_hash) = legacy_hash else {
            return Ok(Outcome::WrongPassword);
        };
        let verifier = find_legacy_verifier(&self.legacy_verifiers, &legacy_hash);
        let check = match verifier {
            Some(verifier) => match verifier.verify(password, &legacy_hash).await {
                Ok(true) => LegacyCheck::Verified,
                Ok(false) => LegacyCheck::Rejected,
                Err(_) => LegacyCheck::NotChecked,
            },
            None => LegacyCheck::Rejected,
        };
        let verifier = match (verifier, check) {
            (Some(verifier), LegacyCheck::Verified) => verifier,
            (_, check) => {
                self.equalize_timing(password).await;
                return Ok(match check {
                    LegacyCheck::NotChecked => Outcome::NotChecked,
                    _ => Outcome::WrongPassword,
                });
            }
        };
        Ok(
            if self
                .upgrade_credential(user_id, password, verifier.id(), &legacy_hash)
                .await?
            {
                Outcome::Authenticated
            } else {
                Outcome::WrongPassword
            },
        )
    }

    async fn legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        if self.legacy_verifiers.is_empty() {
            return Ok(None);
        }
        Ok(self
            .users
            .get_legacy_credential(user_id)
            .await?
            .filter(|hash| !hash.is_empty()))
    }

    async fn rehash_credential(
        &self,
        user_id: &str,
        password: &str,
        credential: &PasswordCredential,
    ) -> Result<bool, IdentityError> {
        if !self.passwords.needs_rehash(credential) {
            return Ok(true);
        }
        let rehashed = self.passwords.hash(password).await;
        match self
            .users
            .replace_credential(
                user_id,
                Some(credential),
                rehashed,
                ReplaceCredentialBinding::none(),
            )
            .await
        {
            Ok(true) => Ok(true),
            Ok(false) => self.verify_current_credential(user_id, password).await,
            Err(error) => {
                log_persist_failure("password rehash", &error);
                Ok(true)
            }
        }
    }

    async fn upgrade_credential(
        &self,
        user_id: &str,
        password: &str,
        verifier_id: &str,
        legacy_credential: &str,
    ) -> Result<bool, IdentityError> {
        let upgraded = self.passwords.hash(password).await;
        match self
            .users
            .replace_credential(
                user_id,
                None,
                upgraded,
                ReplaceCredentialBinding::legacy(legacy_credential),
            )
            .await
        {
            Ok(true) => {}
            Ok(false) => return self.verify_current_credential(user_id, password).await,
            Err(error) => {
                log_persist_failure("upgrade-on-login", &error);
                return Ok(true);
            }
        }
        if let Err(error) = self.users.clear_legacy_credential(user_id).await {
            log_persist_failure("upgrade-on-login", &error);
        }
        self.emit(IdentityEvent::PasswordUpgraded {
            user_id: user_id.to_owned(),
            verifier_id: verifier_id.to_owned(),
        })
        .await;
        Ok(true)
    }

    async fn verify_current_credential(
        &self,
        user_id: &str,
        password: &str,
    ) -> Result<bool, IdentityError> {
        Ok(match self.users.get_credential(user_id).await? {
            Some(current) => self.passwords.verify(password, &current).await,
            None => false,
        })
    }

    async fn void_passwordless_credentials(
        &self,
        tokens: &TokenFlowService,
        subject: &str,
        email: Option<String>,
    ) {
        if let Err(error) = tokens.invalidate(TokenPurpose::SIGN_IN, subject).await {
            log_void_failure("sign-in links", &error);
        }
        if let (Some(email), Some(otp)) = (email, &self.otp)
            && let Err(error) = otp.invalidate(&email, TokenPurpose::SIGN_IN).await
        {
            log_void_failure("sign-in code", &error);
        }
    }

    async fn trap_mint_failure(
        &self,
        flow: CredentialMintFlow,
        mint: impl Future<Output = Result<(), IdentityError>>,
    ) -> Result<(), IdentityError> {
        let Err(error) = mint.await else {
            return Ok(());
        };
        if error.code() != IdentityErrorCode::Unexpected {
            return Err(error);
        }
        let message = failure_message(&error);
        tracing::error!(
            error = %message,
            "[@udibo/oauth2] {} request could not mint its credential; nothing was sent",
            flow.as_str()
        );
        self.emit(IdentityEvent::CredentialMintFailed {
            flow,
            error: message,
        })
        .await;
        Ok(())
    }

    async fn issue_and_deliver(
        &self,
        tokens: &TokenFlowService,
        request: LinkRequest,
    ) -> Result<(), IdentityError> {
        let mut data = Map::new();
        data.insert("email".to_owned(), Value::String(request.to.clone()));
        if let Some(binding) = &request.binding {
            data.insert("binding".to_owned(), Value::String(binding.clone()));
        }
        let created = tokens
            .create(
                CreateTokenOptions::new(
                    request.hook.purpose(),
                    request.subject.clone(),
                    request.ttl,
                )
                .with_data(data)
                .invalidating_existing(),
            )
            .await?;
        self.deliver(tokens, &request, created.token, created.expires_at)
            .await?;
        self.emit(request.requested).await;
        Ok(())
    }

    async fn deliver(
        &self,
        tokens: &TokenFlowService,
        request: &LinkRequest,
        token: SecretString,
        expires_at: SystemTime,
    ) -> Result<(), IdentityError> {
        let send = match request.hook {
            LinkHook::PasswordReset => &self.delivery.send_password_reset,
            LinkHook::AccountUnlock => &self.delivery.send_account_unlock,
            LinkHook::EmailVerification => &self.delivery.send_email_verification,
            LinkHook::SignInLink => &self.delivery.send_sign_in_link,
        };
        let Some(send) = send else {
            return Ok(());
        };
        let url = match &self.base_url {
            Some(base) => Some(
                with_binding(
                    request
                        .hook
                        .url(base, token.expose_secret())
                        .map_err(unparsable_url)?,
                    request.binding.as_deref(),
                )
                .map_err(unparsable_url)?,
            ),
            None => None,
        };
        let mut message =
            DeliveryMessage::new(&request.to, token.clone(), &request.subject, expires_at);
        message.url = url;
        message.binding = request.binding.clone();
        let Err(error) = send.deliver(&message).await else {
            return Ok(());
        };
        let invalidate = async {
            tokens
                .consume(request.hook.purpose(), token.expose_secret())
                .await
                .map(|_| ())
        };
        self.report_failed_delivery(request.hook.name(), &error, invalidate)
            .await;
        Ok(())
    }

    async fn report_failed_delivery(
        &self,
        hook: DeliveryHookName,
        error: &IdentityError,
        invalidate: impl Future<Output = Result<(), IdentityError>>,
    ) {
        let message = failure_message(error);
        let invalidated = match invalidate.await {
            Ok(()) => {
                tracing::error!(
                    error = %message,
                    "[@udibo/oauth2] delivery hook {} failed; minted credential invalidated",
                    hook.as_str()
                );
                true
            }
            Err(invalidation) => {
                tracing::error!(
                    error = %message,
                    invalidation = %failure_message(&invalidation),
                    "[@udibo/oauth2] delivery hook {} failed AND the minted credential could not be invalidated; it stays live until it expires",
                    hook.as_str()
                );
                false
            }
        };
        self.emit(IdentityEvent::DeliveryFailed {
            hook,
            invalidated,
            error: message,
        })
        .await;
    }

    #[allow(
        clippy::too_many_arguments,
        reason = "mirrors one private TypeScript helper"
    )]
    async fn consume_token<R>(
        &self,
        tokens: &TokenFlowService,
        purpose: &str,
        token: &str,
        failed: impl Fn(LinkFailureReason) -> IdentityEvent,
        address_bound: bool,
        refuse: impl Fn(&str, Option<&Map<String, Value>>) -> Option<R>,
        before_consume: Option<BeforeConsume<'_>>,
    ) -> Result<Consumed<R>, IdentityError> {
        let status = tokens.inspect(purpose, token).await?;
        let resolved = match status {
            TokenStatus::Expired => {
                self.emit(failed(LinkFailureReason::Expired)).await;
                return Ok(Consumed::Expired);
            }
            TokenStatus::Valid(resolved)
                if !address_bound
                    || self
                        .still_addressed_to(&resolved.subject, resolved.data.as_ref())
                        .await? =>
            {
                resolved
            }
            _ => {
                self.emit(failed(LinkFailureReason::Invalid)).await;
                return Ok(Consumed::Invalid);
            }
        };
        if let Some(refusal) = refuse(&resolved.subject, resolved.data.as_ref()) {
            return Ok(Consumed::Refused(refusal));
        }
        if let Some(before_consume) = before_consume {
            before_consume(&resolved.subject, resolved.data.as_ref()).await?;
        }
        match tokens.consume(purpose, token).await? {
            Some(resolved) => Ok(Consumed::Success(resolved)),
            None => {
                self.emit(failed(LinkFailureReason::Invalid)).await;
                Ok(Consumed::Invalid)
            }
        }
    }

    async fn code_address(&self, user: &S::User) -> Option<String> {
        match self.mail_address(user).await {
            Ok(address) => address,
            Err(error) => {
                log_persist_failure("stored address lookup", &error);
                None
            }
        }
    }

    async fn mail_address(&self, user: &S::User) -> Result<Option<String>, IdentityError> {
        Ok(self
            .users
            .email_of(user)
            .await?
            .filter(|stored| !js_trim(stored).is_empty()))
    }

    async fn still_addressed_to(
        &self,
        subject: &str,
        data: Option<&Map<String, Value>>,
    ) -> Result<bool, IdentityError> {
        let Some(email) = email_from_data(data) else {
            return Ok(true);
        };
        Ok(self
            .users
            .find_by_email(&email)
            .await?
            .is_some_and(|user| user.id() == subject))
    }

    async fn emit(&self, event: IdentityEvent) {
        dispatch_identity_event(self.event_hook.as_deref(), "identity", &event).await;
    }

    // Call this and require_otp before any trap_mint_failure region: inside
    // one, this error would become a silent Ok.
    fn require_tokens(&self, method: &str) -> Result<&TokenFlowService, IdentityError> {
        self.tokens.as_ref().ok_or_else(|| {
            let message = format!("IdentityService::{method}() requires tokens()");
            IdentityError::unexpected(message.clone()).with_message(message)
        })
    }

    fn require_otp(&self, method: &str) -> Result<&EmailOtpService, IdentityError> {
        self.otp.as_ref().ok_or_else(|| {
            let message = format!("IdentityService::{method}() requires sign_in_codes()");
            IdentityError::unexpected(message.clone()).with_message(message)
        })
    }
}

fn log_void_failure(credential: &str, error: &IdentityError) {
    tracing::error!(
        error = %failure_message(error),
        "[@udibo/oauth2] reset_password could not void the outstanding {credential}, usable until expiry"
    );
}

#[cfg(test)]
mod tests;
