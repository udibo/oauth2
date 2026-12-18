//! The identity harness: the shared identity control protocol
//! (`conformance/HARNESS.md`, _Identity harness_) over
//! `udibo-oauth2-identity`.
//!
//! The adapter only renames and serialises: every op calls the public export
//! `conformance/identity-ops.yaml` names, with no defaults, retries or error
//! conversion beyond answering a non-identity error as `unexpected`.
//!
//! Exports each op calls: `IdentityUserStore::get_credential`,
//! `IdentityService::sign_up`, `IdentityService::sign_in`,
//! `IdentityService::reset_sign_in_throttle`,
//! `DefaultAccountLockout::reserve_attempt`,
//! `DefaultAccountLockout::release_attempt`, `DefaultAccountLockout::reset`,
//! `DefaultAccountLockout::status`, `MemoryLockoutStore::increment`,
//! `MemoryLockoutStore::get`, `MemoryLockoutStore::len`,
//! `DefaultRateLimiter::check`, `DefaultRateLimiter::reset`,
//! `MemoryRateLimitStore::increment`, `MemoryRateLimitStore::len`,
//! `MemoryMfaStore::set_pending_totp`, `MemoryMfaStore::activate_totp`,
//! `MfaService::start_enrollment`, `MfaService::confirm_enrollment`,
//! `MfaService::verify`, `MfaService::regenerate_recovery_codes`,
//! `MfaService::disable`, `MfaService::enrollment_status`,
//! `IdentityService::request_password_reset`,
//! `IdentityService::reset_password`,
//! `IdentityService::request_email_verification`,
//! `IdentityService::verify_email`,
//! `IdentityService::request_account_unlock`,
//! `IdentityService::unlock_account`,
//! `IdentityService::request_sign_in_link`,
//! `IdentityService::consume_sign_in_link`,
//! `IdentityService::request_sign_in_code`,
//! `IdentityService::verify_sign_in_code`, and the `external` and
//! `passkeys` ops' exports listed in those modules.

mod external;
mod passkeys;

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::num::{NonZeroU32, NonZeroUsize};
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use axum::Router;
use axum::body::Bytes;
use axum::extract::State as AxumState;
use axum::http::{Method, StatusCode, Uri, header};
use axum::response::{IntoResponse, Response};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use udibo_oauth2::clock::Clock;
use udibo_oauth2_identity::delivery::{
    CodeDeliveryHook, CodeDeliveryMessage, DeliveryHook, DeliveryHooks, DeliveryMessage,
};
use udibo_oauth2_identity::error::{IdentityError, IdentityErrorCode};
use udibo_oauth2_identity::events::{IdentityEvent, IdentityEventHook, MfaMethod};
use udibo_oauth2_identity::lockout::{
    AccountLockout, DefaultAccountLockout, LockoutRecord, LockoutStore, MemoryLockoutStore,
};
use udibo_oauth2_identity::mfa::{
    MemoryMfaStore, MfaEnrollmentConfirmation, MfaEnrollmentStatus, MfaService, MfaStore,
    MfaTotpRecord, MfaVerification, TotpAlgorithm, TotpSettings,
};
use udibo_oauth2_identity::migration::{
    LegacyPasswordVerifier, PasswordNotCheckedError, Pbkdf2Verifier,
};
use udibo_oauth2_identity::otp::{MemoryOtpStore, OtpRecord, OtpStore};
use udibo_oauth2_identity::password::{
    PasswordCredential, PasswordHasher, PasswordIdentityService,
};
use udibo_oauth2_identity::rate_limit::{
    DefaultRateLimiter, MemoryRateLimitStore, ProtectionMode, RateLimitHit, RateLimitStore,
    RateLimiter,
};
use udibo_oauth2_identity::service::{
    ConsumeSignInLinkOptions, ConsumeSignInLinkResult, IdentityRateLimiters, IdentityService,
    IdentityUserStore, ReplaceCredentialBinding, SignInCodes, SignInLinkRequest,
    UnknownIdentifierResolver, UnlockAccountResult, VerifyEmailResult, VerifySignInCodeResult,
};
use udibo_oauth2_identity::token_flow::{
    MemoryTokenFlowStore, TokenFlowRecord, TokenFlowService, TokenFlowStore,
};

const START_MS: i64 = 1_000_000_000_000;

const OPS: &[&str] = &[
    "users.get",
    "users.seed",
    "users.import",
    "sign_up",
    "sign_in",
    "reset_sign_in_throttle",
    "lockout.reserve",
    "lockout.release",
    "lockout.reset",
    "lockout.status",
    "lockout_store.increment",
    "lockout_store.get",
    "lockout_store.size",
    "rate.check",
    "rate.reset",
    "rate_store.increment",
    "rate_store.size",
    "mfa_store.activate",
    "mfa.start_enrollment",
    "mfa.confirm_enrollment",
    "mfa.verify",
    "mfa.regenerate_recovery_codes",
    "mfa.disable",
    "mfa.status",
    "request_password_reset",
    "reset_password",
    "request_email_verification",
    "verify_email",
    "request_account_unlock",
    "unlock_account",
    "request_sign_in_link",
    "consume_sign_in_link",
    "request_sign_in_code",
    "verify_sign_in_code",
    "external.start",
    "external.finish",
    "external.alter_transient",
    "passkeys.start_registration",
    "passkeys.finish_registration",
    "passkeys.start_authentication",
    "passkeys.finish_authentication",
    "passkeys.list",
    "passkeys.rename",
    "passkeys.remove",
];

/// Each op's arguments (`conformance/identity-ops.yaml`, `args`); `info`
/// lists them.
const OP_ARGS: &[(&str, &[&str])] = &[
    ("users.get", &["id"]),
    ("users.seed", &["login", "email"]),
    ("users.import", &["login", "email", "legacy"]),
    ("sign_up", &["login", "email", "password"]),
    ("sign_in", &["identifier", "password"]),
    ("reset_sign_in_throttle", &["identifier"]),
    ("lockout.reserve", &["user"]),
    ("lockout.release", &["user"]),
    ("lockout.reset", &["user"]),
    ("lockout.status", &["user"]),
    ("lockout_store.increment", &["user", "at_ms"]),
    ("lockout_store.get", &["user", "at_ms"]),
    ("lockout_store.size", &[]),
    ("rate.check", &["key"]),
    ("rate.reset", &["key"]),
    ("rate_store.increment", &["key", "window_ms", "at_ms"]),
    ("rate_store.size", &[]),
    ("mfa_store.activate", &["user", "secret", "step"]),
    ("mfa.start_enrollment", &["user", "issuer", "account_name"]),
    ("mfa.confirm_enrollment", &["user", "code"]),
    ("mfa.verify", &["user", "code", "method"]),
    ("mfa.regenerate_recovery_codes", &["user"]),
    ("mfa.disable", &["user"]),
    ("mfa.status", &["user"]),
    ("request_password_reset", &["email"]),
    ("reset_password", &["token", "password"]),
    ("request_email_verification", &["user", "email"]),
    ("verify_email", &["token", "session_user"]),
    ("request_account_unlock", &["user", "email"]),
    ("unlock_account", &["token"]),
    ("request_sign_in_link", &["email", "binding"]),
    (
        "consume_sign_in_link",
        &["token", "nonce", "require_binding"],
    ),
    ("request_sign_in_code", &["email"]),
    ("verify_sign_in_code", &["email", "code"]),
    ("external.start", &["redirect_uri", "scopes", "prompt"]),
    ("external.finish", &["params", "transient"]),
    ("external.alter_transient", &["transient", "set"]),
    (
        "passkeys.start_registration",
        &["user_id", "name", "display_name"],
    ),
    (
        "passkeys.finish_registration",
        &["ceremony_id", "user_id", "response", "name"],
    ),
    ("passkeys.start_authentication", &["user_id"]),
    (
        "passkeys.finish_authentication",
        &["ceremony_id", "response", "user_id"],
    ),
    ("passkeys.list", &["user_id"]),
    ("passkeys.rename", &["user_id", "credential_id", "name"]),
    ("passkeys.remove", &["user_id", "credential_id"]),
];

/// Names a missing or extra argument, so a scenario mistake is a 400, never
/// an answer.
fn arg_problem(op: &str, args: &Value) -> Option<String> {
    let wanted = OP_ARGS
        .iter()
        .find(|(name, _)| *name == op)
        .map_or(&[][..], |(_, args)| *args);
    let empty = Map::new();
    let given = match args {
        Value::Null => &empty,
        Value::Object(fields) => fields,
        _ => return Some(format!("{op}: args must be an object")),
    };
    if let Some(extra) = given.keys().find(|key| !wanted.contains(&key.as_str())) {
        return Some(format!("{op} takes no argument {extra}"));
    }
    wanted
        .iter()
        .find(|key| !given.contains_key(**key))
        .map(|missing| format!("{op} needs argument {missing}"))
}

/// Why a call could not be answered as the library's own outcome.
enum OpError {
    /// The library refused or failed.
    Identity(IdentityError),
    /// The external sign-in flow refused or failed.
    External(udibo_oauth2_identity::external::ExternalAuthError),
    /// The scenario sent arguments the op does not take: HTTP 400.
    BadArgs(String),
    /// The harness met a case it cannot serialise: HTTP 500.
    Harness(String),
}

impl From<IdentityError> for OpError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

/// The store methods the harness wraps (`conformance/identity-ops.yaml`,
/// `fault_points`).
const FAULT_POINTS: &[&str] = &[
    "users.create",
    "users.find_by_identifier",
    "users.find_by_email",
    "users.email_of",
    "users.get_credential",
    "users.set_credential",
    "users.replace_credential",
    "users.reset_credential",
    "users.mark_email_verified",
    "users.get_legacy_credential",
    "users.clear_legacy_credential",
    "lockout_store.get",
    "lockout_store.increment",
    "lockout_store.lock",
    "lockout_store.release",
    "lockout_store.clear",
    "rate_store.increment",
    "rate_store.reset",
    "token_store.save",
    "token_store.get",
    "token_store.mark_consumed",
    "token_store.delete_by_subject",
    "token_store.replace_pending",
    "otp_store.create",
    "otp_store.find_active",
    "otp_store.record_attempt",
    "otp_store.consume",
    "otp_store.invalidate_by_id",
    "otp_store.invalidate",
    "delivery.send",
    "mfa_store.confirm",
    "mfa_store.rotate_recovery",
    "mfa_store.advance",
    "mfa_store.spend_recovery",
    "mfa_store.disable",
    "mfa_store.get",
    "passkey_store.list",
    "passkey_store.find",
    "passkey_store.add",
    "passkey_store.record_use",
    "passkey_store.rename",
    "passkey_store.remove",
    "challenge_store.put",
    "challenge_store.take",
];

/// Refuses a fault at a point the harness does not wrap, a `before` call to
/// an op it does not serve and a `before` clock step it cannot apply, so no
/// armed fault can be a silent no-op.
fn check_faults(faults: &HashMap<String, Fault>) -> Result<(), String> {
    for (point, fault) in faults {
        if !FAULT_POINTS.contains(&point.as_str()) {
            return Err(format!("the harness does not wrap fault point {point}"));
        }
        if let Some(code) = &fault.error
            && !CODES.iter().any(|known| known.as_str() == code)
        {
            return Err(format!(
                "fault {point}: {code} is not an identity error code"
            ));
        }
        for step in &fault.before {
            match (&step.call, step.clock) {
                (Some(op), None) if OPS.contains(&op.as_str()) => {
                    if let Some(problem) = arg_problem(op, &step.args) {
                        return Err(format!("fault {point}: {problem}"));
                    }
                }
                (Some(op), None) => {
                    return Err(format!(
                        "fault {point}: the harness does not serve before op {op}"
                    ));
                }
                (
                    None,
                    Some(ClockBody {
                        set_ms: Some(_),
                        advance_ms: None,
                    }),
                ) => {}
                (
                    None,
                    Some(ClockBody {
                        set_ms: None,
                        advance_ms: Some(ms),
                    }),
                ) if ms > 0 => {}
                (None, Some(_)) => {
                    return Err(format!(
                        "fault {point}: a before clock step needs exactly one of set_ms or a positive advance_ms"
                    ));
                }
                _ => {
                    return Err(format!(
                        "fault {point}: a before step is exactly one of call or clock"
                    ));
                }
            }
        }
    }
    Ok(())
}

const CODES: &[IdentityErrorCode] = &[
    IdentityErrorCode::InvalidCredentials,
    IdentityErrorCode::InvalidToken,
    IdentityErrorCode::RateLimited,
    IdentityErrorCode::WeakPassword,
    IdentityErrorCode::IdentifierTaken,
    IdentityErrorCode::EmailNotVerified,
    IdentityErrorCode::MfaNotEnrolled,
    IdentityErrorCode::MfaAlreadyEnrolled,
    IdentityErrorCode::PasskeyLimitReached,
    IdentityErrorCode::PasskeyNotRegistered,
    IdentityErrorCode::CaptchaFailed,
    IdentityErrorCode::ForbiddenOrigin,
];

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Call {
    op: String,
    #[serde(default)]
    args: Value,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Step {
    call: Option<String>,
    #[serde(default)]
    args: Value,
    clock: Option<ClockBody>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ClockBody {
    set_ms: Option<i64>,
    advance_ms: Option<i64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Fault {
    #[serde(default)]
    #[allow(dead_code, reason = "read by the runner, not the harness")]
    optional: bool,
    #[serde(default)]
    plain: bool,
    error: Option<String>,
    #[serde(default)]
    refuse: bool,
    #[serde(default)]
    after: u64,
    times: Option<u64>,
    #[serde(default)]
    before: Vec<Step>,
}

/// A millisecond count, or `"unbounded"`: the largest value the language allows.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(untagged)]
enum Span {
    Ms(u64),
    Word(Unbounded),
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Unbounded {
    Unbounded,
}

impl Span {
    fn duration(self) -> Duration {
        match self {
            Self::Ms(ms) => Duration::from_millis(ms),
            Self::Word(_) => Duration::MAX,
        }
    }

    fn bounded(self) -> Option<u64> {
        match self {
            Self::Ms(ms) => Some(ms),
            Self::Word(_) => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Limit {
    limit: Option<u64>,
    window_ms: Option<Span>,
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PasswordConfig {
    iterations: u32,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LockoutStoreConfig {
    ttl_ms: Option<Span>,
    max_entries: Option<Span>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LockoutConfig {
    max_attempts: Option<u32>,
    lock_duration_ms: Option<Span>,
    store: Option<LockoutStoreConfig>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RateLimitsConfig {
    default: Option<Limit>,
    sign_in: Option<Limit>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TotpConfig {
    algorithm: Option<String>,
    digits: Option<u32>,
    period_ms: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MfaConfig {
    recovery_code_count: Option<usize>,
    totp: Option<TotpConfig>,
    rate_limit: Option<Limit>,
    #[serde(default)]
    log_only: bool,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
enum ResolverReturns {
    Create,
    None,
    Fail,
    NotChecked,
    Existing,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResolverConfig {
    returns: ResolverReturns,
    password: Option<String>,
    login: Option<String>,
}

/// The `resolver` setting: answers what the scenario picked. A failure is
/// `Ok(None)`, the only failure the resolver contract allows.
struct Resolver {
    config: ResolverConfig,
    users: Arc<Users>,
    passwords: Arc<PasswordIdentityService>,
}

#[async_trait]
impl UnknownIdentifierResolver<HarnessUser> for Resolver {
    async fn resolve(
        &self,
        identifier: &str,
        password: &str,
    ) -> Result<Option<HarnessUser>, PasswordNotCheckedError> {
        match self.config.returns {
            ResolverReturns::Create => {
                if self.config.password.as_deref() != Some(password) {
                    return Ok(None);
                }
                let profile = Profile {
                    login: identifier.to_owned(),
                    email: if identifier.contains('@') {
                        identifier.to_owned()
                    } else {
                        String::new()
                    },
                };
                let credential = self.passwords.hash(password).await;
                Ok(self.users.create(profile, credential).await.ok())
            }
            ResolverReturns::None | ResolverReturns::Fail => Ok(None),
            ResolverReturns::NotChecked => Err(PasswordNotCheckedError::default()),
            ResolverReturns::Existing => Ok(self
                .config
                .login
                .as_deref()
                .and_then(|login| lock(&self.users.records).find(|user| user.login == login))),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    password: Option<PasswordConfig>,
    lockout: Option<LockoutConfig>,
    rate_limit: Option<Limit>,
    rate_limits: Option<RateLimitsConfig>,
    #[serde(default)]
    log_only: bool,
    failed_sign_in_floor_ms: Option<u64>,
    resolver: Option<ResolverConfig>,
    legacy: Option<LegacyConfig>,
    mfa: Option<MfaConfig>,
    mail: Option<MailConfig>,
    external: Option<external::ExternalConfig>,
    passkeys: Option<passkeys::PasskeysConfig>,
    #[serde(default)]
    faults: HashMap<String, Fault>,
}

/// The `legacy` setting: a PBKDF2 legacy verifier, under `id` when given.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyConfig {
    id: Option<String>,
}

/// The `mail` setting: token flows over the fault-wrapped token store, with
/// delivery hooks that write to the outbox; `codes` adds sign-in codes over
/// the fault-wrapped OTP store.
#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MailConfig {
    codes: Option<CodesConfig>,
}

#[derive(Clone, Copy, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct CodesConfig {
    digits: Option<usize>,
    ttl_ms: Option<u64>,
    max_attempts: Option<u32>,
}

#[derive(Default)]
struct Faults {
    armed: HashMap<String, Fault>,
    hits: HashMap<String, u64>,
    fired: HashMap<String, u64>,
    running: HashMap<String, bool>,
}

/// What the call being recorded has caused so far.
#[derive(Default)]
struct Sink {
    events: Option<Vec<Value>>,
    outbox: Option<Vec<Value>>,
    waited: Duration,
    before: Vec<Value>,
}

/// The identity harness: a millisecond clock, the configured state and the
/// armed faults.
struct Harness {
    clock_ms: Arc<Mutex<i64>>,
    state: Mutex<Option<Arc<State>>>,
    faults: Mutex<Faults>,
    sink: Mutex<Sink>,
    /// Set when a call cannot be answered as the library's outcome.
    broken: Mutex<Option<(StatusCode, String)>>,
    /// Requests the external transport refused because no fake upstream
    /// stands in for their host; the runner fails the scenario.
    unmapped: Arc<Mutex<Vec<String>>>,
}

#[derive(Clone, Debug)]
struct MsClock(Arc<Mutex<i64>>);

impl Clock for MsClock {
    fn now(&self) -> SystemTime {
        at(*lock(&self.0))
    }
}

fn at(ms: i64) -> SystemTime {
    let offset = Duration::from_millis(ms.unsigned_abs());
    if ms >= 0 {
        SystemTime::UNIX_EPOCH + offset
    } else {
        SystemTime::UNIX_EPOCH - offset
    }
}

fn epoch_ms(time: SystemTime) -> i64 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_millis()).unwrap_or(i64::MAX),
        Err(before) => i64::try_from(before.duration().as_millis()).map_or(i64::MIN, |ms| -ms),
    }
}

fn duration_ms(duration: Duration) -> u64 {
    u64::try_from(duration.as_millis()).unwrap_or(u64::MAX)
}

type Answer = Pin<Box<dyn Future<Output = Value> + Send>>;

impl Harness {
    fn new() -> Self {
        Self {
            clock_ms: Arc::new(Mutex::new(START_MS)),
            state: Mutex::new(None),
            faults: Mutex::new(Faults::default()),
            sink: Mutex::new(Sink::default()),
            broken: Mutex::new(None),
            unmapped: Arc::default(),
        }
    }

    fn now_ms(&self) -> i64 {
        *lock(&self.clock_ms)
    }

    fn move_clock(&self, body: ClockBody) -> Result<(), &'static str> {
        let mut now = lock(&self.clock_ms);
        match (body.set_ms, body.advance_ms) {
            (Some(ms), None) => *now = ms,
            (None, Some(ms)) if ms > 0 => *now = now.saturating_add(ms),
            _ => return Err("clock needs exactly one of set_ms or a positive advance_ms"),
        }
        Ok(())
    }

    fn set_faults(&self, armed: HashMap<String, Fault>) {
        *lock(&self.faults) = Faults {
            armed,
            ..Faults::default()
        };
    }

    fn fail(&self, status: StatusCode, message: String) {
        lock(&self.broken).get_or_insert((status, message));
    }

    fn emit(&self, event: Value) {
        if let Some(events) = lock(&self.sink).events.as_mut() {
            events.push(event);
        }
    }

    fn deliver(&self, entry: Value) {
        if let Some(outbox) = lock(&self.sink).outbox.as_mut() {
            outbox.push(entry);
        }
    }

    /// Runs one op and answers it with the events, floor wait and `before`
    /// answers it caused.
    fn invoke(self: Arc<Self>, state: Arc<State>, call: Call, record: bool) -> Answer {
        Box::pin(async move {
            let saved = record.then(|| {
                std::mem::replace(
                    &mut *lock(&self.sink),
                    Sink {
                        events: Some(Vec::new()),
                        outbox: Some(Vec::new()),
                        ..Sink::default()
                    },
                )
            });
            let result = run_op(&state, &call.op, call.args).await;
            let mut answer = Map::new();
            match result {
                Ok(value) => {
                    answer.insert("ok".into(), value);
                }
                Err(OpError::Identity(error)) => {
                    answer.insert("error".into(), error_answer(&error));
                }
                Err(OpError::External(error)) => {
                    answer.insert(
                        "error".into(),
                        json!({ "code": error.code().as_str(), "message": error.message() }),
                    );
                }
                Err(OpError::BadArgs(message)) => self.fail(StatusCode::BAD_REQUEST, message),
                Err(OpError::Harness(message)) => {
                    self.fail(StatusCode::INTERNAL_SERVER_ERROR, message);
                }
            }
            if let Some(saved) = saved {
                let mine = std::mem::replace(&mut *lock(&self.sink), saved);
                answer.insert(
                    "events".into(),
                    Value::Array(mine.events.unwrap_or_default()),
                );
                answer.insert(
                    "outbox".into(),
                    Value::Array(mine.outbox.unwrap_or_default()),
                );
                answer.insert("waited_ms".into(), json!(duration_ms(mine.waited)));
                if !mine.before.is_empty() {
                    answer.insert("before_answers".into(), Value::Array(mine.before));
                }
            }
            let unmapped = std::mem::take(&mut *lock(&self.unmapped));
            if !unmapped.is_empty() {
                answer.insert("unmapped".into(), json!(unmapped));
            }
            answer.insert("now_ms".into(), json!(self.now_ms()));
            Value::Object(answer)
        })
    }

    /// Applies the fault armed at `point`, if any: `Ok(true)` refuses the
    /// write. A fault is disarmed while its own `before` calls run, and
    /// `after` and `times` count only outer hits.
    async fn hit(self: Arc<Self>, point: &str) -> Result<bool, IdentityError> {
        let fault = {
            let mut faults = lock(&self.faults);
            let Some(fault) = faults.armed.get(point).cloned() else {
                return Ok(false);
            };
            if faults.running.get(point).copied().unwrap_or(false) {
                return Ok(false);
            }
            let count = faults.hits.entry(point.to_owned()).or_insert(0);
            let n = *count;
            *count += 1;
            let active =
                n >= fault.after && fault.times.is_none_or(|times| n < fault.after + times);
            if !active {
                return Ok(false);
            }
            *faults.fired.entry(point.to_owned()).or_insert(0) += 1;
            if !fault.before.is_empty() {
                faults.running.insert(point.to_owned(), true);
            }
            fault
        };
        if !fault.before.is_empty() {
            let state = lock(&self.state).clone();
            for step in &fault.before {
                if let Some(clock) = step.clock {
                    if let Err(message) = self.move_clock(clock) {
                        self.fail(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            format!("before clock step at {point}: {message}"),
                        );
                    }
                    continue;
                }
                let (Some(op), Some(state)) = (&step.call, &state) else {
                    self.fail(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        format!("before step at {point} has no call or no state"),
                    );
                    continue;
                };
                let call = Call {
                    op: op.clone(),
                    args: step.args.clone(),
                };
                let mut answer = Arc::clone(&self)
                    .invoke(Arc::clone(state), call, true)
                    .await;
                if let Some(fields) = answer.as_object_mut() {
                    fields.insert("op".into(), Value::String(op.clone()));
                }
                lock(&self.sink).before.push(answer);
            }
            lock(&self.faults).running.insert(point.to_owned(), false);
        }
        if fault.plain {
            return Err(IdentityError::unexpected(format!(
                "harness fault at {point}"
            )));
        }
        if let Some(code) = &fault.error {
            return Err(identity_error(code));
        }
        Ok(fault.refuse)
    }

    fn build(self: &Arc<Self>, config: Config) -> Result<State, String> {
        let me = Arc::downgrade(self);
        let clock: Arc<dyn Clock> = Arc::new(MsClock(Arc::clone(&self.clock_ms)));

        let lockout_config = config.lockout.unwrap_or_default();
        let store_config = lockout_config.store.unwrap_or_default();
        let mut locks = MemoryLockoutStore::new().with_clock(Arc::clone(&clock));
        if let Some(ttl) = store_config.ttl_ms {
            locks = locks.with_ttl(ttl.bounded().map(Duration::from_millis));
        }
        if let Some(cap) = store_config.max_entries {
            locks = locks.with_max_entries(
                cap.bounded()
                    .map(|n| NonZeroUsize::new(usize::try_from(n).unwrap_or(usize::MAX)))
                    .unwrap_or(None),
            );
        }
        let locks = Arc::new(locks);
        let mut lockout = DefaultAccountLockout::new(Arc::new(LockStore {
            inner: Arc::clone(&locks),
            harness: me.clone(),
        }))
        .with_clock(Arc::clone(&clock));
        if let Some(max) = lockout_config.max_attempts {
            lockout = lockout.with_max_attempts(
                NonZeroU32::new(max).ok_or("lockout.max_attempts must be positive")?,
            );
        }
        if let Some(duration) = lockout_config.lock_duration_ms {
            lockout = lockout.with_lock_duration(duration.duration());
        }
        let lockout = Arc::new(lockout);

        let rates = Arc::new(MemoryRateLimitStore::new());
        let rate_store: Arc<dyn RateLimitStore> = Arc::new(RateStore {
            inner: Arc::clone(&rates),
            harness: me.clone(),
        });
        let limiter = |limit: Limit| -> Arc<dyn RateLimiter> {
            let mut limiter =
                DefaultRateLimiter::new(Arc::clone(&rate_store)).with_clock(Arc::clone(&clock));
            if let Some(n) = limit.limit {
                limiter = limiter.with_limit(n);
            }
            if let Some(window) = limit.window_ms {
                limiter = limiter.with_window(window.duration());
            }
            Arc::new(limiter)
        };
        let checked = limiter(config.rate_limit.unwrap_or(Limit {
            limit: None,
            window_ms: None,
        }));

        let users = Arc::new(Users {
            records: Mutex::new(UserRecords::default()),
            harness: me.clone(),
        });
        let sleeper = me.clone();
        let mut builder = IdentityService::builder(
            Arc::clone(&users),
            Arc::new(move |duration| {
                if let Some(harness) = sleeper.upgrade() {
                    lock(&harness.sink).waited += duration;
                }
                Box::pin(async {})
            }),
        )
        .clock(Arc::clone(&clock))
        .event_hook(Arc::new(Hook(me.clone())));
        if config.log_only {
            builder = builder.protection_mode(ProtectionMode::LogOnly);
        }
        let passwords = Arc::new(match &config.password {
            Some(password) => PasswordIdentityService::new().with_iterations(
                NonZeroU32::new(password.iterations)
                    .ok_or("password.iterations must be positive")?,
            ),
            None => PasswordIdentityService::new(),
        });
        if config.password.is_some() {
            builder = builder.passwords(Arc::clone(&passwords) as Arc<dyn PasswordHasher>);
        }
        if let Some(resolver) = config.resolver {
            let create = matches!(resolver.returns, ResolverReturns::Create);
            let existing = matches!(resolver.returns, ResolverReturns::Existing);
            if create != resolver.password.is_some() {
                return Err("resolver.password goes with returns: create, and only with it".into());
            }
            if existing != resolver.login.is_some() {
                return Err("resolver.login goes with returns: existing, and only with it".into());
            }
            builder = builder.unknown_identifier_resolver(Arc::new(Resolver {
                config: resolver,
                users: Arc::clone(&users),
                passwords,
            }));
        }
        if let Some(legacy) = config.legacy {
            let mut verifier = Pbkdf2Verifier::new();
            if let Some(id) = legacy.id {
                verifier = verifier.with_id(id);
            }
            builder = builder
                .legacy_verifiers(vec![Arc::new(verifier) as Arc<dyn LegacyPasswordVerifier>]);
        }
        if config.lockout.is_some() {
            builder = builder.lockout(Arc::clone(&lockout) as Arc<dyn AccountLockout>);
        }
        if let Some(limits) = config.rate_limits {
            if let Some(default) = limits.default {
                builder = builder.rate_limiter(limiter(default));
            }
            let mut per_flow = IdentityRateLimiters::default();
            per_flow.sign_in = limits.sign_in.map(limiter);
            builder = builder.rate_limiters(per_flow);
        }
        if let Some(floor) = config.failed_sign_in_floor_ms {
            builder = builder.failed_sign_in_floor(Duration::from_millis(floor));
        }
        if let Some(MailConfig { codes: Some(codes) }) = config.mail {
            let mut settings = SignInCodes::default();
            if let Some(digits) = codes.digits {
                settings.digits =
                    NonZeroUsize::new(digits).ok_or("mail.codes.digits must be positive")?;
            }
            if let Some(ttl) = codes.ttl_ms {
                settings.ttl = Duration::from_millis(ttl);
            }
            if let Some(max) = codes.max_attempts {
                settings.max_attempts =
                    NonZeroU32::new(max).ok_or("mail.codes.max_attempts must be positive")?;
            }
            builder = builder.sign_in_codes(
                Arc::new(OtpFaults {
                    inner: MemoryOtpStore::new(),
                    harness: me.clone(),
                }),
                settings,
            );
        }
        if let Some(mail) = config.mail {
            builder = builder
                .tokens(
                    TokenFlowService::new(Arc::new(TokenFaults {
                        inner: MemoryTokenFlowStore::new(),
                        harness: me.clone(),
                    }))
                    .with_clock(Arc::clone(&clock)),
                )
                .delivery(outbox_hooks(&me, mail.codes.is_some()));
        }
        let service = builder.build().map_err(|error| error.to_string())?;

        let mfa_store = Arc::new(MemoryMfaStore::new());
        let mfa_config = config.mfa.unwrap_or_default();
        let mut mfa = MfaService::new(Arc::new(MfaFaults {
            inner: Arc::clone(&mfa_store),
            harness: me.clone(),
            confirming: Mutex::new(HashSet::new()),
        }))
        .with_clock(Arc::clone(&clock))
        .with_event_hook(Arc::new(Hook(me)));
        if let Some(count) = mfa_config.recovery_code_count {
            mfa = mfa.with_recovery_code_count(
                NonZeroUsize::new(count).ok_or("mfa.recovery_code_count must be positive")?,
            );
        }
        if mfa_config.log_only {
            mfa = mfa.with_protection_mode(ProtectionMode::LogOnly);
        }
        if let Some(totp) = mfa_config.totp {
            let mut settings = TotpSettings::default();
            if let Some(algorithm) = totp.algorithm {
                settings = settings.with_algorithm(match algorithm.as_str() {
                    "SHA-1" => TotpAlgorithm::Sha1,
                    "SHA-256" => TotpAlgorithm::Sha256,
                    "SHA-512" => TotpAlgorithm::Sha512,
                    other => return Err(format!("unknown TOTP algorithm {other}")),
                });
            }
            if let Some(digits) = totp.digits {
                settings = settings.with_digits(
                    NonZeroU32::new(digits).ok_or("mfa.totp.digits must be positive")?,
                );
            }
            if let Some(period) = totp.period_ms {
                if period % 1000 != 0 {
                    return Err("mfa.totp.period_ms must be whole seconds".into());
                }
                settings = settings.with_period_seconds(
                    NonZeroU32::new(u32::try_from(period / 1000).unwrap_or(0))
                        .ok_or("mfa.totp.period_ms must be positive")?,
                );
            }
            mfa = mfa.with_totp(settings);
        }
        if let Some(limit) = mfa_config.rate_limit {
            mfa = mfa.with_rate_limiter(limiter(limit));
        }

        let passkeys = config
            .passkeys
            .map(|passkeys| {
                let limit = passkeys.rate_limit.map(limiter);
                passkeys::build(passkeys, Arc::clone(&clock), &Arc::downgrade(self), limit)
            })
            .transpose()?;
        let external = config
            .external
            .map(|external| external::build(external, clock, Arc::clone(&self.unmapped)))
            .transpose()?;

        Ok(State {
            service,
            users,
            lockout,
            locks,
            limiter: checked,
            rates,
            mfa,
            mfa_store,
            external,
            passkeys,
        })
    }
}

/// One configured harness: services over fault-injecting stores.
struct State {
    service: IdentityService<Users>,
    users: Arc<Users>,
    lockout: Arc<DefaultAccountLockout>,
    locks: Arc<MemoryLockoutStore>,
    limiter: Arc<dyn RateLimiter>,
    rates: Arc<MemoryRateLimitStore>,
    mfa: MfaService,
    mfa_store: Arc<MemoryMfaStore>,
    external: Option<external::ExternalState>,
    passkeys: Option<passkeys::PasskeysState>,
}

fn identity_error(code: &str) -> IdentityError {
    CODES
        .iter()
        .find(|known| known.as_str() == code)
        .map_or_else(
            || IdentityError::unexpected(format!("unknown harness error code {code}")),
            |known| IdentityError::new(*known),
        )
}

/// Serialises an identity error with the library's own status; an
/// unexpected failure is `unexpected`.
fn error_answer(error: &IdentityError) -> Value {
    let code = error.code();
    if code == IdentityErrorCode::Unexpected {
        return json!({ "code": "unexpected" });
    }
    let mut out = json!({ "code": code.as_str(), "status": error.status() });
    if let Some(retry_after) = error.retry_after()
        && let Some(fields) = out.as_object_mut()
    {
        fields.insert("retry_after_ms".into(), json!(duration_ms(retry_after)));
    }
    out
}

fn snake(key: &str) -> String {
    let mut out = String::with_capacity(key.len() + 4);
    for char in key.chars() {
        if char.is_ascii_uppercase() {
            out.push('_');
            out.push(char.to_ascii_lowercase());
        } else {
            out.push(char);
        }
    }
    out
}

/// Serialises an event with canonical field names: camelCase to
/// snake_case, epoch times as `*_ms`.
fn event_json(event: &IdentityEvent) -> Option<Value> {
    let Ok(Value::Object(fields)) = serde_json::to_value(event) else {
        return None;
    };
    Some(Value::Object(
        fields
            .into_iter()
            .filter(|(_, value)| !value.is_null())
            .map(|(key, value)| {
                let key = if key == "lockedUntil" {
                    "locked_until_ms".to_owned()
                } else {
                    snake(&key)
                };
                (key, value)
            })
            .collect(),
    ))
}

struct Hook(Weak<Harness>);

#[async_trait]
impl IdentityEventHook for Hook {
    async fn on_event(&self, event: &IdentityEvent) -> Result<(), IdentityError> {
        if let Some(harness) = self.0.upgrade() {
            match event_json(event) {
                Some(json) => harness.emit(json),
                None => harness.fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("cannot serialise event {}", event.kind()),
                ),
            }
        }
        Ok(())
    }
}

async fn enter(harness: &Weak<Harness>, point: &str) -> Result<bool, IdentityError> {
    match harness.upgrade() {
        Some(harness) => harness.hit(point).await,
        None => Ok(false),
    }
}

#[derive(Clone, Debug)]
struct HarnessUser {
    id: String,
    login: String,
    email: String,
}

impl udibo_oauth2::models::User for HarnessUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }
}

struct Profile {
    login: String,
    email: String,
}

struct UserRecord {
    user: HarnessUser,
    credential: Option<PasswordCredential>,
    legacy: Option<String>,
    verified: bool,
}

#[derive(Default)]
struct UserRecords {
    next: u64,
    by_id: HashMap<String, UserRecord>,
    sessions: HashMap<String, String>,
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "sessions start only in the user-store contract")
    )]
    next_session: u64,
    fail_reset: Option<String>,
}

impl UserRecords {
    fn find(&self, matches: impl Fn(&HarnessUser) -> bool) -> Option<HarnessUser> {
        self.by_id
            .values()
            .find(|record| matches(&record.user))
            .map(|record| record.user.clone())
    }
}

/// True when a new login or email would reach `user` as a sign-in identifier.
fn clashes(user: &HarnessUser, login: &str, email: &str) -> bool {
    user.login == login
        || [login, email]
            .iter()
            .any(|value| !value.is_empty() && (*value == user.login || *value == user.email))
}

/// The harness's in-memory user store. Every method passes through its
/// `users.<method>` fault point first.
struct Users {
    records: Mutex<UserRecords>,
    harness: Weak<Harness>,
}

impl Users {
    /// Adds a user with no password credential, around the fault points.
    fn seed(&self, login: String, email: String, legacy: Option<String>) -> Option<String> {
        let mut records = lock(&self.records);
        if records.find(|user| clashes(user, &login, &email)).is_some() {
            return None;
        }
        records.next += 1;
        let user = HarnessUser {
            id: format!("user-{}", records.next),
            login,
            email,
        };
        let id = user.id.clone();
        records.by_id.insert(
            id.clone(),
            UserRecord {
                user,
                credential: None,
                legacy,
                verified: false,
            },
        );
        Some(id)
    }

    /// Reads a user's stored state around the fault points, so inspecting
    /// state never trips or uses up a fault armed for the scenario.
    fn peek(&self, id: &str) -> (Option<PasswordCredential>, bool, bool) {
        lock(&self.records)
            .by_id
            .get(id)
            .map_or((None, false, false), |record| {
                (
                    record.credential.clone(),
                    record.legacy.is_some(),
                    record.verified,
                )
            })
    }
}

#[async_trait]
impl IdentityUserStore for Users {
    type User = HarnessUser;
    type Profile = Profile;

    async fn create(
        &self,
        profile: Profile,
        credential: PasswordCredential,
    ) -> Result<HarnessUser, IdentityError> {
        enter(&self.harness, "users.create").await?;
        let mut records = lock(&self.records);
        let taken = records.find(|user| clashes(user, &profile.login, &profile.email));
        if taken.is_some() {
            return Err(IdentityError::new(IdentityErrorCode::IdentifierTaken));
        }
        records.next += 1;
        let user = HarnessUser {
            id: format!("user-{}", records.next),
            login: profile.login,
            email: profile.email,
        };
        records.by_id.insert(
            user.id.clone(),
            UserRecord {
                user: user.clone(),
                credential: Some(credential),
                legacy: None,
                verified: false,
            },
        );
        Ok(user)
    }

    async fn find_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<HarnessUser>, IdentityError> {
        enter(&self.harness, "users.find_by_identifier").await?;
        Ok(lock(&self.records).find(|user| {
            user.login == identifier || (!user.email.is_empty() && user.email == identifier)
        }))
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<HarnessUser>, IdentityError> {
        enter(&self.harness, "users.find_by_email").await?;
        Ok(lock(&self.records).find(|user| !user.email.is_empty() && user.email == email))
    }

    async fn email_of(&self, user: &HarnessUser) -> Result<Option<String>, IdentityError> {
        enter(&self.harness, "users.email_of").await?;
        Ok(lock(&self.records)
            .by_id
            .get(&user.id)
            .map(|record| record.user.email.clone())
            .filter(|email| !email.is_empty()))
    }

    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError> {
        enter(&self.harness, "users.get_credential").await?;
        Ok(lock(&self.records)
            .by_id
            .get(user_id)
            .and_then(|record| record.credential.clone()))
    }

    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        enter(&self.harness, "users.set_credential").await?;
        if let Some(record) = lock(&self.records).by_id.get_mut(user_id) {
            record.credential = Some(credential);
        }
        Ok(())
    }

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        enter(&self.harness, "users.reset_credential").await?;
        let mut records = lock(&self.records);
        if !records.by_id.contains_key(user_id) {
            return Ok(0);
        }
        if let Some(step) = records.fail_reset.take() {
            return Err(IdentityError::unexpected(format!(
                "injected {step} failure"
            )));
        }
        let before = records.sessions.len();
        records.sessions.retain(|_, owner| owner != user_id);
        let revoked = before - records.sessions.len();
        if let Some(record) = records.by_id.get_mut(user_id) {
            record.credential = Some(credential);
            record.legacy = None;
        }
        Ok(u64::try_from(revoked).unwrap_or(u64::MAX))
    }

    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "users.replace_credential").await?;
        let mut records = lock(&self.records);
        let Some(record) = records.by_id.get_mut(user_id) else {
            return Ok(false);
        };
        if record.credential.as_ref() != expected {
            return Ok(false);
        }
        if let Some(imported) = binding.legacy_credential {
            if record.legacy.as_deref() != Some(imported.as_str()) {
                return Ok(false);
            }
            record.legacy = None;
        }
        record.credential = Some(credential);
        Ok(true)
    }

    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError> {
        enter(&self.harness, "users.mark_email_verified").await?;
        if let Some(record) = lock(&self.records).by_id.get_mut(user_id)
            && email.is_none_or(|email| email == record.user.email)
        {
            record.verified = true;
        }
        Ok(())
    }

    async fn get_legacy_credential(&self, user_id: &str) -> Result<Option<String>, IdentityError> {
        enter(&self.harness, "users.get_legacy_credential").await?;
        Ok(lock(&self.records)
            .by_id
            .get(user_id)
            .and_then(|record| record.legacy.clone()))
    }

    async fn clear_legacy_credential(&self, user_id: &str) -> Result<(), IdentityError> {
        enter(&self.harness, "users.clear_legacy_credential").await?;
        if let Some(record) = lock(&self.records).by_id.get_mut(user_id) {
            record.legacy = None;
        }
        Ok(())
    }
}

/// Passes each lockout store method through its fault point.
struct LockStore {
    inner: Arc<MemoryLockoutStore>,
    harness: Weak<Harness>,
}

#[async_trait]
impl LockoutStore for LockStore {
    async fn get(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<Option<LockoutRecord>, IdentityError> {
        enter(&self.harness, "lockout_store.get").await?;
        self.inner.get(user_id, now).await
    }

    async fn increment(
        &self,
        user_id: &str,
        now: SystemTime,
    ) -> Result<LockoutRecord, IdentityError> {
        enter(&self.harness, "lockout_store.increment").await?;
        self.inner.increment(user_id, now).await
    }

    async fn set(&self, user_id: &str, record: LockoutRecord) -> Result<(), IdentityError> {
        self.inner.set(user_id, record).await
    }

    async fn lock(
        &self,
        user_id: &str,
        failures: u32,
        locked_until: SystemTime,
        now: SystemTime,
    ) -> Result<Option<SystemTime>, IdentityError> {
        if enter(&self.harness, "lockout_store.lock").await? {
            return Ok(None);
        }
        self.inner.lock(user_id, failures, locked_until, now).await
    }

    async fn release(
        &self,
        user_id: &str,
        max_attempts: u32,
        now: SystemTime,
    ) -> Result<(), IdentityError> {
        enter(&self.harness, "lockout_store.release").await?;
        self.inner.release(user_id, max_attempts, now).await
    }

    async fn clear(&self, user_id: &str) -> Result<(), IdentityError> {
        enter(&self.harness, "lockout_store.clear").await?;
        self.inner.clear(user_id).await
    }
}

/// Passes each rate-limit store method through its fault point.
struct RateStore {
    inner: Arc<MemoryRateLimitStore>,
    harness: Weak<Harness>,
}

#[async_trait]
impl RateLimitStore for RateStore {
    async fn increment(
        &self,
        key: &str,
        window: Duration,
        now: SystemTime,
    ) -> Result<RateLimitHit, IdentityError> {
        enter(&self.harness, "rate_store.increment").await?;
        self.inner.increment(key, window, now).await
    }

    async fn reset(&self, key: &str) -> Result<(), IdentityError> {
        enter(&self.harness, "rate_store.reset").await?;
        self.inner.reset(key).await
    }
}

/// Passes each token store method through its fault point.
struct TokenFaults {
    inner: MemoryTokenFlowStore,
    harness: Weak<Harness>,
}

#[async_trait]
impl TokenFlowStore for TokenFaults {
    async fn save(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        enter(&self.harness, "token_store.save").await?;
        self.inner.save(record).await
    }

    async fn get(&self, token_hash: &str) -> Result<Option<TokenFlowRecord>, IdentityError> {
        enter(&self.harness, "token_store.get").await?;
        self.inner.get(token_hash).await
    }

    async fn mark_consumed(
        &self,
        token_hash: &str,
        consumed_at: SystemTime,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "token_store.mark_consumed").await?;
        self.inner.mark_consumed(token_hash, consumed_at).await
    }

    async fn delete_by_subject(&self, purpose: &str, subject: &str) -> Result<(), IdentityError> {
        enter(&self.harness, "token_store.delete_by_subject").await?;
        self.inner.delete_by_subject(purpose, subject).await
    }

    async fn replace_pending(&self, record: TokenFlowRecord) -> Result<(), IdentityError> {
        enter(&self.harness, "token_store.replace_pending").await?;
        self.inner.replace_pending(record).await
    }
}

/// A link delivery hook that writes what it receives to the outbox, after
/// the `delivery.send` fault point.
struct LinkOutbox {
    kind: &'static str,
    harness: Weak<Harness>,
}

#[async_trait]
impl DeliveryHook for LinkOutbox {
    async fn deliver(&self, message: &DeliveryMessage) -> Result<(), IdentityError> {
        enter(&self.harness, "delivery.send").await?;
        let mut entry = json!({
            "kind": self.kind,
            "to": message.to,
            "user_id": message.subject,
            "token": message.token.expose_secret(),
            "expires_at_ms": epoch_ms(message.expires_at),
        });
        if self.kind == "sign_in_link"
            && let Some(fields) = entry.as_object_mut()
        {
            fields.insert("binding".into(), json!(message.binding));
        }
        if let Some(harness) = self.harness.upgrade() {
            harness.deliver(entry);
        }
        Ok(())
    }
}

/// The code delivery hook: writes each code to the outbox, after the
/// `delivery.send` fault point.
struct CodeOutbox(Weak<Harness>);

#[async_trait]
impl CodeDeliveryHook for CodeOutbox {
    async fn deliver(&self, message: &CodeDeliveryMessage) -> Result<(), IdentityError> {
        enter(&self.0, "delivery.send").await?;
        if let Some(harness) = self.0.upgrade() {
            harness.deliver(json!({
                "kind": "sign_in_code",
                "to": message.to,
                "user_id": message.subject,
                "code": message.code.expose_secret(),
                "expires_at_ms": epoch_ms(message.expires_at),
            }));
        }
        Ok(())
    }
}

/// Passes each OTP store method through its fault point.
struct OtpFaults {
    inner: MemoryOtpStore,
    harness: Weak<Harness>,
}

#[async_trait]
impl OtpStore for OtpFaults {
    async fn create(&self, record: OtpRecord) -> Result<(), IdentityError> {
        enter(&self.harness, "otp_store.create").await?;
        self.inner.create(record).await
    }

    async fn find_active(
        &self,
        email: &str,
        purpose: &str,
    ) -> Result<Option<OtpRecord>, IdentityError> {
        enter(&self.harness, "otp_store.find_active").await?;
        self.inner.find_active(email, purpose).await
    }

    async fn record_attempt(&self, id: &str) -> Result<u32, IdentityError> {
        enter(&self.harness, "otp_store.record_attempt").await?;
        self.inner.record_attempt(id).await
    }

    async fn consume(
        &self,
        id: &str,
        subject: Option<&str>,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "otp_store.consume").await?;
        self.inner.consume(id, subject).await
    }

    async fn invalidate_by_id(&self, id: &str) -> Result<(), IdentityError> {
        enter(&self.harness, "otp_store.invalidate_by_id").await?;
        self.inner.invalidate_by_id(id).await
    }

    async fn invalidate(&self, email: &str, purpose: &str) -> Result<(), IdentityError> {
        enter(&self.harness, "otp_store.invalidate").await?;
        self.inner.invalidate(email, purpose).await
    }
}

fn outbox_hooks(harness: &Weak<Harness>, codes: bool) -> DeliveryHooks {
    let link = |kind| -> Option<Arc<dyn DeliveryHook>> {
        Some(Arc::new(LinkOutbox {
            kind,
            harness: harness.clone(),
        }))
    };
    let mut hooks = DeliveryHooks::default();
    hooks.send_password_reset = link("password_reset");
    hooks.send_email_verification = link("email_verification");
    hooks.send_account_unlock = link("account_unlock");
    hooks.send_sign_in_link = link("sign_in_link");
    if codes {
        hooks.send_sign_in_code = Some(Arc::new(CodeOutbox(harness.clone())));
    }
    hooks
}

/// Maps the MFA store's writes onto the semantic fault points: confirm (the
/// write that activates an enrollment), rotate_recovery, advance,
/// spend_recovery, disable (clearing the recovery codes) and get.
struct MfaFaults {
    inner: Arc<MemoryMfaStore>,
    harness: Weak<Harness>,
    confirming: Mutex<HashSet<String>>,
}

#[async_trait]
impl MfaStore for MfaFaults {
    async fn get_totp(&self, user_id: &str) -> Result<Option<MfaTotpRecord>, IdentityError> {
        enter(&self.harness, "mfa_store.get").await?;
        self.inner.get_totp(user_id).await
    }

    async fn set_pending_totp(&self, user_id: &str, secret: &str) -> Result<(), IdentityError> {
        self.inner.set_pending_totp(user_id, secret).await
    }

    async fn activate_totp(
        &self,
        user_id: &str,
        secret: &str,
        last_step: u64,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "mfa_store.confirm").await?;
        let activated = self.inner.activate_totp(user_id, secret, last_step).await?;
        let mut confirming = lock(&self.confirming);
        if activated {
            confirming.insert(user_id.to_owned());
        } else {
            confirming.remove(user_id);
        }
        Ok(activated)
    }

    async fn clear_totp(&self, user_id: &str) -> Result<(), IdentityError> {
        self.inner.clear_totp(user_id).await
    }

    async fn advance_last_step(&self, user_id: &str, step: u64) -> Result<bool, IdentityError> {
        enter(&self.harness, "mfa_store.advance").await?;
        self.inner.advance_last_step(user_id, step).await
    }

    async fn get_recovery_hashes(&self, user_id: &str) -> Result<Vec<String>, IdentityError> {
        self.inner.get_recovery_hashes(user_id).await
    }

    async fn set_recovery_hashes(
        &self,
        user_id: &str,
        hashes: &[String],
    ) -> Result<(), IdentityError> {
        let confirming = lock(&self.confirming).remove(user_id);
        if hashes.is_empty() {
            enter(&self.harness, "mfa_store.disable").await?;
        } else if !confirming {
            enter(&self.harness, "mfa_store.rotate_recovery").await?;
        }
        self.inner.set_recovery_hashes(user_id, hashes).await
    }

    async fn consume_recovery_hash(
        &self,
        user_id: &str,
        hash: &str,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "mfa_store.spend_recovery").await?;
        self.inner.consume_recovery_hash(user_id, hash).await
    }
}

fn args<T: DeserializeOwned>(raw: Value) -> Result<T, OpError> {
    let raw = if raw.is_null() { json!({}) } else { raw };
    serde_json::from_value(raw).map_err(|error| OpError::BadArgs(error.to_string()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UserArg {
    user: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoArgs {}

fn wire<T: serde::Serialize>(value: &T) -> Value {
    serde_json::to_value(value).unwrap_or(Value::Null)
}

fn record_json(record: LockoutRecord) -> Value {
    json!({ "failures": record.failures, "locked_until_ms": record.locked_until.map(epoch_ms) })
}

fn codes_json(codes: &[udibo_oauth2::secret::SecretString]) -> Value {
    Value::Array(
        codes
            .iter()
            .map(|code| Value::String(code.expose_secret().to_owned()))
            .collect(),
    )
}

async fn run_op(state: &State, op: &str, raw: Value) -> Result<Value, OpError> {
    if let Some(result) = external::run(state.external.as_ref(), op, raw.clone()).await {
        return result;
    }
    if let Some(result) = passkeys::run(state.passkeys.as_ref(), op, raw.clone()).await {
        return result;
    }
    match op {
        "users.get" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                id: String,
            }
            let a: A = args(raw)?;
            let (credential, legacy, verified) = state.users.peek(&a.id);
            Ok(json!({
                "has_credential": credential.is_some(),
                "credential_params": credential.and_then(|c| c.params).map(|p| json!({
                    "algorithm": p.algorithm,
                    "iterations": p.iterations,
                })),
                "legacy": legacy,
                "verified": verified,
            }))
        }
        "users.seed" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                login: String,
                email: String,
            }
            let a: A = args(raw)?;
            let id = state.users.seed(a.login, a.email, None).ok_or_else(|| {
                OpError::BadArgs("users.seed: the login or email is taken".into())
            })?;
            Ok(json!({ "user_id": id }))
        }
        "users.import" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                login: String,
                email: String,
                legacy: String,
            }
            let a: A = args(raw)?;
            let id = state
                .users
                .seed(a.login, a.email, Some(a.legacy))
                .ok_or_else(|| {
                    OpError::BadArgs("users.import: the login or email is taken".into())
                })?;
            Ok(json!({ "user_id": id }))
        }
        "sign_up" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                login: String,
                #[serde(default)]
                email: String,
                password: String,
            }
            let a: A = args(raw)?;
            let user = state
                .service
                .sign_up(
                    &a.password,
                    Profile {
                        login: a.login,
                        email: a.email,
                    },
                )
                .await?;
            Ok(json!({ "user_id": user.id }))
        }
        "sign_in" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                identifier: String,
                password: String,
            }
            let a: A = args(raw)?;
            let user = state.service.sign_in(&a.identifier, &a.password).await?;
            Ok(json!({ "user_id": user.map(|user| user.id) }))
        }
        "reset_sign_in_throttle" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                identifier: String,
            }
            let a: A = args(raw)?;
            state.service.reset_sign_in_throttle(&a.identifier).await?;
            Ok(json!({}))
        }
        "lockout.reserve" => {
            let a: UserArg = args(raw)?;
            let s = state.lockout.reserve_attempt(&a.user).await?;
            Ok(json!({
                "failures": s.failures,
                "locked": s.locked,
                "just_locked": s.just_locked,
                "locked_until_ms": s.locked_until.map(epoch_ms),
            }))
        }
        "lockout.release" => {
            let a: UserArg = args(raw)?;
            state.lockout.release_attempt(&a.user).await?;
            Ok(json!({}))
        }
        "lockout.reset" => {
            let a: UserArg = args(raw)?;
            state.lockout.reset(&a.user).await?;
            Ok(json!({}))
        }
        "lockout.status" => {
            let a: UserArg = args(raw)?;
            let s = state.lockout.status(&a.user).await?;
            Ok(json!({
                "failures": s.failures,
                "locked": s.locked,
                "locked_until_ms": s.locked_until.map(epoch_ms),
            }))
        }
        "lockout_store.increment" | "lockout_store.get" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user: String,
                at_ms: i64,
            }
            let a: A = args(raw)?;
            if op == "lockout_store.get" {
                let record = state.locks.get(&a.user, at(a.at_ms)).await?;
                return Ok(record.map_or(Value::Null, record_json));
            }
            Ok(record_json(
                state.locks.increment(&a.user, at(a.at_ms)).await?,
            ))
        }
        "lockout_store.size" => {
            let _: NoArgs = args(raw)?;
            Ok(json!({ "size": state.locks.len() }))
        }
        "rate.check" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                key: String,
            }
            let a: A = args(raw)?;
            let r = state.limiter.check(&a.key).await?;
            Ok(json!({
                "allowed": r.allowed,
                "remaining": r.remaining,
                "reset_at_ms": epoch_ms(r.reset_at),
                "retry_after_ms": duration_ms(r.retry_after),
            }))
        }
        "rate.reset" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                key: String,
            }
            let a: A = args(raw)?;
            state.limiter.reset(&a.key).await?;
            Ok(json!({}))
        }
        "rate_store.increment" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                key: String,
                window_ms: u64,
                at_ms: i64,
            }
            let a: A = args(raw)?;
            let hit = state
                .rates
                .increment(&a.key, Duration::from_millis(a.window_ms), at(a.at_ms))
                .await?;
            Ok(json!({ "count": hit.count, "reset_at_ms": epoch_ms(hit.reset_at) }))
        }
        "rate_store.size" => {
            let _: NoArgs = args(raw)?;
            Ok(json!({ "size": state.rates.len() }))
        }
        "mfa_store.activate" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user: String,
                secret: String,
                step: u64,
            }
            let a: A = args(raw)?;
            state.mfa_store.set_pending_totp(&a.user, &a.secret).await?;
            let activated = state
                .mfa_store
                .activate_totp(&a.user, &a.secret, a.step)
                .await?;
            Ok(json!({ "activated": activated }))
        }
        "mfa.start_enrollment" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user: String,
                issuer: String,
                account_name: String,
            }
            let a: A = args(raw)?;
            let start = state
                .mfa
                .start_enrollment(&a.user, &a.issuer, &a.account_name)
                .await?;
            Ok(json!({
                "secret": start.base32.expose_secret(),
                "provisioning_uri": start.otpauth_uri.expose_secret(),
            }))
        }
        "mfa.confirm_enrollment" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user: String,
                code: String,
            }
            let a: A = args(raw)?;
            Ok(
                match state.mfa.confirm_enrollment(&a.user, &a.code).await? {
                    MfaEnrollmentConfirmation::Confirmed { recovery_codes } => {
                        json!({ "confirmed": true, "recovery_codes": codes_json(&recovery_codes) })
                    }
                    MfaEnrollmentConfirmation::NotConfirmed => {
                        json!({ "confirmed": false, "recovery_codes": [] })
                    }
                    _ => return Err(OpError::Harness("unknown confirmation outcome".into())),
                },
            )
        }
        "mfa.verify" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user: String,
                code: String,
                method: Option<String>,
            }
            let a: A = args(raw)?;
            let method = match a.method.as_deref() {
                None => None,
                Some("totp") => Some(MfaMethod::Totp),
                Some("recovery") => Some(MfaMethod::Recovery),
                Some(other) => {
                    return Err(OpError::BadArgs(format!("unknown method {other}")));
                }
            };
            Ok(match state.mfa.verify(&a.user, &a.code, method).await? {
                MfaVerification::Failed(reason) => json!({
                    "valid": false, "reason": wire(&reason), "method": null, "remaining_recovery_codes": null,
                }),
                MfaVerification::Totp => json!({
                    "valid": true, "reason": null, "method": "totp", "remaining_recovery_codes": null,
                }),
                MfaVerification::Recovery {
                    remaining_recovery_codes,
                } => json!({
                    "valid": true, "reason": null, "method": "recovery",
                    "remaining_recovery_codes": remaining_recovery_codes,
                }),
                _ => return Err(OpError::Harness("unknown verification outcome".into())),
            })
        }
        "mfa.regenerate_recovery_codes" => {
            let a: UserArg = args(raw)?;
            let codes = state.mfa.regenerate_recovery_codes(&a.user).await?;
            Ok(json!({ "recovery_codes": codes_json(&codes) }))
        }
        "mfa.disable" => {
            let a: UserArg = args(raw)?;
            state.mfa.disable(&a.user).await?;
            Ok(json!({}))
        }
        "mfa.status" => {
            let a: UserArg = args(raw)?;
            let status = match state.mfa.enrollment_status(&a.user).await? {
                MfaEnrollmentStatus::Active => "active",
                MfaEnrollmentStatus::Pending => "pending",
                MfaEnrollmentStatus::None => "none",
                _ => return Err(OpError::Harness("unknown enrollment status".into())),
            };
            Ok(json!({ "status": status }))
        }
        "request_password_reset" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                email: String,
            }
            let a: A = args(raw)?;
            state.service.request_password_reset(&a.email).await?;
            Ok(json!({}))
        }
        "reset_password" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                token: String,
                password: String,
            }
            let a: A = args(raw)?;
            let user = state.service.reset_password(&a.token, &a.password).await?;
            Ok(json!({ "user_id": user }))
        }
        "request_email_verification" | "request_account_unlock" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user: String,
                email: String,
            }
            let a: A = args(raw)?;
            if op == "request_email_verification" {
                state
                    .service
                    .request_email_verification(&a.user, &a.email)
                    .await?;
            } else {
                state
                    .service
                    .request_account_unlock(&a.user, &a.email)
                    .await?;
            }
            Ok(json!({}))
        }
        "verify_email" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                token: String,
                session_user: Option<String>,
            }
            let a: A = args(raw)?;
            Ok(
                match state
                    .service
                    .verify_email(&a.token, a.session_user.as_deref())
                    .await?
                {
                    VerifyEmailResult::Success { user_id, email } => {
                        json!({ "status": "success", "user_id": user_id, "email": email })
                    }
                    VerifyEmailResult::Expired => json!({ "status": "expired" }),
                    VerifyEmailResult::Invalid => json!({ "status": "invalid" }),
                    VerifyEmailResult::SignInRequired => json!({ "status": "sign-in-required" }),
                    VerifyEmailResult::WrongAccount => json!({ "status": "wrong-account" }),
                    _ => return Err(OpError::Harness("unknown verification result".into())),
                },
            )
        }
        "unlock_account" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                token: String,
            }
            let a: A = args(raw)?;
            Ok(match state.service.unlock_account(&a.token).await? {
                UnlockAccountResult::Success { user_id } => {
                    json!({ "status": "success", "user_id": user_id })
                }
                UnlockAccountResult::Expired => json!({ "status": "expired" }),
                UnlockAccountResult::Invalid => json!({ "status": "invalid" }),
                _ => return Err(OpError::Harness("unknown unlock result".into())),
            })
        }
        "request_sign_in_link" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                email: String,
                binding: Option<String>,
            }
            let a: A = args(raw)?;
            let mut request = SignInLinkRequest::new();
            if let Some(binding) = a.binding {
                request = request.with_binding(binding);
            }
            state
                .service
                .request_sign_in_link(&a.email, request)
                .await?;
            Ok(json!({}))
        }
        "consume_sign_in_link" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                token: String,
                nonce: Option<String>,
                require_binding: bool,
            }
            let a: A = args(raw)?;
            let mut options = ConsumeSignInLinkOptions::new().with_nonce(a.nonce.as_deref());
            if a.require_binding {
                options = options.requiring_binding();
            }
            Ok(
                match state
                    .service
                    .consume_sign_in_link(&a.token, options)
                    .await?
                {
                    ConsumeSignInLinkResult::Success { user_id, email } => {
                        json!({ "status": "success", "user_id": user_id, "email": email })
                    }
                    ConsumeSignInLinkResult::Expired => json!({ "status": "expired" }),
                    ConsumeSignInLinkResult::Invalid => json!({ "status": "invalid" }),
                    ConsumeSignInLinkResult::OtherBrowser => json!({ "status": "other-browser" }),
                    _ => return Err(OpError::Harness("unknown sign-in link result".into())),
                },
            )
        }
        "request_sign_in_code" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                email: String,
            }
            let a: A = args(raw)?;
            state.service.request_sign_in_code(&a.email).await?;
            Ok(json!({}))
        }
        "verify_sign_in_code" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                email: String,
                code: String,
            }
            let a: A = args(raw)?;
            Ok(
                match state.service.verify_sign_in_code(&a.email, &a.code).await? {
                    VerifySignInCodeResult::Success { user_id } => {
                        json!({ "status": "success", "user_id": user_id })
                    }
                    VerifySignInCodeResult::Invalid => json!({ "status": "invalid" }),
                    _ => return Err(OpError::Harness("unknown sign-in code result".into())),
                },
            )
        }
        other => Err(OpError::BadArgs(format!("unknown op {other}"))),
    }
}

fn reply(status: StatusCode, body: Option<Value>) -> Response {
    match body {
        Some(body) => (
            status,
            [(header::CONTENT_TYPE, "application/json")],
            body.to_string(),
        )
            .into_response(),
        None => status.into_response(),
    }
}

fn refuse(message: impl std::fmt::Display) -> Response {
    reply(
        StatusCode::BAD_REQUEST,
        Some(json!({ "error": "invalid_request", "error_description": message.to_string() })),
    )
}

fn decode<T: DeserializeOwned>(body: &Bytes) -> Result<T, Box<Response>> {
    serde_json::from_slice(body).map_err(|error| Box::new(refuse(error)))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Calls {
    calls: Vec<Call>,
}

async fn serve_calls(
    harness: Arc<Harness>,
    calls: Vec<Call>,
    parallel: bool,
    single: bool,
) -> Response {
    let Some(state) = lock(&harness.state).clone() else {
        return reply(
            StatusCode::SERVICE_UNAVAILABLE,
            Some(json!({ "error": "not_seeded" })),
        );
    };
    if let Some(unknown) = calls.iter().find(|call| !OPS.contains(&call.op.as_str())) {
        return reply(
            StatusCode::NOT_FOUND,
            Some(json!({ "error": "unknown_op", "op": unknown.op })),
        );
    }
    if let Some(problem) = calls
        .iter()
        .find_map(|call| arg_problem(&call.op, &call.args))
    {
        return refuse(problem);
    }
    lock(&harness.broken).take();
    let mut answers = Vec::with_capacity(calls.len());
    if parallel {
        let mut tasks = tokio::task::JoinSet::new();
        for (index, call) in calls.into_iter().enumerate() {
            let run = Arc::clone(&harness).invoke(Arc::clone(&state), call, false);
            tasks.spawn(async move { (index, run.await) });
        }
        let mut done = tasks.join_all().await;
        done.sort_by_key(|(index, _)| *index);
        answers.extend(done.into_iter().map(|(_, answer)| answer));
    } else {
        for call in calls {
            answers.push(
                Arc::clone(&harness)
                    .invoke(Arc::clone(&state), call, true)
                    .await,
            );
        }
    }
    if let Some((status, message)) = lock(&harness.broken).take() {
        let error = if status == StatusCode::BAD_REQUEST {
            "invalid_request"
        } else {
            "harness_failure"
        };
        return reply(
            status,
            Some(json!({ "error": error, "error_description": message })),
        );
    }
    if single {
        return reply(StatusCode::OK, answers.pop());
    }
    reply(StatusCode::OK, Some(json!({ "answers": answers })))
}

async fn handle(
    AxumState(harness): AxumState<Arc<Harness>>,
    method: Method,
    uri: Uri,
    body: Bytes,
) -> Response {
    let path = uri.path();
    if method == Method::GET && path == "/__conformance/info" {
        return reply(
            StatusCode::OK,
            Some(json!({
                "language": "rust",
                "role": "identity",
                "ops": OPS,
                "op_args": OP_ARGS.iter().copied().collect::<HashMap<_, _>>(),
                "fault_points": FAULT_POINTS,
                "error_codes": CODES.iter().map(|code| code.as_str()).collect::<Vec<_>>(),
            })),
        );
    }
    if method == Method::GET && path == "/__conformance/identity/faults" {
        let fired = lock(&harness.faults).fired.clone();
        return reply(StatusCode::OK, Some(json!({ "fired": fired })));
    }
    let not_found = || reply(StatusCode::NOT_FOUND, Some(json!({ "error": "not_found" })));
    if method != Method::POST {
        return not_found();
    }
    match path {
        "/__conformance/identity/reset" => {
            *lock(&harness.state) = None;
            *lock(&harness.clock_ms) = START_MS;
            harness.set_faults(HashMap::new());
            reply(StatusCode::NO_CONTENT, None)
        }
        "/__conformance/clock" => {
            let body: ClockBody = match decode(&body) {
                Ok(body) => body,
                Err(response) => return *response,
            };
            if let Err(message) = harness.move_clock(body) {
                return refuse(message);
            }
            reply(StatusCode::OK, Some(json!({ "now_ms": harness.now_ms() })))
        }
        "/__conformance/identity/configure" => {
            let config: Config = match decode(&body) {
                Ok(config) => config,
                Err(response) => return *response,
            };
            if let Err(message) = check_faults(&config.faults) {
                return refuse(message);
            }
            let faults = config.faults.clone();
            let state = match harness.build(config) {
                Ok(state) => state,
                Err(message) => return refuse(message),
            };
            *lock(&harness.state) = Some(Arc::new(state));
            harness.set_faults(faults);
            reply(StatusCode::NO_CONTENT, None)
        }
        "/__conformance/identity/faults" => {
            let faults: HashMap<String, Fault> = match decode(&body) {
                Ok(faults) => faults,
                Err(response) => return *response,
            };
            if let Err(message) = check_faults(&faults) {
                return refuse(message);
            }
            harness.set_faults(faults);
            reply(StatusCode::NO_CONTENT, None)
        }
        "/__conformance/identity/call" => match decode::<Call>(&body) {
            Ok(call) => serve_calls(harness, vec![call], false, true).await,
            Err(response) => *response,
        },
        "/__conformance/identity/batch" | "/__conformance/identity/parallel" => {
            match decode::<Calls>(&body) {
                Ok(calls) => {
                    let parallel = path == "/__conformance/identity/parallel";
                    serve_calls(harness, calls.calls, parallel, false).await
                }
                Err(response) => *response,
            }
        }
        _ => not_found(),
    }
}

/// The identity harness's router, unseeded until a `configure` call.
pub fn router(_origin: String) -> Router {
    Router::new()
        .fallback(handle)
        .layer(axum::extract::DefaultBodyLimit::max(64 << 20))
        .with_state(Arc::new(Harness::new()))
}

#[cfg(test)]
mod user_store_contract {
    //! The harness's user store is the store every identity scenario runs
    //! through, so it must meet the shared user-store contract itself.

    use super::*;
    use udibo_oauth2_testing::contract::{
        Fixture, IdentityUserContractProfile, IdentityUserStoreFixture, ResetStep,
        run_identity_user_store_contract_tests,
    };

    struct HarnessStore(Users);

    impl HarnessStore {
        fn edit(&self, user_id: &str, change: impl FnOnce(&mut UserRecord)) {
            if let Some(record) = lock(&self.0.records).by_id.get_mut(user_id) {
                change(record);
            }
        }
    }

    #[async_trait]
    impl Fixture for HarnessStore {
        async fn new() -> Self {
            Self(Users {
                records: Mutex::new(UserRecords::default()),
                harness: Weak::new(),
            })
        }
    }

    #[async_trait]
    impl IdentityUserStoreFixture for HarnessStore {
        type Store = Users;

        fn identity_user_store(&self) -> &Users {
            &self.0
        }

        fn unknown_user_id(&self) -> String {
            "user-999".to_owned()
        }

        fn profile(&self, sequence: u8) -> IdentityUserContractProfile<Profile> {
            let login = format!("user{sequence}");
            let email = format!("user{sequence}@example.invalid");
            IdentityUserContractProfile::new(
                Profile {
                    login: login.clone(),
                    email: email.clone(),
                },
                login,
                email,
            )
        }

        fn legacy_credentials(&self) -> bool {
            true
        }

        async fn remove_credential(&self, user_id: &str) {
            self.edit(user_id, |record| record.credential = None);
        }

        async fn set_email(&self, user_id: &str, email: &str) {
            self.edit(user_id, |record| {
                record.user.email = email.to_owned();
                record.verified = false;
            });
        }

        async fn is_email_verified(&self, user_id: &str) -> bool {
            self.0.peek(user_id).2
        }

        async fn set_legacy_credential(&self, user_id: &str, hash: &str) {
            self.edit(user_id, |record| record.legacy = Some(hash.to_owned()));
        }

        async fn start_session(&self, user_id: &str) -> String {
            let mut records = lock(&self.0.records);
            records.next_session += 1;
            let key = format!("session-{}", records.next_session);
            records.sessions.insert(key.clone(), user_id.to_owned());
            key
        }

        async fn is_session_live(&self, session_id: &str) -> bool {
            lock(&self.0.records).sessions.contains_key(session_id)
        }

        async fn fail_next_reset(&self, step: ResetStep) {
            lock(&self.0.records).fail_reset = Some(format!("{step:?}"));
        }
    }

    run_identity_user_store_contract_tests!(HarnessStore);
}
