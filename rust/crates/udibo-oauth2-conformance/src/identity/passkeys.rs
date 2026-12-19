//! The `passkeys.*` ops (`conformance/identity-ops.yaml`) over
//! `PasskeyService`, with the passkey and challenge stores wrapped for
//! faults.
//!
//! Exports each op calls: `PasskeyService::start_registration`,
//! `PasskeyService::finish_registration`,
//! `PasskeyService::start_authentication`,
//! `PasskeyService::finish_authentication`, `PasskeyService::list_passkeys`,
//! `PasskeyService::rename_passkey`, `PasskeyService::remove_passkey`.

use std::num::NonZeroU32;
use std::sync::{Arc, Weak};
use std::time::Duration;

use async_trait::async_trait;
use serde::Deserialize;
use serde_json::{Value, json};
use udibo_oauth2::clock::Clock;
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::passkeys::{
    FinishPasskeyAuthentication, MemoryPasskeyChallengeStore, MemoryPasskeyStore, Passkey,
    PasskeyAddResult, PasskeyAlgorithm, PasskeyAuthenticationResponse, PasskeyChallenge,
    PasskeyChallengeStore, PasskeyRegistration, PasskeyRegistrationResponse, PasskeyRelyingParty,
    PasskeyService, PasskeyStore, PasskeyUse, PasskeyUser, PasskeyVerification, UserVerification,
};
use udibo_oauth2_identity::rate_limit::{ProtectionMode, RateLimiter};

use super::{Harness, Hook, Limit, OpError, enter, epoch_ms};

/// The `passkeys` setting: one relying party and the service's options.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PasskeysConfig {
    rp_id: String,
    rp_name: String,
    origins: Vec<String>,
    top_origins: Option<Vec<String>>,
    related_origins: Option<Vec<String>>,
    user_verification: Option<String>,
    max_passkeys_per_user: Option<u32>,
    challenge_ttl_ms: Option<u64>,
    algorithms: Option<Vec<String>>,
    pub(super) rate_limit: Option<Limit>,
    #[serde(default)]
    log_only: bool,
}

pub(super) struct PasskeysState {
    service: PasskeyService,
    relying_party: PasskeyRelyingParty,
}

pub(super) fn build(
    config: PasskeysConfig,
    clock: Arc<dyn Clock>,
    harness: &Weak<Harness>,
    limiter: Option<Arc<dyn RateLimiter>>,
) -> Result<PasskeysState, String> {
    let mut relying_party = PasskeyRelyingParty::new(config.rp_id, config.rp_name, config.origins)
        .map_err(|error| error.to_string())?;
    if let Some(related) = config.related_origins {
        relying_party = relying_party
            .with_related_origins(related)
            .map_err(|error| error.to_string())?;
    }
    if let Some(top) = config.top_origins {
        relying_party = relying_party
            .with_top_origins(top)
            .map_err(|error| error.to_string())?;
    }
    let mut service = PasskeyService::new(
        Arc::new(PasskeyFaults {
            inner: MemoryPasskeyStore::new(),
            harness: harness.clone(),
        }),
        Arc::new(ChallengeFaults {
            inner: MemoryPasskeyChallengeStore::new().with_clock(Arc::clone(&clock)),
            harness: harness.clone(),
        }),
    )
    .with_clock(clock)
    .with_event_hook(Arc::new(Hook(harness.clone())));
    match config.user_verification.as_deref() {
        None | Some("preferred") => {}
        Some("required") => service = service.with_user_verification(UserVerification::Required),
        Some(other) => return Err(format!("unknown passkeys.user_verification {other}")),
    }
    if let Some(max) = config.max_passkeys_per_user {
        service = service.with_max_passkeys_per_user(
            NonZeroU32::new(max).ok_or("passkeys.max_passkeys_per_user must be positive")?,
        );
    }
    if let Some(ttl) = config.challenge_ttl_ms {
        service = service.with_challenge_ttl(Duration::from_millis(ttl));
    }
    if let Some(names) = config.algorithms {
        let algorithms = names
            .iter()
            .map(|name| {
                [
                    PasskeyAlgorithm::MlDsa44,
                    PasskeyAlgorithm::MlDsa65,
                    PasskeyAlgorithm::MlDsa87,
                    PasskeyAlgorithm::EdDsa,
                    PasskeyAlgorithm::Es256,
                    PasskeyAlgorithm::Rs256,
                ]
                .into_iter()
                .find(|algorithm| algorithm.as_str() == name)
                .ok_or_else(|| format!("unknown passkey algorithm {name}"))
            })
            .collect::<Result<Vec<_>, _>>()?;
        service = service
            .with_algorithms(&algorithms)
            .map_err(|error| error.to_string())?;
    }
    if let Some(limiter) = limiter {
        service = service.with_rate_limiter(limiter);
    }
    if config.log_only {
        service = service.with_protection_mode(ProtectionMode::LogOnly);
    }
    Ok(PasskeysState {
        service,
        relying_party,
    })
}

/// A passkey as scenarios read it: canonical names, times in epoch
/// milliseconds, no public key.
fn passkey_json(passkey: &Passkey) -> Value {
    json!({
        "credential_id": passkey.credential_id,
        "user_id": passkey.user_id,
        "rp_id": passkey.rp_id,
        "sign_count": passkey.sign_count,
        "transports": passkey.transports,
        "aaguid": passkey.aaguid,
        "multi_device": passkey.multi_device,
        "backed_up": passkey.backed_up,
        "name": passkey.name,
        "created_at_ms": epoch_ms(passkey.created_at),
        "last_used_at_ms": passkey.last_used_at.map(epoch_ms),
    })
}

/// Reads a browser response as the host's JSON parser would: a body that
/// is not one is the library's empty response, which it refuses.
fn response<T: Default + serde::de::DeserializeOwned>(raw: Value) -> T {
    serde_json::from_value(raw).unwrap_or_default()
}

fn reason(reason: impl serde::Serialize) -> Result<Value, OpError> {
    serde_json::to_value(reason).map_err(|error| OpError::Harness(error.to_string()))
}

/// Runs a `passkeys.*` op, or `None` for any other op.
pub(super) async fn run(
    passkeys: Option<&PasskeysState>,
    op: &str,
    raw: Value,
) -> Option<Result<Value, OpError>> {
    if !op.starts_with("passkeys.") {
        return None;
    }
    let Some(passkeys) = passkeys else {
        return Some(Err(OpError::BadArgs("configure passkeys first".into())));
    };
    Some(run_passkeys(passkeys, op, raw).await)
}

#[allow(clippy::too_many_lines)]
async fn run_passkeys(state: &PasskeysState, op: &str, raw: Value) -> Result<Value, OpError> {
    let PasskeysState {
        service,
        relying_party,
    } = state;
    match op {
        "passkeys.start_registration" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user_id: String,
                name: String,
                display_name: Option<String>,
            }
            let a: A = super::args(raw)?;
            let mut user = PasskeyUser::new(a.user_id, a.name)
                .map_err(|error| OpError::BadArgs(error.to_string()))?;
            if let Some(display_name) = a.display_name {
                user = user.with_display_name(display_name);
            }
            let ceremony = service.start_registration(relying_party, &user).await?;
            Ok(json!({ "ceremony_id": ceremony.ceremony_id, "options": ceremony.options }))
        }
        "passkeys.finish_registration" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                ceremony_id: String,
                user_id: String,
                response: Value,
                name: Option<String>,
            }
            let a: A = super::args(raw)?;
            let reply: PasskeyRegistrationResponse = response(a.response);
            match service
                .finish_registration(
                    relying_party,
                    &a.ceremony_id,
                    &a.user_id,
                    &reply,
                    a.name.as_deref(),
                )
                .await?
            {
                PasskeyRegistration::Registered {
                    passkey,
                    user_verified,
                } => Ok(json!({
                    "status": "registered",
                    "passkey": passkey_json(&passkey),
                    "user_verified": user_verified,
                })),
                PasskeyRegistration::Failed(why) => {
                    Ok(json!({ "status": "refused", "reason": reason(why)? }))
                }
                other => Err(OpError::Harness(format!("unknown registration {other:?}"))),
            }
        }
        "passkeys.start_authentication" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user_id: Option<String>,
            }
            let a: A = super::args(raw)?;
            let ceremony = service
                .start_authentication(relying_party, a.user_id.as_deref())
                .await?;
            Ok(json!({ "ceremony_id": ceremony.ceremony_id, "options": ceremony.options }))
        }
        "passkeys.finish_authentication" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                ceremony_id: String,
                response: Value,
                user_id: Option<String>,
            }
            let a: A = super::args(raw)?;
            let reply: PasskeyAuthenticationResponse = response(a.response);
            let mut options = FinishPasskeyAuthentication::default();
            if let Some(user_id) = a.user_id.as_deref() {
                options = options.for_user(user_id);
            }
            match service
                .finish_authentication(relying_party, &a.ceremony_id, &reply, options)
                .await?
            {
                PasskeyVerification::Verified {
                    user_id,
                    passkey,
                    user_verified,
                } => Ok(json!({
                    "status": "verified",
                    "user_id": user_id,
                    "passkey": passkey_json(&passkey),
                    "user_verified": user_verified,
                })),
                PasskeyVerification::Failed(why) => {
                    Ok(json!({ "status": "refused", "reason": reason(why)? }))
                }
                other => Err(OpError::Harness(format!("unknown verification {other:?}"))),
            }
        }
        "passkeys.list" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user_id: String,
            }
            let a: A = super::args(raw)?;
            let passkeys = service
                .list_passkeys(&a.user_id, Some(relying_party.id()))
                .await?;
            Ok(json!({ "passkeys": passkeys.iter().map(passkey_json).collect::<Vec<_>>() }))
        }
        "passkeys.rename" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user_id: String,
                credential_id: String,
                name: String,
            }
            let a: A = super::args(raw)?;
            let renamed = service
                .rename_passkey(&a.user_id, &a.credential_id, &a.name)
                .await?;
            Ok(json!({ "renamed": renamed }))
        }
        "passkeys.remove" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                user_id: String,
                credential_id: String,
            }
            let a: A = super::args(raw)?;
            let removed = service.remove_passkey(&a.user_id, &a.credential_id).await?;
            Ok(json!({ "removed": removed }))
        }
        _ => Err(OpError::BadArgs(format!("unknown op {op}"))),
    }
}

struct PasskeyFaults {
    inner: MemoryPasskeyStore,
    harness: Weak<Harness>,
}

#[async_trait]
impl PasskeyStore for PasskeyFaults {
    async fn list_passkeys(
        &self,
        user_id: &str,
        rp_id: Option<&str>,
    ) -> Result<Vec<Passkey>, IdentityError> {
        enter(&self.harness, "passkey_store.list").await?;
        self.inner.list_passkeys(user_id, rp_id).await
    }

    async fn find_passkey(&self, credential_id: &str) -> Result<Option<Passkey>, IdentityError> {
        enter(&self.harness, "passkey_store.find").await?;
        self.inner.find_passkey(credential_id).await
    }

    async fn add_passkey(
        &self,
        passkey: &Passkey,
        limit: u32,
    ) -> Result<PasskeyAddResult, IdentityError> {
        enter(&self.harness, "passkey_store.add").await?;
        self.inner.add_passkey(passkey, limit).await
    }

    async fn record_use(
        &self,
        credential_id: &str,
        passkey_use: &PasskeyUse,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "passkey_store.record_use").await?;
        self.inner.record_use(credential_id, passkey_use).await
    }

    async fn rename_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
        name: &str,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "passkey_store.rename").await?;
        self.inner
            .rename_passkey(user_id, credential_id, name)
            .await
    }

    async fn remove_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
    ) -> Result<bool, IdentityError> {
        enter(&self.harness, "passkey_store.remove").await?;
        self.inner.remove_passkey(user_id, credential_id).await
    }
}

struct ChallengeFaults {
    inner: MemoryPasskeyChallengeStore,
    harness: Weak<Harness>,
}

#[async_trait]
impl PasskeyChallengeStore for ChallengeFaults {
    async fn put(
        &self,
        ceremony_id: &str,
        challenge: &PasskeyChallenge,
    ) -> Result<(), IdentityError> {
        enter(&self.harness, "challenge_store.put").await?;
        self.inner.put(ceremony_id, challenge).await
    }

    async fn take(&self, ceremony_id: &str) -> Result<Option<PasskeyChallenge>, IdentityError> {
        enter(&self.harness, "challenge_store.take").await?;
        self.inner.take(ceremony_id).await
    }
}
