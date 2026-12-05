use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use url::Url;
use webauthn_rs_core::WebauthnCore;
use webauthn_rs_core::error::WebauthnError;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AttestationFormat, AttestationMetadata, AuthenticationState,
    AuthenticatorTransport, COSEAlgorithm, COSEKey, CreationChallengeResponse, Credential,
    ParsedAttestation, ParsedAttestationData, PublicKeyCredential, RegisterPublicKeyCredential,
    RegisteredExtensions, RegistrationState, RequestChallengeResponse, UserVerificationPolicy,
};

use crate::authdata::attested_credential;
use crate::store::{
    AddResult, Ceremony, Passkey, PasskeyChallenge, PasskeyChallengeStore, PasskeyStore,
    PasskeyUse,
};

pub struct RelyingParty {
    pub id: String,
    pub name: String,
    pub origins: Vec<Url>,
}

pub struct PasskeyUser<'a> {
    pub id: &'a str,
    pub name: &'a str,
}

#[derive(Debug, PartialEq, Eq)]
pub enum RegistrationFailure {
    ExpiredChallenge,
    Invalid(String),
    Duplicate,
    LimitReached,
}

#[derive(Debug, PartialEq, Eq)]
pub enum VerifyFailure {
    ExpiredChallenge,
    UnknownPasskey,
    Invalid(String),
    SignCount,
    Replayed,
}

pub struct Verified {
    pub user_id: String,
    pub passkey: Passkey,
    pub user_verified: bool,
}

pub struct PasskeyService<S, C> {
    pub store: S,
    pub challenges: C,
    pub algorithms: Vec<COSEAlgorithm>,
    pub max_passkeys: usize,
    pub challenge_ttl: Duration,
}

const UV_POLICY: UserVerificationPolicy = UserVerificationPolicy::Preferred;

impl<S: PasskeyStore, C: PasskeyChallengeStore> PasskeyService<S, C> {
    pub fn new(store: S, challenges: C, algorithms: Vec<COSEAlgorithm>) -> Self {
        Self {
            store,
            challenges,
            algorithms,
            max_passkeys: 25,
            challenge_ttl: Duration::from_secs(300),
        }
    }

    fn core(&self, rp: &RelyingParty) -> WebauthnCore {
        WebauthnCore::new_unsafe_experts_only(
            &rp.name,
            &rp.id,
            rp.origins.clone(),
            self.challenge_ttl,
            None,
            None,
        )
    }

    fn registration(
        &self,
        rp: &RelyingParty,
        user: &PasskeyUser,
    ) -> Result<(CreationChallengeResponse, RegistrationState), WebauthnError> {
        let core = self.core(rp);
        let exclude = self
            .store
            .list_passkeys(user.id, Some(&rp.id))
            .iter()
            .filter_map(|p| URL_SAFE_NO_PAD.decode(&p.credential_id).ok())
            .collect();
        let builder = core
            .new_challenge_register_builder(user.id.as_bytes(), user.name, user.name)?
            .attestation(AttestationConveyancePreference::None)
            .credential_algorithms(self.algorithms.clone())
            .require_resident_key(true)
            .user_verification_policy(UV_POLICY)
            .reject_synchronised_authenticators(false)
            .exclude_credentials(Some(exclude));
        core.generate_challenge_register(builder)
    }

    pub fn start_registration(
        &self,
        rp: &RelyingParty,
        user: &PasskeyUser,
    ) -> Result<(String, CreationChallengeResponse), WebauthnError> {
        let (options, _state_we_do_not_keep) = self.registration(rp, user)?;
        let challenge = URL_SAFE_NO_PAD.encode(AsRef::<[u8]>::as_ref(&options.public_key.challenge));
        let ceremony_id = self.put(Ceremony::Registration, rp, Some(user.id), challenge);
        Ok((ceremony_id, options))
    }

    pub fn finish_registration(
        &self,
        rp: &RelyingParty,
        ceremony_id: &str,
        user: &PasskeyUser,
        response: &RegisterPublicKeyCredential,
    ) -> Result<(Passkey, bool), RegistrationFailure> {
        let Some(stored) = self.take(ceremony_id) else {
            return Err(RegistrationFailure::ExpiredChallenge);
        };
        if stored.ceremony != Ceremony::Registration
            || stored.rp_id != rp.id
            || stored.user_id.as_deref() != Some(user.id)
        {
            return Err(RegistrationFailure::Invalid("ceremony mismatch".into()));
        }
        let invalid = |e: WebauthnError| RegistrationFailure::Invalid(format!("{e:?}"));
        let (_, fresh) = self.registration(rp, user).map_err(invalid)?;
        let state = with_challenge::<RegistrationState>(&fresh, &stored.challenge);
        let credential = self.core(rp).register_credential(response, &state, None).map_err(invalid)?;
        let attested = attested_credential(&response.response.attestation_object_b64())
            .ok_or_else(|| RegistrationFailure::Invalid("unreadable authData".into()))?;
        let passkey = Passkey {
            credential_id: URL_SAFE_NO_PAD.encode(&credential.cred_id),
            user_id: user.id.to_owned(),
            rp_id: rp.id.clone(),
            public_key: attested.cose_public_key,
            sign_count: credential.counter,
            transports: transports_of(response),
            aaguid: attested.aaguid,
            multi_device: credential.backup_eligible,
            backed_up: credential.backup_state,
            name: "Passkey".into(),
            created_at: now_ms().to_string(),
            last_used_at: None,
        };
        match self.store.add_passkey(passkey.clone(), self.max_passkeys) {
            AddResult::Added => Ok((passkey, credential.user_verified)),
            AddResult::Duplicate => Err(RegistrationFailure::Duplicate),
            AddResult::LimitReached => Err(RegistrationFailure::LimitReached),
        }
    }

    pub fn start_authentication(
        &self,
        rp: &RelyingParty,
        user_id: Option<&str>,
    ) -> Result<(String, RequestChallengeResponse), WebauthnError> {
        let credentials = match user_id {
            Some(id) => self
                .store
                .list_passkeys(id, Some(&rp.id))
                .iter()
                .map(credential_from_passkey)
                .collect::<Result<Vec<_>, _>>()?,
            None => vec![],
        };
        let core = self.core(rp);
        let builder = core
            .new_challenge_authenticate_builder(credentials, Some(UV_POLICY))?
            .allow_backup_eligible_upgrade(true);
        let (options, _state_we_do_not_keep) = core.generate_challenge_authenticate(builder)?;
        let challenge = URL_SAFE_NO_PAD.encode(AsRef::<[u8]>::as_ref(&options.public_key.challenge));
        Ok((self.put(Ceremony::Authentication, rp, user_id, challenge), options))
    }

    pub fn finish_authentication(
        &self,
        rp: &RelyingParty,
        ceremony_id: &str,
        response: &PublicKeyCredential,
        user_id: Option<&str>,
    ) -> Result<Verified, VerifyFailure> {
        let Some(stored) = self.take(ceremony_id) else {
            return Err(VerifyFailure::ExpiredChallenge);
        };
        if stored.ceremony != Ceremony::Authentication
            || stored.rp_id != rp.id
            || (user_id.is_some() && stored.user_id.as_deref() != user_id)
        {
            return Err(VerifyFailure::Invalid("ceremony mismatch".into()));
        }
        let passkey = self
            .store
            .find_passkey(&response.id)
            .filter(|p| p.rp_id == rp.id)
            .ok_or(VerifyFailure::UnknownPasskey)?;
        let handle_matches = response
            .response
            .user_handle
            .as_ref()
            .is_none_or(|h| AsRef::<[u8]>::as_ref(h) == passkey.user_id.as_bytes());
        if stored.user_id.as_ref().is_some_and(|u| *u != passkey.user_id) || !handle_matches {
            return Err(VerifyFailure::Invalid("user mismatch".into()));
        }
        let credential = credential_from_passkey(&passkey)
            .map_err(|e| VerifyFailure::Invalid(format!("stored key: {e:?}")))?;
        let state: AuthenticationState = serde_json::from_value(json!({
            "credentials": [],
            "policy": UV_POLICY,
            "challenge": stored.challenge,
            "appid": null,
            "allow_backup_eligible_upgrade": true,
        }))
        .expect("AuthenticationState's private serde layout changed");
        let result = self
            .core(rp)
            .authenticate_single_credential(response, &state, &credential)
            .map_err(|e| match e {
                WebauthnError::CredentialPossibleCompromise => VerifyFailure::SignCount,
                e => VerifyFailure::Invalid(format!("{e:?}")),
            })?;
        let used_at = now_ms().to_string();
        let recorded = self.store.record_use(
            &passkey.credential_id,
            PasskeyUse {
                previous_sign_count: passkey.sign_count,
                sign_count: result.counter(),
                backed_up: result.backup_state(),
                used_at: used_at.clone(),
            },
        );
        if !recorded {
            return Err(VerifyFailure::Replayed);
        }
        Ok(Verified {
            user_id: passkey.user_id.clone(),
            user_verified: result.user_verified(),
            passkey: Passkey {
                sign_count: result.counter(),
                backed_up: result.backup_state(),
                last_used_at: Some(used_at),
                ..passkey
            },
        })
    }

    fn put(&self, ceremony: Ceremony, rp: &RelyingParty, user_id: Option<&str>, challenge: String) -> String {
        let ceremony_id = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
        self.challenges.put(
            &ceremony_id,
            PasskeyChallenge {
                challenge,
                ceremony,
                rp_id: rp.id.clone(),
                user_id: user_id.map(str::to_owned),
                expires_at: now_ms() + self.challenge_ttl.as_millis() as u64,
            },
        );
        ceremony_id
    }

    fn take(&self, ceremony_id: &str) -> Option<PasskeyChallenge> {
        self.challenges.take(ceremony_id).filter(|c| c.expires_at > now_ms())
    }
}

/// Rebuilds a webauthn-rs-core ceremony state around a challenge from our
/// store. The state types have private fields, so serde is the only way in.
fn with_challenge<T: serde::de::DeserializeOwned>(fresh: &impl serde::Serialize, challenge: &str) -> T {
    let mut value = serde_json::to_value(fresh).expect("state serializes");
    value["challenge"] = json!(challenge);
    serde_json::from_value(value).expect("state's private serde layout changed")
}

pub fn credential_from_passkey(passkey: &Passkey) -> Result<Credential, WebauthnError> {
    let cbor: serde_cbor_2::Value = serde_cbor_2::from_slice(&passkey.public_key)
        .map_err(|_| WebauthnError::COSEKeyInvalidCBORValue)?;
    let cred = COSEKey::try_from(&cbor)?;
    let transports: Vec<AuthenticatorTransport> = passkey
        .transports
        .iter()
        .filter_map(|t| serde_json::from_value(json!(t)).ok())
        .collect();
    Ok(Credential {
        cred_id: URL_SAFE_NO_PAD
            .decode(&passkey.credential_id)
            .map_err(|_| WebauthnError::COSEKeyInvalidCBORValue)?,
        cred,
        counter: passkey.sign_count,
        transports: Some(transports),
        user_verified: false,
        backup_eligible: passkey.multi_device,
        backup_state: passkey.backed_up,
        registration_policy: UV_POLICY,
        extensions: RegisteredExtensions::none(),
        attestation: ParsedAttestation {
            data: ParsedAttestationData::None,
            metadata: AttestationMetadata::None,
        },
        attestation_format: AttestationFormat::None,
    })
}

fn transports_of(response: &RegisterPublicKeyCredential) -> Vec<String> {
    response
        .response
        .transports
        .iter()
        .flatten()
        .filter_map(|t| serde_json::to_value(t).ok()?.as_str().map(str::to_owned))
        .collect()
}

fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64
}

trait AttestationObjectB64 {
    fn attestation_object_b64(&self) -> String;
}

impl AttestationObjectB64 for webauthn_rs_core::proto::AuthenticatorAttestationResponseRaw {
    fn attestation_object_b64(&self) -> String {
        URL_SAFE_NO_PAD.encode(AsRef::<[u8]>::as_ref(&self.attestation_object))
    }
}
