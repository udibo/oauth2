//! Replays `conformance/vectors/passkey-ceremonies.json` through the public
//! passkey service, as the file's description lays out.

#![allow(clippy::unwrap_used, reason = "test fixtures fail by panicking")]

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_executor::block_on;
use serde::Deserialize;
use serde_json::{Value, json};
use udibo_oauth2_identity::passkeys::{
    FinishPasskeyAuthentication, MemoryPasskeyChallengeStore, MemoryPasskeyStore, Passkey,
    PasskeyAuthenticationResponse, PasskeyCeremonyKind, PasskeyChallenge, PasskeyChallengeStore,
    PasskeyRegistration, PasskeyRegistrationResponse, PasskeyRelyingParty, PasskeyService,
    PasskeyStore, PasskeyVerification, UserVerification,
};

#[derive(Deserialize)]
struct File {
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    ceremony: String,
    relying_party: RelyingParty,
    user_verification: String,
    challenge: Challenge,
    user_id: Option<String>,
    stored: Option<Stored>,
    response: Value,
    expected: Value,
}

#[derive(Deserialize)]
struct RelyingParty {
    id: String,
    origins: Vec<String>,
}

#[derive(Deserialize)]
struct Challenge {
    challenge: String,
    ceremony: String,
    user_id: Option<String>,
}

#[derive(Deserialize)]
struct Stored {
    credential_id: String,
    user_id: String,
    rp_id: String,
    public_key: String,
    sign_count: u32,
    multi_device: bool,
}

fn ceremony_kind(name: &str) -> PasskeyCeremonyKind {
    match name {
        "registration" => PasskeyCeremonyKind::Registration,
        _ => PasskeyCeremonyKind::Authentication,
    }
}

fn replay(case: &Case) -> Value {
    let store = Arc::new(MemoryPasskeyStore::new());
    let challenges = Arc::new(MemoryPasskeyChallengeStore::new());
    let user_verification = match case.user_verification.as_str() {
        "required" => UserVerification::Required,
        _ => UserVerification::Preferred,
    };
    let service = PasskeyService::new(
        Arc::clone(&store) as Arc<dyn PasskeyStore>,
        Arc::clone(&challenges) as Arc<dyn PasskeyChallengeStore>,
    )
    .with_user_verification(user_verification);
    let Ok(relying_party) = PasskeyRelyingParty::new(
        case.relying_party.id.clone(),
        "Vectors",
        case.relying_party.origins.clone(),
    ) else {
        return json!({ "configuration_refused": true });
    };
    let far_future = UNIX_EPOCH + Duration::from_secs(4_102_444_800);
    block_on(challenges.put(
        "vector-ceremony",
        &PasskeyChallenge {
            challenge: case.challenge.challenge.clone(),
            ceremony: ceremony_kind(&case.challenge.ceremony),
            rp_id: case.relying_party.id.clone(),
            user_id: case.challenge.user_id.clone(),
            expires_at: far_future,
        },
    ))
    .unwrap();
    if case.ceremony == "registration" {
        let response: PasskeyRegistrationResponse =
            serde_json::from_value(case.response.clone()).unwrap();
        let result = block_on(service.finish_registration(
            &relying_party,
            "vector-ceremony",
            case.user_id.as_deref().unwrap(),
            &response,
            None,
        ))
        .unwrap();
        return match result {
            PasskeyRegistration::Registered {
                passkey,
                user_verified,
            } => json!({
                "registered": true,
                "credential_id": passkey.credential_id,
                "public_key": URL_SAFE_NO_PAD.encode(&passkey.public_key),
                "sign_count": passkey.sign_count,
                "multi_device": passkey.multi_device,
                "backed_up": passkey.backed_up,
                "user_verified": user_verified,
                "transports": passkey.transports,
            }),
            PasskeyRegistration::Failed(reason) => json!({ "registered": false, "reason": reason }),
            _ => unreachable!(),
        };
    }
    let stored = case.stored.as_ref().unwrap();
    block_on(store.add_passkey(
        &Passkey {
            credential_id: stored.credential_id.clone(),
            user_id: stored.user_id.clone(),
            rp_id: stored.rp_id.clone(),
            public_key: URL_SAFE_NO_PAD.decode(&stored.public_key).unwrap(),
            sign_count: stored.sign_count,
            transports: Vec::new(),
            aaguid: "00000000-0000-0000-0000-000000000000".to_owned(),
            multi_device: stored.multi_device,
            backed_up: false,
            name: "Passkey".to_owned(),
            created_at: SystemTime::UNIX_EPOCH,
            last_used_at: None,
        },
        25,
    ))
    .unwrap();
    let response: PasskeyAuthenticationResponse =
        serde_json::from_value(case.response.clone()).unwrap();
    let result = block_on(service.finish_authentication(
        &relying_party,
        "vector-ceremony",
        &response,
        FinishPasskeyAuthentication::default(),
    ))
    .unwrap();
    match result {
        PasskeyVerification::Verified {
            user_id,
            passkey,
            user_verified,
        } => json!({
            "valid": true,
            "user_id": user_id,
            "sign_count": passkey.sign_count,
            "user_verified": user_verified,
            "backed_up": passkey.backed_up,
        }),
        PasskeyVerification::Failed(reason) => json!({ "valid": false, "reason": reason }),
        _ => unreachable!(),
    }
}

fn cases() -> Vec<Case> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/passkey-ceremonies.json"
    );
    let file: File = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    assert!(!file.cases.is_empty());
    file.cases
}

fn failure(case: &Case) -> Option<String> {
    let answer = replay(case);
    let (Value::Object(actual), Value::Object(expected)) = (&answer, &case.expected) else {
        unreachable!()
    };
    expected
        .iter()
        .any(|(key, value)| actual.get(key) != Some(value))
        .then(|| format!("{}: got {answer}", case.name))
}

#[test]
fn replays_the_shared_passkey_ceremony_vectors() {
    let failures: Vec<String> = cases().iter().filter_map(failure).collect();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// The `vectors` each rule in `spec/passkeys.yaml` names, read line by line:
/// the file is flat YAML written by hand.
fn rule_vectors() -> Vec<(String, Vec<String>)> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/passkeys.yaml");
    let mut rules: Vec<(String, Vec<String>)> = Vec::new();
    let mut in_vectors = false;
    for line in std::fs::read_to_string(path).unwrap().lines() {
        if let Some(id) = line.strip_prefix("  - id: ") {
            rules.push((id.trim().to_owned(), Vec::new()));
            in_vectors = false;
        } else if line == "    vectors:" {
            in_vectors = true;
        } else if let (true, Some(name)) = (in_vectors, line.strip_prefix("      - ")) {
            rules.last_mut().unwrap().1.push(name.trim().to_owned());
        } else {
            in_vectors = false;
        }
    }
    rules
}

#[test]
fn follows_the_spec_rules_that_name_vectors() {
    let cases = cases();
    let mut checked = 0;
    for (rule, names) in rule_vectors() {
        for name in names {
            let case = cases
                .iter()
                .find(|case| case.name == name)
                .unwrap_or_else(|| panic!("{rule}: no ceremony vector {name}"));
            assert_eq!(failure(case), None, "{rule}");
            checked += 1;
        }
    }
    assert!(checked >= 17, "read {checked} rule vectors");
}
