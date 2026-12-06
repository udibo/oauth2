use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

use passkeys_spike::service::{PasskeyService, PasskeyUser, RegistrationFailure, RelyingParty, VerifyFailure};
use passkeys_spike::store::{MemoryPasskeyChallengeStore, MemoryPasskeyStore, Passkey, PasskeyStore};
use serde_json::{Value, json};
use webauthn_rs_core::proto::{COSEAlgorithm, PublicKeyCredential, RegisterPublicKeyCredential};

struct Bridge {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
}

impl Bridge {
    fn new(config: Value) -> Self {
        let mut child = Command::new("node")
            .arg("bridge.ts")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("node runs the bridge");
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let mut bridge = Bridge { child, stdin, stdout };
        bridge.call(json!({ "cmd": "new", "config": config })).unwrap();
        bridge
    }

    fn call(&mut self, command: Value) -> Result<Value, String> {
        writeln!(self.stdin, "{command}").unwrap();
        let mut line = String::new();
        self.stdout.read_line(&mut line).unwrap();
        let reply: Value = serde_json::from_str(&line).unwrap();
        if reply["ok"] == true { Ok(reply) } else { Err(reply["error"].to_string()) }
    }

    fn register(&mut self, options: &impl serde::Serialize) -> Result<RegisterPublicKeyCredential, String> {
        let options = serde_json::to_value(options).unwrap()["publicKey"].clone();
        let reply = self.call(json!({ "cmd": "register", "options": options }))?;
        Ok(serde_json::from_value(reply["response"].clone()).unwrap())
    }

    fn authenticate(&mut self, options: &impl serde::Serialize, overrides: Value) -> PublicKeyCredential {
        let options = serde_json::to_value(options).unwrap()["publicKey"].clone();
        let reply = self
            .call(json!({ "cmd": "authenticate", "options": options, "overrides": overrides }))
            .unwrap();
        serde_json::from_value(reply["response"].clone()).unwrap()
    }

    fn ts_verify(&mut self, passkey: &Passkey) -> Value {
        self.call(json!({ "cmd": "tsVerify", "passkey": passkey })).unwrap()["result"].clone()
    }
}

impl Drop for Bridge {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

type Service = PasskeyService<MemoryPasskeyStore, MemoryPasskeyChallengeStore>;

fn rp() -> RelyingParty {
    RelyingParty {
        id: "login.example.com".into(),
        name: "Example".into(),
        origins: vec!["https://login.example.com".parse().unwrap()],
    }
}

fn service(algorithms: Vec<COSEAlgorithm>) -> Service {
    PasskeyService::new(MemoryPasskeyStore::default(), MemoryPasskeyChallengeStore::default(), algorithms)
}

fn authenticator(algorithms: &[&str], synced: bool, count: bool, uv: bool) -> Bridge {
    Bridge::new(json!({
        "origin": "https://login.example.com",
        "algorithms": algorithms,
        "synced": synced,
        "countSignatures": count,
        "userVerified": uv,
    }))
}

const USER: PasskeyUser = PasskeyUser { id: "user-1", name: "ada@example.com" };

fn register(service: &Service, bridge: &mut Bridge) -> Passkey {
    let (ceremony, options) = service.start_registration(&rp(), &USER).unwrap();
    let response = bridge.register(&options).unwrap();
    service.finish_registration(&rp(), &ceremony, &USER, &response).unwrap().0
}

#[test]
fn registration_options_match_the_typescript_service_policy() {
    let service = service(vec![COSEAlgorithm::ES256, COSEAlgorithm::RS256]);
    let (_, options) = service.start_registration(&rp(), &USER).unwrap();
    let options = serde_json::to_value(&options).unwrap()["publicKey"].clone();
    assert_eq!(options["authenticatorSelection"]["residentKey"], "required");
    assert_eq!(options["authenticatorSelection"]["requireResidentKey"], true);
    assert_eq!(options["authenticatorSelection"]["userVerification"], "preferred");
    assert_eq!(options["attestation"], "none");
    assert_eq!(options["user"]["id"], "dXNlci0x");
    println!("{}", serde_json::to_string_pretty(&options).unwrap());
}

#[test]
fn rust_registers_and_signs_in_a_synced_passkey_without_a_username() {
    let service = service(vec![COSEAlgorithm::ES256, COSEAlgorithm::RS256]);
    let mut bridge = authenticator(&["ES256"], true, false, true);
    let passkey = register(&service, &mut bridge);
    assert_eq!(passkey.user_id, "user-1");
    assert_eq!(passkey.sign_count, 0);
    assert_eq!(passkey.transports, vec!["internal", "hybrid"]);
    assert_eq!(passkey.aaguid, "00000000-0000-0000-0000-000000000000");
    assert!(passkey.multi_device && passkey.backed_up);
    assert_eq!(passkey.public_key[0], 0xa5, "raw COSE map of five entries, as stored by TypeScript");

    let (ceremony, options) = service.start_authentication(&rp(), None).unwrap();
    let response = bridge.authenticate(&options, json!({}));
    let verified = service.finish_authentication(&rp(), &ceremony, &response, None).unwrap();
    assert_eq!(verified.user_id, "user-1");
    assert!(verified.user_verified);
    assert!(verified.passkey.last_used_at.is_some());
}

#[test]
fn a_security_key_without_user_verification_works_as_a_second_factor_and_its_counter_is_checked() {
    let service = service(vec![COSEAlgorithm::ES256]);
    let mut bridge = authenticator(&["ES256"], false, true, false);
    let passkey = register(&service, &mut bridge);
    assert!(!passkey.multi_device);
    assert_eq!(passkey.sign_count, 1);

    for _ in 0..2 {
        let (ceremony, options) = service.start_authentication(&rp(), Some("user-1")).unwrap();
        let response = bridge.authenticate(&options, json!({}));
        let verified = service.finish_authentication(&rp(), &ceremony, &response, Some("user-1")).unwrap();
        assert!(!verified.user_verified);
    }
    assert_eq!(service.store.find_passkey(&passkey.credential_id).unwrap().sign_count, 3);

    let (ceremony, options) = service.start_authentication(&rp(), Some("user-1")).unwrap();
    let response = bridge.authenticate(&options, json!({ "signCount": 2 }));
    let failure = service.finish_authentication(&rp(), &ceremony, &response, Some("user-1"));
    assert_eq!(failure.err(), Some(VerifyFailure::SignCount));
}

#[test]
fn a_challenge_is_single_use_and_a_phishing_origin_is_refused() {
    let service = service(vec![COSEAlgorithm::ES256]);
    let mut bridge = authenticator(&["ES256"], true, false, true);
    register(&service, &mut bridge);

    let (ceremony, options) = service.start_authentication(&rp(), None).unwrap();
    let phished = bridge.authenticate(&options, json!({ "origin": "https://login.example.evil" }));
    let failure = service.finish_authentication(&rp(), &ceremony, &phished, None).err().unwrap();
    assert!(matches!(failure, VerifyFailure::Invalid(ref e) if e.contains("InvalidRPOrigin")), "{failure:?}");

    let replay = bridge.authenticate(&options, json!({}));
    let failure = service.finish_authentication(&rp(), &ceremony, &replay, None).err();
    assert_eq!(failure, Some(VerifyFailure::ExpiredChallenge));
}

#[test]
fn a_passkey_registered_in_rust_signs_in_through_the_typescript_service() {
    let service = service(vec![COSEAlgorithm::ES256]);
    let mut bridge = authenticator(&["ES256"], true, false, true);
    let passkey = register(&service, &mut bridge);
    let result = bridge.ts_verify(&passkey);
    assert_eq!(result["valid"], true, "{result}");
    assert_eq!(result["userId"], "user-1");
}

#[test]
fn eddsa_cannot_be_offered_because_webauthn_rs_core_cannot_verify_ed25519() {
    let offering = service(vec![COSEAlgorithm::EDDSA, COSEAlgorithm::ES256]);
    let mut bridge = authenticator(&["EdDSA"], true, false, true);
    let (ceremony, options) = offering.start_registration(&rp(), &USER).unwrap();
    let response = bridge.register(&options).unwrap();
    let failure = offering.finish_registration(&rp(), &ceremony, &USER, &response).err().unwrap();
    assert!(matches!(failure, RegistrationFailure::Invalid(_)), "{failure:?}");
    println!("EdDSA registration refused: {failure:?}");
}

#[test]
fn ml_dsa_cannot_be_offered_because_webauthn_rs_core_has_no_such_algorithm() {
    for id in [-48_i128, -49, -50] {
        assert!(COSEAlgorithm::try_from(id).is_err(), "COSE algorithm {id}");
    }
}

#[derive(serde::Deserialize)]
struct Fixture {
    label: String,
    passkey: Passkey,
    authentication: FixtureAuthentication,
}

#[derive(serde::Deserialize)]
struct FixtureAuthentication {
    challenge: String,
    response: PublicKeyCredential,
}

fn verify_fixture(fixture: &Fixture) -> Result<(), VerifyFailure> {
    use passkeys_spike::store::{Ceremony, PasskeyChallenge, PasskeyChallengeStore};
    let service = PasskeyService::new(
        MemoryPasskeyStore::with(vec![fixture.passkey.clone()]),
        MemoryPasskeyChallengeStore::default(),
        vec![COSEAlgorithm::ES256],
    );
    service.challenges.put(
        "fixture",
        PasskeyChallenge {
            challenge: fixture.authentication.challenge.clone(),
            ceremony: Ceremony::Authentication,
            rp_id: fixture.passkey.rp_id.clone(),
            user_id: None,
            expires_at: u64::MAX,
        },
    );
    service
        .finish_authentication(&rp(), "fixture", &fixture.authentication.response, None)
        .map(|_| ())
}

#[test]
fn passkeys_registered_by_the_typescript_service_verify_in_rust() {
    let fixtures: Vec<Fixture> =
        serde_json::from_str(include_str!("../fixtures/typescript-passkeys.json")).unwrap();
    let outcomes: Vec<(String, Result<(), VerifyFailure>)> =
        fixtures.iter().map(|f| (f.label.clone(), verify_fixture(f))).collect();
    for (label, outcome) in &outcomes {
        println!("{label}: {outcome:?}");
    }
    let ok = |label: &str| outcomes.iter().any(|(l, o)| l == label && o.is_ok());
    assert!(ok("es256-synced"));
    assert!(ok("es256-security-key"));
    assert!(!ok("eddsa-synced"));
    assert!(!ok("ml-dsa-44-synced"));
}

#[test]
fn the_high_level_passkey_type_can_be_built_from_a_stored_row() {
    let fixtures: Vec<Fixture> =
        serde_json::from_str(include_str!("../fixtures/typescript-passkeys.json")).unwrap();
    let credential = passkeys_spike::service::credential_from_passkey(&fixtures[0].passkey).unwrap();
    let passkey: webauthn_rs::prelude::Passkey = credential.into();
    assert_eq!(passkey.cred_id().as_ref() as &[u8], credential_id_bytes(&fixtures[0].passkey));
}

fn credential_id_bytes(p: &Passkey) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(&p.credential_id).unwrap()
}
