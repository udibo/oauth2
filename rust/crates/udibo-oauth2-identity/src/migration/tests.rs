use futures_executor::block_on;

use super::*;
use crate::encoding::hex;

const DJANGO_PASSWORD: &str = "correct horse battery staple";
const DJANGO_HASH: &str =
    "pbkdf2_sha256$100000$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=";
const PHC_HASH: &str =
    "$pbkdf2-sha256$i=100000$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ";

fn verify(verifier: &dyn LegacyPasswordVerifier, password: &str, phc: &str) -> bool {
    block_on(verifier.verify(password, phc)).unwrap()
}

fn base64(bytes: &[u8]) -> String {
    let url = udibo_oauth2::crypto::base64url_encode(bytes);
    let mut standard = url.replace('-', "+").replace('_', "/");
    while !standard.len().is_multiple_of(4) {
        standard.push('=');
    }
    standard
}

fn checksum(bytes: usize) -> String {
    base64(&vec![7u8; bytes])
}

fn phc_salt(bytes: usize) -> String {
    base64(&vec![3u8; bytes]).trim_end_matches('=').to_owned()
}

#[test]
fn has_a_default_id() {
    assert_eq!(Pbkdf2Verifier::new().id(), "pbkdf2");
    assert_eq!(Pbkdf2Verifier::new().with_id("django").id(), "django");
}

#[test]
fn verifies_django_and_phc_hashes() {
    let verifier = Pbkdf2Verifier::new();
    assert!(verifier.can_verify(DJANGO_HASH));
    assert!(verify(&verifier, DJANGO_PASSWORD, DJANGO_HASH));
    assert!(!verify(&verifier, "wrong password", DJANGO_HASH));
    assert!(verifier.can_verify(PHC_HASH));
    assert!(verify(&verifier, DJANGO_PASSWORD, PHC_HASH));
    assert!(!verify(&verifier, "nope", PHC_HASH));
}

#[test]
fn declines_malformed_or_foreign_hashes() {
    let verifier = Pbkdf2Verifier::new();
    for phc in [
        "$2b$12$abcdefghijklmnopqrstuv",
        "pbkdf2_sha256$notanumber$salt$aGFzaA==",
        "pbkdf2_sha256$100000$salt",
        "pbkdf2_md5$1000$salt$aGFzaA==",
        "plaintext",
        "",
        "garbage",
        "pbkdf2_sha256$100000$saltysaltZ12$",
        "pbkdf2_sha256$100000$saltysaltZ12$aGFzaGhhc2g=",
        "pbkdf2_sha256$99999999999$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
        "pbkdf2_sha256$1.5$saltysaltZ12$EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=",
        "$pbkdf2-sha256$i=$AQIDBAUGBwgJCgsMDQ4PEA$ftOFRW9rEf44G4LTTpOER237yEdk9NMG/2LcdIRmFaQ",
    ] {
        assert!(!verifier.can_verify(phc), "{phc}");
        assert!(!verify(&verifier, DJANGO_PASSWORD, phc), "{phc}");
    }
}

#[test]
fn reads_iterations_as_javascript_number_does() {
    let verifier = Pbkdf2Verifier::new();
    let hash = "EQSwFOiYCoPexswCmQxKexbKLdLHxTCke89Wx+gNvTs=";
    for iterations in [" 100000", "1e5", "0x186a0"] {
        let phc = format!("pbkdf2_sha256${iterations}$saltysaltZ12${hash}");
        assert!(verify(&verifier, DJANGO_PASSWORD, &phc), "{iterations}");
    }
    let rounds = PHC_HASH.replace("i=100000", "rounds=100000");
    assert!(verify(&verifier, DJANGO_PASSWORD, &rounds));
}

#[test]
fn bounds_iterations_times_checksum_blocks() {
    let verifier = Pbkdf2Verifier::new();
    let two_blocks = "pbkdf2_sha256$10000$saltysaltZ12$myf3HCKYVTXlQiydhRgZfqamHh4J5MC4Fq/niwz1p2AthXMiNhbwR4j+ShYqp+W62ERNMvkCfny5/zDwKznLlw==";
    assert!(verifier.can_verify(two_blocks));
    assert!(verify(&verifier, DJANGO_PASSWORD, two_blocks));
    assert!(verifier.can_verify(&format!(
        "pbkdf2_sha256$500000$saltysaltZ12${}",
        checksum(64)
    )));
    assert!(!verifier.can_verify(&format!(
        "pbkdf2_sha256$500001$saltysaltZ12${}",
        checksum(64)
    )));
    assert!(
        !verifier.can_verify(&format!(
            "pbkdf2_sha1$1000000$saltysaltZ12${}",
            checksum(64)
        )),
        "a SHA-1 checksum of 64 bytes is four derives"
    );
}

#[test]
fn declines_long_checksums_salts_and_strings() {
    let verifier = Pbkdf2Verifier::new();
    for phc in [
        format!("pbkdf2_sha256$1$saltysaltZ12${}", checksum(65)),
        format!("$pbkdf2-sha256$i=1${}${}", phc_salt(1025), checksum(32)),
        format!("pbkdf2_sha256$1${}${}", "s".repeat(1025), checksum(32)),
        format!("pbkdf2_sha256$1$saltysaltZ12${}", "A".repeat(2020)),
        format!("$pbkdf2-sha256$i=1${}${}", "A".repeat(2030), "A".repeat(43)),
    ] {
        assert!(!verifier.can_verify(&phc), "{}", &phc[..40]);
        assert!(!verify(&verifier, DJANGO_PASSWORD, &phc));
    }
    assert!(verifier.can_verify(&format!(
        "$pbkdf2-sha256$i=1${}${}",
        phc_salt(1024),
        checksum(32)
    )));
}

#[test]
fn parses_phc_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/phc.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    for case in vectors["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let parsed = parse_phc(input);
        let expected = &case["result"];
        if expected.is_null() {
            assert_eq!(parsed, None, "{input}");
            continue;
        }
        let parsed = parsed.unwrap_or_else(|| panic!("{input} must parse"));
        assert_eq!(parsed.id, expected["id"].as_str().unwrap(), "{input}");
        assert_eq!(
            parsed.version,
            expected["version"]
                .as_u64()
                .map(|v| u32::try_from(v).unwrap())
        );
        let params: IndexMap<String, String> = expected["params"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_owned()))
            .collect();
        assert_eq!(parsed.params, params, "{input}");
        assert_eq!(
            parsed.salt.as_deref().map(hex),
            expected["salt_hex"].as_str().map(str::to_owned),
            "{input}"
        );
        assert_eq!(
            parsed.hash.as_deref().map(hex),
            expected["hash_hex"].as_str().map(str::to_owned),
            "{input}"
        );
    }
}

#[test]
fn parses_phc_strings_as_typescript_does() {
    let parsed = parse_phc("$scrypt$c29tZXNhbHQ$c29tZWhhc2g").unwrap();
    assert_eq!(parsed.version, None);
    assert!(parsed.params.is_empty());
    assert_eq!(parsed.salt.as_deref(), Some(&b"somesalt"[..]));
    assert_eq!(parsed.hash.as_deref(), Some(&b"somehash"[..]));
    for input in ["not-a-phc-string", "", "$", "$argon2id$v=abc$c2FsdA"] {
        assert_eq!(parse_phc(input), None, "{input:?}");
    }
    let padded = parse_phc("$scrypt$c2FsdA==$aGFzaA").unwrap();
    assert_eq!(
        padded.params.get("c2FsdA").map(String::as_str),
        Some("="),
        "a padded salt with no params field reads as params, as in TypeScript"
    );
    assert_eq!(padded.salt.as_deref(), Some(&b"hash"[..]));
}

struct Bcryptish;

#[async_trait]
impl LegacyPasswordVerifier for Bcryptish {
    fn id(&self) -> &str {
        "bcrypt"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("$2")
    }

    async fn verify(&self, password: &str, _phc: &str) -> Result<bool, PasswordNotCheckedError> {
        Ok(password == "secret")
    }
}

struct Unchecked;

#[async_trait]
impl LegacyPasswordVerifier for Unchecked {
    fn id(&self) -> &str {
        "remote"
    }

    fn can_verify(&self, phc: &str) -> bool {
        phc.starts_with("remote$")
    }

    async fn verify(&self, _password: &str, _phc: &str) -> Result<bool, PasswordNotCheckedError> {
        Err(PasswordNotCheckedError::new("budget spent"))
    }
}

fn verifiers() -> Vec<Arc<dyn LegacyPasswordVerifier>> {
    vec![Arc::new(Pbkdf2Verifier::new()), Arc::new(Bcryptish)]
}

#[test]
fn selects_the_verifier_whose_can_verify_matches() {
    let verifiers = verifiers();
    assert_eq!(
        find_legacy_verifier(&verifiers, DJANGO_HASH).map(|v| v.id()),
        Some("pbkdf2")
    );
    assert_eq!(
        find_legacy_verifier(&verifiers, "$2b$12$xyz").map(|v| v.id()),
        Some("bcrypt")
    );
    assert!(find_legacy_verifier(&verifiers, "$argon2id$x").is_none());
}

#[test]
fn verify_legacy_password_routes_to_the_matching_verifier() {
    let verifiers = verifiers();
    assert!(
        block_on(verify_legacy_password(
            &verifiers,
            DJANGO_PASSWORD,
            DJANGO_HASH
        ))
        .unwrap()
    );
    assert!(block_on(verify_legacy_password(&verifiers, "secret", "$2b$12$x")).unwrap());
    assert!(!block_on(verify_legacy_password(&verifiers, "nope", "$2b$12$x")).unwrap());
    assert!(
        !block_on(verify_legacy_password(
            &verifiers,
            "any",
            "$scrypt$ln=16$c2FsdA$aGFzaA"
        ))
        .unwrap(),
        "scrypt is bring-your-own"
    );
}

#[test]
fn verify_legacy_password_passes_on_a_password_that_was_not_checked() {
    let verifiers: Vec<Arc<dyn LegacyPasswordVerifier>> = vec![Arc::new(Unchecked)];
    assert_eq!(
        block_on(verify_legacy_password(&verifiers, "secret", "remote$x")),
        Err(PasswordNotCheckedError::new("budget spent"))
    );
    assert_eq!(
        PasswordNotCheckedError::default().to_string(),
        "password not checked"
    );
}
