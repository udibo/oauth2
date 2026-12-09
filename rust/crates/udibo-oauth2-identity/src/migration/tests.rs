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
fn verifies_passlib_pbkdf2_hashes_whose_salt_and_checksum_write_dot_for_plus() {
    let verifier = Pbkdf2Verifier::new();
    for (password, phc) in [
        (
            "password",
            "$pbkdf2-sha256$6400$0ZrzXitFSGltTQnBWOsdAw$Y11AchqV4b0sUisdZd0Xr97KWoymNE0LNNrnEgY4H9M",
        ),
        (
            "correct horse battery staple",
            "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        ),
        (
            "correct horse battery staple",
            "$pbkdf2-sha512$25000$ep1XkerBkkQ9nEqf2h7GMA$OHC.QKuoWT.0XCH3ZICo1XISuV8XWl0/QCT9n37aobxKzOdjc1zmFFVaM0XiKLGJcOV8vojkMdu6SrOpqMcH7Q",
        ),
        (
            "correct horse battery staple",
            "$pbkdf2$131000$wReUNvFYXAr3uXZKEzChSw$o/M4.bR5yaQYiGcm4royyrwt4ds",
        ),
    ] {
        assert!(verifier.can_verify(phc), "{phc}");
        assert!(verify(&verifier, password, phc), "{phc}");
        assert!(!verify(&verifier, "wrong password", phc), "{phc}");
    }
}

#[test]
fn declines_a_passlib_shaped_hash_with_malformed_rounds_digest_fields_or_checksum() {
    let verifier = Pbkdf2Verifier::new();
    for phc in [
        "$pbkdf2-sha256$029000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        "$pbkdf2-sha256$0$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        "$pbkdf2-sha256$2000001$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        "$pbkdf2-md5$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk$extra",
        "$pbkdf2-sha256$29000$SZSoUP6jfHby643xqaMirQ$lQYce7EF",
        "$pbkdf2-sha256$29000$abcde$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
        "$pbkdf2-sha256$29000$SZSo+P6jfHby643xqaMirQ$lQYce7EFbPfKzaWl0P9GSpxGWgf/q.JdOsI9TE6/chk",
    ] {
        assert!(!verifier.can_verify(phc), "{phc}");
        assert!(!verify(&verifier, DJANGO_PASSWORD, phc), "{phc}");
    }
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
        "pbkdf2_sha256$1000000$saltysaltZ12${}",
        checksum(64)
    )));
    assert!(!verifier.can_verify(&format!(
        "pbkdf2_sha256$1000001$saltysaltZ12${}",
        checksum(64)
    )));
    assert!(verifier.can_verify(&format!(
        "pbkdf2_sha256$2000000$saltysaltZ12${}",
        checksum(32)
    )));
    assert!(!verifier.can_verify(&format!(
        "pbkdf2_sha256$2000001$saltysaltZ12${}",
        checksum(32)
    )));
    assert!(
        !verifier.can_verify(&format!("pbkdf2_sha1$500001$saltysaltZ12${}", checksum(64))),
        "a SHA-1 checksum of 64 bytes is four derives"
    );
}

#[test]
fn counts_a_sha512_iteration_as_two_and_a_sha1_iteration_as_one() {
    let verifier = Pbkdf2Verifier::new();
    assert!(verifier.can_verify(&format!(
        "pbkdf2_sha512$1000000$saltysaltZ12${}",
        checksum(64)
    )));
    assert!(!verifier.can_verify(&format!(
        "pbkdf2_sha512$1000001$saltysaltZ12${}",
        checksum(64)
    )));
    assert!(verifier.can_verify(&format!(
        "pbkdf2_sha1$2000000$saltysaltZ12${}",
        checksum(20)
    )));
    assert!(!verifier.can_verify(&format!(
        "pbkdf2_sha1$2000001$saltysaltZ12${}",
        checksum(20)
    )));
    assert!(verifier.can_verify(&format!("pbkdf2_sha1$666666$saltysaltZ12${}", checksum(60))));
    assert!(!verifier.can_verify(&format!("pbkdf2_sha1$666667$saltysaltZ12${}", checksum(60))));
}

#[test]
fn verifies_django_60_and_main_default_iterations() {
    let verifier = Pbkdf2Verifier::new();
    for phc in [
        "pbkdf2_sha256$1200000$saltysaltZ12$C9Ifu/vf0K7rJtbR8AmpoVjsmuYPx6DNvrPlgF9JKWc=",
        "pbkdf2_sha256$1800000$saltysaltZ12$0KmWmJyDys3Z8//2oLAh7w4d3jPTAc+YCm331V4cTxI=",
    ] {
        assert!(verify(&verifier, DJANGO_PASSWORD, phc), "{phc}");
    }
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

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
fn legacy_vectors(format: &str) -> Vec<(String, String, String, bool)> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../../conformance/vectors/legacy-password-hashes.json"
    );
    let vectors: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    vectors[format]
        .as_array()
        .unwrap()
        .iter()
        .map(|case| {
            (
                case["name"].as_str().unwrap().to_owned(),
                case["password"].as_str().unwrap().to_owned(),
                case["hash"].as_str().unwrap().to_owned(),
                case["matches"].as_bool().unwrap(),
            )
        })
        .collect()
}

#[cfg(any(feature = "argon2", feature = "bcrypt", feature = "scrypt"))]
fn passes_legacy_vectors(verifier: &dyn LegacyPasswordVerifier, format: &str) {
    let cases = legacy_vectors(format);
    assert!(!cases.is_empty());
    for (name, password, hash, matches) in cases {
        assert!(verifier.can_verify(&hash), "{format} {name}: recognized");
        assert_eq!(
            verify(verifier, &password, &hash),
            matches,
            "{format} {name}"
        );
    }
}

#[cfg(feature = "bcrypt")]
mod bcrypt {
    use super::*;

    const HASH: &str = "$2b$04$abcdefghijklmnopqrstuughE8Ev8uGFaUgY2cNEySvxngrb/Jzdm";

    #[test]
    fn passes_the_shared_vectors() {
        passes_legacy_vectors(&BcryptVerifier::new(), "bcrypt");
    }

    #[test]
    fn refuses_a_check_past_the_concurrency_limit() {
        let verifier = BcryptVerifier::new().with_max_concurrent(1);
        let shared = verifier.clone();
        let held = verifier.slots.take("held").unwrap();
        assert!(block_on(verifier.verify("wrong", HASH)).is_err());
        assert!(block_on(shared.verify("wrong", HASH)).is_err());
        drop(held);
        assert!(!block_on(shared.verify("wrong", HASH)).unwrap());
    }

    #[test]
    fn declines_without_a_slot_when_the_hash_is_not_recognized() {
        let verifier = BcryptVerifier::new().with_max_concurrent(1);
        let _held = verifier.slots.take("held").unwrap();
        assert!(!block_on(verifier.verify("wrong", "$unknown$x")).unwrap());
    }

    #[test]
    #[should_panic(expected = "at least 1")]
    fn refuses_a_zero_concurrency_limit() {
        let _ = BcryptVerifier::new().with_max_concurrent(0);
    }

    #[test]
    fn has_a_default_id() {
        assert_eq!(BcryptVerifier::new().id(), "bcrypt");
        assert_eq!(BcryptVerifier::new().with_id("devise").id(), "devise");
    }

    #[test]
    fn declines_2x_malformed_and_out_of_range_hashes() {
        let verifier = BcryptVerifier::new();
        for hash in [
            HASH.replacen("$2b$", "$2x$", 1),
            HASH.replacen("$2b$", "$2c$", 1),
            HASH.replacen("$04$", "$03$", 1),
            HASH.replacen("$04$", "$16$", 1),
            HASH.replacen("$04$", "$4a$", 1),
            HASH.replacen("$04$", "$+4$", 1),
            HASH[..59].to_owned(),
            format!("{HASH}a"),
            HASH.replacen('h', "!", 1),
            HASH.replacen('h', "é", 1),
            format!("pbkdf2_sha256${HASH}"),
            String::new(),
        ] {
            assert!(!verifier.can_verify(&hash), "{hash}");
            assert!(!verify(&verifier, "password", &hash), "{hash}");
        }
    }

    #[test]
    fn caps_the_cost() {
        let cost_15 = HASH.replacen("$04$", "$15$", 1);
        let cost_16 = HASH.replacen("$04$", "$16$", 1);
        assert!(BcryptVerifier::new().can_verify(&cost_15));
        assert!(!BcryptVerifier::new().can_verify(&cost_16));
        assert!(BcryptVerifier::new().with_max_cost(16).can_verify(&cost_16));
        assert!(
            !BcryptVerifier::new()
                .with_max_cost(4)
                .can_verify(&HASH.replacen("$04$", "$05$", 1))
        );
    }

    #[test]
    #[should_panic(expected = "bcrypt max cost must be from 4 to 31")]
    fn refuses_a_max_cost_over_31() {
        let _ = BcryptVerifier::new().with_max_cost(32);
    }

    #[test]
    fn declines_a_salt_whose_spare_bits_are_set() {
        let hash = "$2b$04$abcdefghijklmnopqrstuvghE8Ev8uGFaUgY2cNEySvxngrb/Jzdm";
        assert!(!verify(&BcryptVerifier::new(), "password", hash));
    }
}

#[cfg(feature = "argon2")]
mod argon2 {
    use super::*;

    const HASH: &str =
        "$argon2id$v=19$m=65536,t=2,p=1$c29tZXNhbHQ$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc";

    #[test]
    fn passes_the_shared_vectors() {
        passes_legacy_vectors(&Argon2Verifier::new(), "argon2");
    }

    #[test]
    fn refuses_a_check_past_the_concurrency_limit() {
        let verifier = Argon2Verifier::new().with_max_concurrent(1);
        let shared = verifier.clone();
        let held = verifier.slots.take("held").unwrap();
        assert!(block_on(verifier.verify("wrong", HASH)).is_err());
        assert!(block_on(shared.verify("wrong", HASH)).is_err());
        drop(held);
        assert!(!block_on(shared.verify("wrong", HASH)).unwrap());
    }

    #[test]
    fn declines_without_a_slot_when_the_hash_is_not_recognized() {
        let verifier = Argon2Verifier::new().with_max_concurrent(1);
        let _held = verifier.slots.take("held").unwrap();
        assert!(!block_on(verifier.verify("wrong", "$unknown$x")).unwrap());
    }

    #[test]
    #[should_panic(expected = "at least 1")]
    fn refuses_a_zero_concurrency_limit() {
        let _ = Argon2Verifier::new().with_max_concurrent(0);
    }

    #[test]
    fn has_a_default_id() {
        assert_eq!(Argon2Verifier::new().id(), "argon2");
        assert_eq!(Argon2Verifier::new().with_id("argon2id").id(), "argon2id");
    }

    #[test]
    fn declines_unknown_ids_versions_and_parameters() {
        let verifier = Argon2Verifier::new();
        for hash in [
            HASH.replacen("argon2id", "argon2x", 1),
            HASH.replacen("v=19", "v=18", 1),
            HASH.replacen("m=65536,t=2,p=1", "m=65536,t=2", 1),
            HASH.replacen("m=65536,t=2,p=1", "m=65536,t=2,p=1,keyid=8PDw8A", 1),
            HASH.replacen("m=65536,t=2,p=1", "m=65536,t=2,p=1,data=Dw8PDw8P", 1),
            HASH.replacen("m=65536,t=2,p=1", "m=65536,t=2,q=1", 1),
            HASH.replacen("m=65536", "m=+65536", 1),
            HASH.replacen("m=65536", "m=", 1),
            HASH.replacen("t=2", "t=0", 1),
            HASH.replacen("p=1", "p=0", 1),
            HASH.replacen("m=65536", "m=7", 1),
            HASH.replacen("m=65536", "m=99999999999", 1),
            HASH.replacen("$c29tZXNhbHQ$", "$c2FsdA$", 1),
            HASH.replacen("$c29tZXNhbHQ$", "$$", 1),
            HASH.replacen(
                "$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc",
                "$CTFhFdXPJO1aFaMaO6Mm",
                1,
            ),
            HASH.replacen("$CTFhFdXPJO1aFaMaO6Mm5c8y7cJHAph8ArZWb2GRPPc", "", 1),
            format!("{HASH}{}", "A".repeat(2048)),
        ] {
            assert!(!verifier.can_verify(&hash), "{hash}");
            assert!(!verify(&verifier, "password", &hash), "{hash}");
        }
    }

    #[test]
    fn declines_lenient_phc_forms() {
        let verifier = Argon2Verifier::new();
        assert!(verifier.can_verify(HASH));
        assert!(verifier.can_verify(&HASH.replacen("m=65536,t=2,p=1", "t=2,p=1,m=65536", 1)));
        for hash in [
            format!("{HASH}$extra"),
            HASH.replacen("m=65536,t=2,p=1", "m=1,t=2,p=1,m=65536", 1),
            HASH.replacen("m=65536,t=2,p=1", "m=65536,t=2,p=1,junk", 1),
            HASH.replacen("v=19", "v=+19", 1),
            HASH.replacen("v=19", "v=019", 1),
            HASH.replacen("m=65536", "m=065536", 1),
            HASH.replacen("c29tZXNhbHQ", "c29tZXNhbHQ=", 1),
            HASH.replacen("c29tZXNhbHQ", &phc_salt(1100), 1),
        ] {
            assert!(!verifier.can_verify(&hash), "{hash}");
        }
    }

    #[test]
    fn caps_memory_passes_and_lanes() {
        let verifier = Argon2Verifier::new();
        assert!(verifier.can_verify(&HASH.replacen("m=65536", "m=262144", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("m=65536", "m=262145", 1)));
        assert!(verifier.can_verify(&HASH.replacen("t=2", "t=10", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("t=2", "t=11", 1)));
        assert!(verifier.can_verify(&HASH.replacen("p=1", "p=16", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("p=1", "p=17", 1)));
        assert!(
            !Argon2Verifier::new()
                .with_max_memory_kib(65535)
                .can_verify(HASH)
        );
        assert!(
            !Argon2Verifier::new()
                .with_max_iterations(1)
                .can_verify(HASH)
        );
        let lanes = HASH.replacen("p=1", "p=2", 1);
        assert!(
            !Argon2Verifier::new()
                .with_max_parallelism(1)
                .can_verify(&lanes)
        );
    }
}

#[cfg(feature = "scrypt")]
mod scrypt {
    use super::*;

    const HASH: &str =
        "$scrypt$ln=10,r=8,p=1$TmFDbC1zYWx0LTE2Ynl0ZQ$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk";

    #[test]
    fn passes_the_shared_vectors() {
        passes_legacy_vectors(&ScryptVerifier::new(), "scrypt");
    }

    #[test]
    fn refuses_a_check_past_the_concurrency_limit() {
        let verifier = ScryptVerifier::new().with_max_concurrent(1);
        let shared = verifier.clone();
        let held = verifier.slots.take("held").unwrap();
        assert!(block_on(verifier.verify("wrong", HASH)).is_err());
        assert!(block_on(shared.verify("wrong", HASH)).is_err());
        drop(held);
        assert!(!block_on(shared.verify("wrong", HASH)).unwrap());
    }

    #[test]
    fn declines_without_a_slot_when_the_hash_is_not_recognized() {
        let verifier = ScryptVerifier::new().with_max_concurrent(1);
        let _held = verifier.slots.take("held").unwrap();
        assert!(!block_on(verifier.verify("wrong", "$unknown$x")).unwrap());
    }

    #[test]
    #[should_panic(expected = "at least 1")]
    fn refuses_a_zero_concurrency_limit() {
        let _ = ScryptVerifier::new().with_max_concurrent(0);
    }

    #[test]
    fn has_a_default_id() {
        assert_eq!(ScryptVerifier::new().id(), "scrypt");
        assert_eq!(ScryptVerifier::new().with_id("firebase").id(), "firebase");
    }

    #[test]
    fn declines_unknown_ids_versions_and_parameters() {
        let verifier = ScryptVerifier::new();
        for hash in [
            HASH.replacen("$scrypt$", "$scrypt2$", 1),
            HASH.replacen("$scrypt$", "$scrypt$v=1$", 1),
            HASH.replacen("ln=10,r=8,p=1", "ln=10,r=8", 1),
            HASH.replacen("ln=10,r=8,p=1", "ln=10,r=8,p=1,x=1", 1),
            HASH.replacen("ln=10,r=8,p=1", "n=1024,r=8,p=1", 1),
            HASH.replacen("ln=10", "ln=0", 1),
            HASH.replacen("ln=10", "ln=64", 1),
            HASH.replacen("r=8", "r=0", 1),
            HASH.replacen("p=1", "p=0", 1),
            HASH.replacen("r=8", "r=-8", 1),
            HASH.replacen(
                "$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk",
                "$mY+0WQT2BY9S6u9B7FUL",
                1,
            ),
            HASH.replacen("$mY+0WQT2BY9S6u9B7FUL4OzBDML77wSrkQ0E4kT87Qk", "", 1),
            format!("{HASH}{}", "A".repeat(2048)),
        ] {
            assert!(!verifier.can_verify(&hash), "{hash}");
            assert!(!verify(&verifier, "password", &hash), "{hash}");
        }
    }

    #[test]
    fn declines_block_size_times_parallelism_of_2_pow_30_without_panicking() {
        let verifier = ScryptVerifier::new()
            .with_max_memory_bytes(u64::MAX)
            .with_max_parallelism(u32::MAX);
        let hash = HASH.replacen("ln=10,r=8,p=1", "ln=1,r=2147483648,p=2", 1);
        assert!(!verifier.can_verify(&hash));
        assert!(!verify(&verifier, "password", &hash));
        let hash = HASH.replacen("ln=10,r=8,p=1", "ln=1,r=536870912,p=2", 1);
        assert!(!verifier.can_verify(&hash));
    }

    #[test]
    fn declines_lenient_phc_forms() {
        let verifier = ScryptVerifier::new();
        assert!(verifier.can_verify(HASH));
        for hash in [
            format!("{HASH}$extra"),
            HASH.replacen("ln=10,r=8,p=1", "ln=10,r=8,p=1,ln=10", 1),
            HASH.replacen("ln=10,r=8,p=1", "ln=10,r=8,p=1,junk", 1),
            HASH.replacen("ln=10", "ln=010", 1),
            HASH.replacen("TmFDbC1zYWx0LTE2Ynl0ZQ", "TmFDbC1zYWx0LTE2Ynl0ZQ==", 1),
            HASH.replacen("TmFDbC1zYWx0LTE2Ynl0ZQ", &phc_salt(1100), 1),
        ] {
            assert!(!verifier.can_verify(&hash), "{hash}");
        }
    }

    #[test]
    fn caps_memory_and_parallelism() {
        let verifier = ScryptVerifier::new();
        assert!(verifier.can_verify(&HASH.replacen("ln=10", "ln=17", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("ln=10", "ln=18", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("ln=10,r=8,p=1", "ln=1,r=1048576,p=4", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("ln=10,r=8,p=1", "ln=1,r=524289,p=1", 1)));
        assert!(verifier.can_verify(&HASH.replacen("ln=10,r=8,p=1", "ln=1,r=524288,p=1", 1)));
        assert!(
            !verifier.can_verify(
                &HASH
                    .replacen("r=8", "r=4294967295", 1)
                    .replacen("ln=10", "ln=63", 1)
            )
        );
        assert!(verifier.can_verify(&HASH.replacen("p=1", "p=4", 1)));
        assert!(!verifier.can_verify(&HASH.replacen("p=1", "p=5", 1)));
        assert!(
            !ScryptVerifier::new()
                .with_max_memory_bytes(1024 * 1024 - 1)
                .can_verify(HASH)
        );
        let parallel = HASH.replacen("p=1", "p=2", 1);
        assert!(
            !ScryptVerifier::new()
                .with_max_parallelism(1)
                .can_verify(&parallel)
        );
    }
}
