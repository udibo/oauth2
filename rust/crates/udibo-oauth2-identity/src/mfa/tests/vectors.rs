//! `conformance/vectors/totp.json` and `recovery-codes.json`.

use std::num::{NonZeroU32, NonZeroUsize};
use std::time::{Duration, UNIX_EPOCH};

use serde_json::Value;

use crate::mfa::*;

fn load(name: &str) -> Value {
    let path = format!(
        "{}/../../../conformance/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn from_hex(hex: &str) -> Vec<u8> {
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn totp_json() {
    let file = load("totp.json");
    let cases = file["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let bytes;
        let key = match case["secret_hex"].as_str() {
            Some(hex) => {
                bytes = from_hex(hex);
                TotpKey::Bytes(&bytes)
            }
            None => TotpKey::Base32(case["secret_base32"].as_str().unwrap()),
        };
        let algorithm = match case["algorithm"].as_str().unwrap() {
            "SHA-1" => TotpAlgorithm::Sha1,
            "SHA-256" => TotpAlgorithm::Sha256,
            "SHA-512" => TotpAlgorithm::Sha512,
            other => panic!("{name}: unknown algorithm {other}"),
        };
        let settings = TotpSettings::default()
            .with_algorithm(algorithm)
            .with_digits(NonZeroU32::new(case["digits"].as_u64().unwrap() as u32).unwrap())
            .with_period_seconds(
                NonZeroU32::new(case["period_seconds"].as_u64().unwrap() as u32).unwrap(),
            );
        let at = UNIX_EPOCH + Duration::from_secs(case["time"].as_u64().unwrap());
        let expected = case["code"].as_str().unwrap();
        assert_eq!(
            generate_totp_code(key, at, &settings).unwrap(),
            expected,
            "{name}"
        );
        assert!(
            matches!(
                verify_totp_code(key, expected, at, &settings, 0).unwrap(),
                TotpVerification::Valid { .. }
            ),
            "{name}"
        );
    }
}

#[test]
fn recovery_codes_json() {
    let file = load("recovery-codes.json");
    let length = file["normalized_length"].as_u64().unwrap() as usize;
    assert_eq!(length, RECOVERY_CODE_LENGTH);
    for case in file["cases"].as_array().unwrap() {
        let input = case["input"].as_str().unwrap();
        let normalized = case["normalized"].as_str().unwrap();
        assert_eq!(normalize_recovery_code(input), normalized, "{input}");
        assert_eq!(normalized.len(), length);
        assert_eq!(
            hash_recovery_code(input),
            case["hash"].as_str().unwrap(),
            "{input}"
        );
    }
    let alphabet = file["alphabet"].as_str().unwrap();
    for code in generate_recovery_codes(NonZeroUsize::new(50).unwrap()).codes {
        let code = code.expose_secret();
        let (first, second) = code.split_once('-').unwrap();
        assert_eq!((first.len(), second.len()), (8, 8), "{code}");
        assert!(
            format!("{first}{second}")
                .chars()
                .all(|c| alphabet.contains(c)),
            "{code}"
        );
    }
}
