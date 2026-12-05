use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD;
use futures_executor::block_on;
use serde_json::Value;
use udibo_oauth2::crypto::{PublicKeyAlgorithm, VerifyingKey, base64url_decode};
use udibo_oauth2::models::SigningAlgorithm;

use super::*;
use crate::test_support::ManualClock;

const TEAM_ID: &str = "ABCDE12345";
const KEY_ID: &str = "KEY1234567";
const CLIENT_ID: &str = "com.example.web";
const P384_OID: &[u8] = &[0x2b, 0x81, 0x04, 0x00, 0x22];

fn tlv(tag: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    match contents.len() {
        length @ 0..0x80 => out.push(u8::try_from(length).unwrap()),
        length @ 0x80..0x100 => out.extend([0x81, u8::try_from(length).unwrap()]),
        length => out.extend([0x82, (length >> 8) as u8, (length & 0xff) as u8]),
    }
    out.extend_from_slice(contents);
    out
}

fn jwk_bytes(jwk: &Map<String, Value>, name: &str) -> Vec<u8> {
    base64url_decode(jwk[name].as_str().unwrap()).unwrap()
}

/// A PKCS#8 `.p8` PEM for `key` (an EC signing key), as Apple issues them.
pub(crate) fn p8_pem(key: &SigningKey, with_public: bool) -> String {
    let jwk = key.to_jwk().unwrap();
    let mut ec_key = [tlv(0x02, &[1]), tlv(0x04, &jwk_bytes(&jwk, "d"))].concat();
    if with_public {
        let point = [vec![0, 4], jwk_bytes(&jwk, "x"), jwk_bytes(&jwk, "y")].concat();
        ec_key.extend(tlv(0xa1, &tlv(0x03, &point)));
    }
    let algorithm = [tlv(0x06, EC_PUBLIC_KEY_OID), tlv(0x06, P256_OID)].concat();
    let info = tlv(
        0x30,
        &[
            tlv(0x02, &[0]),
            tlv(0x30, &algorithm),
            tlv(0x04, &tlv(0x30, &ec_key)),
        ]
        .concat(),
    );
    let body = STANDARD.encode(info);
    let lines: Vec<&str> = body
        .as_bytes()
        .chunks(64)
        .map(|chunk| std::str::from_utf8(chunk).unwrap())
        .collect();
    format!(
        "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----",
        lines.join("\n")
    )
}

fn p256() -> SigningKey {
    SigningKey::generate(SigningAlgorithm::Es256).unwrap()
}

fn options(pem: String) -> AppleClientSecretOptions {
    AppleClientSecretOptions::new(TEAM_ID, KEY_ID, CLIENT_ID, pem)
}

fn decode_segment(segment: &str) -> Map<String, Value> {
    serde_json::from_slice(&base64url_decode(segment).unwrap()).unwrap()
}

fn configuration_error(options: &AppleClientSecretOptions) -> ExternalAuthError {
    let error = generate_apple_client_secret(options).expect_err("refused");
    assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
    error
}

fn at(seconds: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(seconds)
}

mod generate {
    use super::*;

    #[test]
    fn signs_an_es256_jwt_with_the_header_and_claims_apple_expects_verifiable_by_the_public_key() {
        let key = p256();
        let clock = ManualClock::new();
        let jwt =
            generate_apple_client_secret(&options(p8_pem(&key, true)).with_clock(clock)).unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        let [header_part, payload_part, signature_part] = parts.as_slice() else {
            panic!("three segments");
        };
        let header = decode_segment(header_part);
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["kid"], KEY_ID);
        let payload = decode_segment(payload_part);
        assert_eq!(payload["iss"], TEAM_ID);
        assert_eq!(payload["sub"], CLIENT_ID);
        assert_eq!(payload["aud"], APPLE_AUDIENCE);
        assert_eq!(payload["iat"], 1_700_000_000);
        assert_eq!(
            payload["exp"],
            1_700_000_000 + DEFAULT_APPLE_CLIENT_SECRET_TTL.as_secs()
        );
        let verifying =
            VerifyingKey::from_jwk(PublicKeyAlgorithm::Es256, key.public_jwk()).unwrap();
        assert!(
            verifying.verify(
                format!("{header_part}.{payload_part}").as_bytes(),
                &base64url_decode(signature_part).unwrap()
            ),
            "signature must verify against the key's public half"
        );
    }

    #[test]
    fn accepts_the_bare_base64_body_without_pem_lines() {
        let pem = p8_pem(&p256(), true);
        let body: String = pem
            .lines()
            .filter(|line| !line.starts_with("-----"))
            .collect();
        assert!(generate_apple_client_secret(&options(body)).is_ok());
    }

    #[test]
    fn rejects_a_ttl_over_apples_six_month_cap_with_a_configuration_error() {
        let error = configuration_error(
            &options(p8_pem(&p256(), true))
                .with_expires_in(APPLE_CLIENT_SECRET_MAX_TTL + Duration::from_secs(1)),
        );
        assert_eq!(error.provider(), "apple");
        assert!(error.message().contains("6 months"));
    }

    #[test]
    fn accepts_a_ttl_of_exactly_the_cap() {
        let secret = generate_apple_client_secret(
            &options(p8_pem(&p256(), true)).with_expires_in(APPLE_CLIENT_SECRET_MAX_TTL),
        );
        assert!(secret.is_ok());
    }

    #[test]
    fn rejects_a_zero_or_fractional_ttl_instead_of_signing_an_unusable_exp() {
        for ttl in [Duration::ZERO, Duration::from_millis(1_500)] {
            let error = configuration_error(&options(p8_pem(&p256(), true)).with_expires_in(ttl));
            assert!(error.message().contains("TTL"));
        }
    }

    #[test]
    fn names_an_empty_team_id_in_a_configuration_error() {
        let pem = p8_pem(&p256(), true);
        let error =
            configuration_error(&AppleClientSecretOptions::new("  ", KEY_ID, CLIENT_ID, pem));
        assert!(error.message().contains("team id"));
    }

    #[test]
    fn names_an_empty_key_id_in_a_configuration_error() {
        let pem = p8_pem(&p256(), true);
        let error =
            configuration_error(&AppleClientSecretOptions::new(TEAM_ID, "", CLIENT_ID, pem));
        assert!(error.message().contains("key id"));
    }

    #[test]
    fn names_an_empty_services_id_in_a_configuration_error() {
        let pem = p8_pem(&p256(), true);
        let error = configuration_error(&AppleClientSecretOptions::new(TEAM_ID, KEY_ID, "", pem));
        assert!(error.message().contains("Services ID"));
    }

    #[test]
    fn signs_with_the_trimmed_ids() {
        let pem = p8_pem(&p256(), true);
        let jwt = generate_apple_client_secret(&AppleClientSecretOptions::new(
            " ABCDE12345 ",
            " KEY1234567\n",
            " com.example.web ",
            pem,
        ))
        .unwrap();
        let parts: Vec<&str> = jwt.split('.').collect();
        assert_eq!(decode_segment(parts[0])["kid"], KEY_ID);
        assert_eq!(decode_segment(parts[1])["iss"], TEAM_ID);
        assert_eq!(decode_segment(parts[1])["sub"], CLIENT_ID);
    }

    #[test]
    fn rejects_a_malformed_private_key_with_a_configuration_error() {
        for pem in [
            "-----BEGIN PRIVATE KEY-----\n@@@not base64@@@\n-----END PRIVATE KEY-----",
            "-----BEGIN PRIVATE KEY-----\n-----END PRIVATE KEY-----",
            "AAAA",
        ] {
            let error = configuration_error(&options(pem.to_owned()));
            assert!(error.message().contains(".p8"), "{}", error.message());
        }
    }

    fn pkcs8(algorithm_oid: &[u8], curve: &[u8], ec_key: &[u8], trailing: &[u8]) -> Vec<u8> {
        let algorithm = [tlv(0x06, algorithm_oid), tlv(0x06, curve)].concat();
        let mut info = tlv(
            0x30,
            &[
                tlv(0x02, &[0]),
                tlv(0x30, &algorithm),
                tlv(0x04, &tlv(0x30, ec_key)),
            ]
            .concat(),
        );
        info.extend_from_slice(trailing);
        info
    }

    fn ec_key(scalar: &[u8], point: &[u8], params: Option<&[u8]>) -> Vec<u8> {
        let mut key = [tlv(0x02, &[1]), tlv(0x04, scalar)].concat();
        if let Some(curve) = params {
            key.extend(tlv(0xa0, &tlv(0x06, curve)));
        }
        key.extend(tlv(0xa1, &tlv(0x03, point)));
        key
    }

    fn real_parts() -> (Vec<u8>, Vec<u8>) {
        let jwk = p256().to_jwk().unwrap();
        let point = [vec![0, 4], jwk_bytes(&jwk, "x"), jwk_bytes(&jwk, "y")].concat();
        (jwk_bytes(&jwk, "d"), point)
    }

    #[test]
    fn rejects_a_wrong_curve_p384_key_with_a_configuration_error() {
        let ec = ec_key(&[7; 48], &[[0, 4].as_slice(), &[9; 96]].concat(), None);
        let error = configuration_error(&options(STANDARD.encode(pkcs8(
            EC_PUBLIC_KEY_OID,
            P384_OID,
            &ec,
            &[],
        ))));
        assert!(
            error.message().contains("not on the P-256 curve"),
            "{}",
            error.message()
        );
    }

    #[test]
    fn reads_the_curve_from_the_algorithm_and_the_key_parameters() {
        let (d, point) = real_parts();
        assert!(
            p256_from_pkcs8(&pkcs8(
                EC_PUBLIC_KEY_OID,
                P256_OID,
                &ec_key(&d, &point, Some(P256_OID)),
                &[]
            ))
            .is_ok()
        );
        for (curve, params) in [(P384_OID, None), (P256_OID, Some(P384_OID))] {
            assert_eq!(
                p256_from_pkcs8(&pkcs8(
                    EC_PUBLIC_KEY_OID,
                    curve,
                    &ec_key(&d, &point, params),
                    &[]
                )),
                Err("the key is not on the P-256 curve")
            );
        }
    }

    #[test]
    fn refuses_malformed_key_structures() {
        let (d, point) = real_parts();
        let rsa_oid: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
        assert_eq!(
            p256_from_pkcs8(&pkcs8(rsa_oid, P256_OID, &ec_key(&d, &point, None), &[])),
            Err("not an EC key")
        );
        assert!(
            p256_from_pkcs8(&pkcs8(
                EC_PUBLIC_KEY_OID,
                P256_OID,
                &ec_key(&d[1..], &point, None),
                &[]
            ))
            .is_err(),
            "a short scalar"
        );
        assert!(
            p256_from_pkcs8(&pkcs8(
                EC_PUBLIC_KEY_OID,
                P256_OID,
                &ec_key(&d, &point, None),
                &[0]
            ))
            .is_err(),
            "trailing bytes"
        );
        let mut compressed = point.clone();
        compressed[1] = 0x02;
        assert_eq!(
            p256_from_pkcs8(&pkcs8(
                EC_PUBLIC_KEY_OID,
                P256_OID,
                &ec_key(&d, &compressed, None),
                &[]
            )),
            Err("the public key is not an uncompressed P-256 point")
        );
        for cut in 0..12 {
            let full = pkcs8(EC_PUBLIC_KEY_OID, P256_OID, &ec_key(&d, &point, None), &[]);
            assert!(p256_from_pkcs8(&full[..cut]).is_err());
        }
    }

    #[test]
    fn rejects_a_key_without_its_public_point() {
        let error = configuration_error(&options(p8_pem(&p256(), false)));
        assert!(error.message().contains("no public key"));
    }

    #[test]
    fn rejects_a_public_point_that_is_not_the_private_keys() {
        let key = p256();
        let other = p256();
        let jwk = key.to_jwk().unwrap();
        let other_jwk = other.to_jwk().unwrap();
        let mut ec_key = [tlv(0x02, &[1]), tlv(0x04, &jwk_bytes(&jwk, "d"))].concat();
        let point = [
            vec![0, 4],
            jwk_bytes(&other_jwk, "x"),
            jwk_bytes(&other_jwk, "y"),
        ]
        .concat();
        ec_key.extend(tlv(0xa1, &tlv(0x03, &point)));
        let algorithm = [tlv(0x06, EC_PUBLIC_KEY_OID), tlv(0x06, P256_OID)].concat();
        let info = tlv(
            0x30,
            &[
                tlv(0x02, &[0]),
                tlv(0x30, &algorithm),
                tlv(0x04, &tlv(0x30, &ec_key)),
            ]
            .concat(),
        );
        let error = configuration_error(&options(STANDARD.encode(info)));
        assert!(error.message().contains("P-256"));
    }

    #[test]
    fn strips_only_pem_armor_lines() {
        assert_eq!(
            strip_pem_armor("-----BEGIN PRIVATE KEY-----\nAB\nCD\n-----END PRIVATE KEY-----\n"),
            "\nAB\nCD\n\n"
        );
        assert_eq!(strip_pem_armor("AB-----CD"), "AB-----CD");
        assert_eq!(strip_pem_armor("-----BEGIN -----AB"), "-----BEGIN -----AB");
    }

    #[test]
    fn keeps_the_private_key_out_of_debug_output() {
        let pem = p8_pem(&p256(), true);
        let rendered = format!("{:?}", options(pem.clone()));
        assert!(!rendered.contains(&pem[30..60]));
    }
}

mod factory {
    use super::*;

    fn factory(clock: &Arc<ManualClock>, ttl: u64, renew_before: u64) -> AppleClientSecretFactory {
        AppleClientSecretFactory::new(
            options(p8_pem(&p256(), true))
                .with_expires_in(Duration::from_secs(ttl))
                .with_clock(Arc::clone(clock) as Arc<dyn Clock>),
        )
        .with_renew_before(Duration::from_secs(renew_before))
    }

    #[test]
    fn caches_the_secret_and_re_signs_only_after_it_nears_expiry() {
        let clock = ManualClock::new();
        let factory = factory(&clock, 3600, 600);
        let first = factory.get().unwrap();
        assert_eq!(
            factory.get().unwrap(),
            first,
            "within TTL the cached secret is reused"
        );
        clock.advance(Duration::from_secs(2_999));
        assert_eq!(
            block_on(factory.client_secret()).unwrap(),
            first,
            "just before the renew window it is still reused"
        );
        clock.advance(Duration::from_secs(1));
        assert_ne!(
            factory.get().unwrap(),
            first,
            "inside the renew window it is re-signed"
        );
    }

    #[test]
    fn re_signs_on_every_call_when_the_renew_window_covers_the_whole_ttl() {
        let clock = ManualClock::new();
        let eager = factory(&clock, 3600, 3610);
        let a = eager.get().unwrap();
        clock.advance(Duration::from_secs(1));
        let b = eager.get().unwrap();
        assert_ne!(
            a, b,
            "a secret already inside the renew window is re-signed"
        );
    }

    #[test]
    fn renews_from_the_signed_exp() {
        let clock = ManualClock::new();
        let factory = factory(&clock, 3600, 0);
        let first = factory.get().unwrap();
        clock.set(at(1_700_000_000 + 3_599));
        assert_eq!(factory.get().unwrap(), first);
        clock.set(at(1_700_000_000 + 3_600));
        assert_ne!(factory.get().unwrap(), first);
    }

    #[test]
    fn surfaces_bad_key_material_as_a_configuration_error_and_caches_nothing() {
        let factory = AppleClientSecretFactory::new(options("not a key".to_owned()));
        let error = factory.get().unwrap_err();
        assert_eq!(error.code(), ExternalAuthErrorCode::Configuration);
        assert!(factory.cached.lock().unwrap().is_none());
    }
}
