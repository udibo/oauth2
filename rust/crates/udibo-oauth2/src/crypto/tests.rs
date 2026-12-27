//! Every backend runs the same cases, and with both features on the backends
//! are checked against each other.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::Value;

use super::*;

fn vectors(name: &str) -> Value {
    let path = format!(
        "{}/../../../conformance/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

#[test]
fn private_jwk_members_only_appear_in_the_wire_document() {
    let jwk = Jwk {
        kty: "OKP".into(),
        d: Some("private-value".into()),
        ..Jwk::default()
    };
    assert!(!format!("{jwk:?}").contains("private-value"));
    assert_eq!(serde_json::to_value(jwk).unwrap()["d"], "private-value");
}

macro_rules! backend_tests {
    ($module:ident, $backend:ty) => {
        mod $module {
            use super::*;

            #[test]
            fn digests() {
                assert_eq!(
                    hex(&<$backend>::digest(HashAlgorithm::Sha256, b"abc")),
                    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
                );
                assert_eq!(
                    hex(&<$backend>::digest(HashAlgorithm::Sha1, b"abc")),
                    "a9993e364706816aba3e25717850c26c9cd0d89d"
                );
                for algorithm in [
                    HashAlgorithm::Sha1,
                    HashAlgorithm::Sha256,
                    HashAlgorithm::Sha384,
                    HashAlgorithm::Sha512,
                ] {
                    assert_eq!(<$backend>::digest(algorithm, b"").len(), algorithm.output_len());
                }
            }

            #[test]
            fn hmac_matches_rfc_4231_case_2() {
                assert_eq!(
                    hex(&<$backend>::hmac(
                        HashAlgorithm::Sha256,
                        b"Jefe",
                        b"what do ya want for nothing?"
                    )),
                    "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
                );
            }

            #[test]
            fn hkdf_matches_rfc_5869_case_1() {
                let ikm = [0x0b; 22];
                let salt: Vec<u8> = (0..=0x0c).collect();
                let info: Vec<u8> = (0xf0..=0xf9).collect();
                let mut out = [0; 42];
                <$backend>::hkdf_sha256(&ikm, &salt, &info, &mut out).unwrap();
                assert_eq!(
                    hex(&out),
                    "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
                );
                let mut too_long = vec![0; 255 * 32 + 1];
                assert_eq!(
                    <$backend>::hkdf_sha256(&ikm, &salt, &info, &mut too_long),
                    Err(CryptoError::InvalidInput)
                );
            }

            #[test]
            fn pbkdf2_vectors() {
                #[derive(Deserialize)]
                struct Case {
                    password: String,
                    salt: String,
                    iterations: u32,
                    hash: String,
                }
                let cases: Vec<Case> =
                    serde_json::from_value(vectors("pbkdf2.json")["cases"].clone()).unwrap();
                for case in cases {
                    let mut out = [0; 32];
                    <$backend>::pbkdf2(
                        HashAlgorithm::Sha256,
                        case.password.as_bytes(),
                        case.salt.as_bytes(),
                        case.iterations,
                        &mut out,
                    )
                    .unwrap();
                    assert_eq!(hex(&out), case.hash, "{}", case.password);
                }
                assert_eq!(
                    <$backend>::pbkdf2(HashAlgorithm::Sha256, b"p", b"s", 0, &mut [0; 32]),
                    Err(CryptoError::InvalidInput)
                );
            }

            #[test]
            fn opens_the_seal_vectors() {
                let file = vectors("seal.json");
                let mut key = [0; 32];
                <$backend>::hkdf_sha256(
                    file["secret"].as_str().unwrap().as_bytes(),
                    &[],
                    file["info"].as_str().unwrap().as_bytes(),
                    &mut key,
                )
                .unwrap();
                for case in file["open"].as_array().unwrap() {
                    let sealed = URL_SAFE_NO_PAD.decode(case["sealed"].as_str().unwrap());
                    let opened = sealed.ok().and_then(|sealed| {
                        let nonce: [u8; 12] = sealed.get(..12)?.try_into().ok()?;
                        let body = sealed.get(12..).filter(|body| body.len() >= 16)?;
                        <$backend>::aes_256_gcm_open(&key, &nonce, body).ok()
                    });
                    let expected = case["plaintext"].as_str().map(|p| p.as_bytes().to_vec());
                    assert_eq!(opened, expected, "{case}");
                }
            }

            #[test]
            fn aes_gcm_round_trips_and_rejects_tampering() {
                let key = [7; 32];
                let nonce = [9; 12];
                let mut sealed = <$backend>::aes_256_gcm_seal(&key, &nonce, b"hello");
                assert_eq!(sealed.len(), 5 + 16);
                assert_eq!(<$backend>::aes_256_gcm_open(&key, &nonce, &sealed).unwrap(), b"hello");
                sealed[0] ^= 1;
                assert_eq!(
                    <$backend>::aes_256_gcm_open(&key, &nonce, &sealed),
                    Err(CryptoError::Decrypt)
                );
            }

            #[test]
            fn constant_time_eq_compares_length_and_content() {
                assert!(<$backend>::constant_time_eq(b"abc", b"abc"));
                assert!(!<$backend>::constant_time_eq(b"abc", b"abd"));
                assert!(!<$backend>::constant_time_eq(b"abc", b"ab"));
                assert!(<$backend>::constant_time_eq(b"", b""));
            }

            #[test]
            fn jws_vectors_verify_at_the_signature_layer() {
                let file = vectors("jws.json");
                for case in file["verify"].as_array().unwrap() {
                    let name = case["name"].as_str().unwrap();
                    let jwk: Jwk = serde_json::from_value(file["keys"][case["key"].as_str().unwrap()].clone()).unwrap();
                    let algorithm = SignatureAlgorithm::from_jose(jwk.alg.as_deref().unwrap()).unwrap();
                    let key = <$backend>::verifying_key_from_jwk(algorithm, &jwk).unwrap();
                    let token = case["token"].as_str().unwrap();
                    let parts: Vec<&str> = token.split('.').collect();
                    let [header, payload, signature] = parts[..] else {
                        assert!(!case["signature_valid"].as_bool().unwrap(), "{name}");
                        continue;
                    };
                    let (Ok(header_bytes), Ok(signature_bytes)) =
                        (base64url_decode_canonical(header), base64url_decode_canonical(signature))
                    else {
                        assert!(!case["signature_valid"].as_bool().unwrap(), "{name}");
                        continue;
                    };
                    let header: Value = serde_json::from_slice(&header_bytes).unwrap();
                    if header["alg"] != algorithm.as_str() {
                        continue;
                    }
                    let input = format!("{}.{payload}", parts[0]);
                    let expected = case["signature_valid"].as_bool().unwrap() || name.starts_with("expire");
                    assert_eq!(<$backend>::verify(&key, input.as_bytes(), &signature_bytes), expected, "{name}");
                }
            }

            #[test]
            fn verify_only_algorithms_verify_and_refuse_to_sign() {
                let file: Value = serde_json::from_str(include_str!("testdata/verify-only.json")).unwrap();
                let message = file["message"].as_str().unwrap().as_bytes();
                for case in file["cases"].as_array().unwrap() {
                    let alg = case["alg"].as_str().unwrap();
                    let algorithm = SignatureAlgorithm::from_jose(alg).unwrap();
                    assert_eq!(algorithm.as_str(), alg);
                    let jwk: Jwk = serde_json::from_value(case["jwk"].clone()).unwrap();
                    let signature = b64(case["signature"].as_str().unwrap());
                    let key = <$backend>::verifying_key_from_jwk(algorithm, &jwk).unwrap();
                    assert!(<$backend>::verify(&key, message, &signature), "{alg}");
                    assert!(!<$backend>::verify(&key, b"tampered", &signature), "{alg}");
                    let mut flipped = signature.clone();
                    flipped[0] ^= 1;
                    assert!(!<$backend>::verify(&key, message, &flipped), "{alg}");
                    if alg != "EdDSA" {
                        assert_eq!(
                            <$backend>::generate_signing_key(algorithm).err(),
                            Some(CryptoError::Unsupported),
                            "{alg}"
                        );
                    }
                    let mut labelled = jwk.clone();
                    labelled.alg = Some("RS256".to_owned());
                    assert!(<$backend>::verifying_key_from_jwk(algorithm, &labelled).is_err(), "{alg}");
                }
                let cases = file["cases"].as_array().unwrap();
                let by_alg = |alg: &str| cases.iter().find(|case| case["alg"] == alg).unwrap();
                let rsa: Jwk = serde_json::from_value(by_alg("PS256")["jwk"].clone()).unwrap();
                for (signed, claimed) in [("PS256", "RS256"), ("RS384", "PS384"), ("PS512", "PS256"), ("RS512", "RS384")] {
                    let key = <$backend>::verifying_key_from_jwk(SignatureAlgorithm::from_jose(claimed).unwrap(), &rsa).unwrap();
                    let signature = b64(by_alg(signed)["signature"].as_str().unwrap());
                    assert!(!<$backend>::verify(&key, message, &signature), "{signed} as {claimed}");
                }
                let p384: Jwk = serde_json::from_value(by_alg("ES384")["jwk"].clone()).unwrap();
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Es512, &p384).is_err());
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Es256, &p384).is_err());
                let p521: Jwk = serde_json::from_value(by_alg("ES512")["jwk"].clone()).unwrap();
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Es384, &p521).is_err());
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Ps256, &p521).is_err());
            }

            #[test]
            fn es256_and_ml_dsa_keys_round_trip_through_jwk() {
                for algorithm in [
                    SignatureAlgorithm::Es256,
                    SignatureAlgorithm::MlDsa44,
                    SignatureAlgorithm::MlDsa65,
                    SignatureAlgorithm::MlDsa87,
                ] {
                    let key = <$backend>::generate_signing_key(algorithm).unwrap();
                    assert_eq!(<$backend>::signing_algorithm(&key), algorithm);
                    let private = <$backend>::signing_key_to_jwk(&key).unwrap();
                    let imported = <$backend>::signing_key_from_jwk(algorithm, &private).unwrap();
                    assert_eq!(<$backend>::public_jwk(&imported), <$backend>::public_jwk(&key));
                    let signature = <$backend>::sign(&imported, b"data").unwrap();
                    let public = <$backend>::verifying_key_from_jwk(algorithm, &<$backend>::public_jwk(&key)).unwrap();
                    assert!(<$backend>::verify(&public, b"data", &signature), "{algorithm:?}");
                    assert!(!<$backend>::verify(&public, b"date", &signature), "{algorithm:?}");
                }
            }

            #[test]
            fn refuses_a_jwk_whose_alg_or_type_does_not_match() {
                let key = <$backend>::generate_signing_key(SignatureAlgorithm::Es256).unwrap();
                let mut jwk = <$backend>::public_jwk(&key);
                jwk.alg = Some("RS256".into());
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Es256, &jwk).is_err());
                jwk.alg = None;
                jwk.crv = Some("P-384".into());
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Es256, &jwk).is_err());
                assert!(<$backend>::verifying_key_from_jwk(SignatureAlgorithm::Rs256, &jwk).is_err());
            }

            #[test]
            fn imports_the_ml_dsa_44_cose_example() {
                let file: Value = serde_json::from_str(
                    &std::fs::read_to_string(format!(
                        "{}/../../../typescript/src/server/_test_ml-dsa-44.jose.json",
                        env!("CARGO_MANIFEST_DIR")
                    ))
                    .unwrap(),
                )
                .unwrap();
                let jwk: Jwk = serde_json::from_value(file["privateJwk"].clone()).unwrap();
                let key = <$backend>::signing_key_from_jwk(SignatureAlgorithm::MlDsa44, &jwk).unwrap();
                assert_eq!(<$backend>::public_jwk(&key).public, jwk.public);
            }

            #[test]
            fn eddsa_verifies_rfc_8032_test_1() {
                let jwk = Jwk {
                    kty: "OKP".into(),
                    crv: Some("Ed25519".into()),
                    x: Some("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into()),
                    ..Jwk::default()
                };
                let key = <$backend>::verifying_key_from_jwk(SignatureAlgorithm::EdDsa, &jwk).unwrap();
                let signature = b64("5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw");
                assert!(<$backend>::verify(&key, b"", &signature));
                assert!(!<$backend>::verify(&key, b"x", &signature));
            }

            #[test]
            fn eddsa_signs_rfc_8032_test_1_and_round_trips_its_jwk() {
                let private = Jwk {
                    kty: "OKP".into(),
                    crv: Some("Ed25519".into()),
                    x: Some("11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo".into()),
                    d: Some("nWGxne_9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2A".into()),
                    ..Jwk::default()
                };
                let key = <$backend>::signing_key_from_jwk(SignatureAlgorithm::EdDsa, &private).unwrap();
                assert_eq!(<$backend>::signing_algorithm(&key), SignatureAlgorithm::EdDsa);
                assert_eq!(
                    <$backend>::sign(&key, b"").unwrap(),
                    b64("5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw")
                );
                assert_eq!(<$backend>::signing_key_to_jwk(&key).unwrap(), private);
                let mut wrong = private.clone();
                wrong.x = Some("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
                assert!(<$backend>::signing_key_from_jwk(SignatureAlgorithm::EdDsa, &wrong).is_err());

                let generated = <$backend>::generate_signing_key(SignatureAlgorithm::EdDsa).unwrap();
                let public = <$backend>::verifying_key_from_jwk(
                    SignatureAlgorithm::EdDsa,
                    &<$backend>::public_jwk(&generated),
                )
                .unwrap();
                let signature = <$backend>::sign(&generated, b"data").unwrap();
                assert!(<$backend>::verify(&public, b"data", &signature));
                assert!(!<$backend>::verify(&public, b"other", &signature));
            }
        }
    };
}

#[cfg(feature = "aws-lc-rs")]
backend_tests!(aws_lc_rs, aws_lc::AwsLc);
#[cfg(feature = "rust-crypto")]
backend_tests!(rust_crypto_backend, rust_crypto::RustCrypto);

#[cfg(feature = "aws-lc-rs")]
mod aws_lc_only {
    use super::*;
    use aws_lc::AwsLc;

    #[cfg(feature = "fips")]
    #[test]
    fn fips_builds_run_the_validated_module() {
        assert!(::aws_lc_rs::try_fips_mode().is_ok());
    }

    #[test]
    fn rs256_signing_matches_the_deterministic_vectors() {
        let file = vectors("jws.json");
        for case in file["sign"].as_array().unwrap() {
            let jwk: Jwk =
                serde_json::from_value(file["keys"][case["key"].as_str().unwrap()].clone())
                    .unwrap();
            let key = AwsLc::signing_key_from_jwk(SignatureAlgorithm::Rs256, &jwk).unwrap();
            let token = case["token"].as_str().unwrap();
            let (input, signature) = token.rsplit_once('.').unwrap();
            assert_eq!(
                AwsLc::sign(&key, input.as_bytes()).unwrap(),
                b64(signature),
                "{}",
                case["name"]
            );
        }
    }

    #[test]
    fn rs256_keys_round_trip_through_jwk() {
        let key = AwsLc::generate_signing_key(SignatureAlgorithm::Rs256).unwrap();
        let private = AwsLc::signing_key_to_jwk(&key).unwrap();
        let imported = AwsLc::signing_key_from_jwk(SignatureAlgorithm::Rs256, &private).unwrap();
        let public =
            AwsLc::verifying_key_from_jwk(SignatureAlgorithm::Rs256, &AwsLc::public_jwk(&key))
                .unwrap();
        assert!(AwsLc::verify(
            &public,
            b"data",
            &AwsLc::sign(&imported, b"data").unwrap()
        ));
        assert_eq!(b64(private.n.as_deref().unwrap()).len(), 256);
    }
}

#[cfg(feature = "rust-crypto")]
mod rust_crypto_only {
    use super::*;
    use rust_crypto::RustCrypto;

    #[test]
    fn rsa_is_verify_only() {
        assert_eq!(
            RustCrypto::generate_signing_key(SignatureAlgorithm::Rs256).err(),
            Some(CryptoError::Unsupported)
        );
        let file = vectors("jws.json");
        let jwk: Jwk = serde_json::from_value(file["keys"]["rs256-a"].clone()).unwrap();
        assert_eq!(
            RustCrypto::signing_key_from_jwk(SignatureAlgorithm::Rs256, &jwk).err(),
            Some(CryptoError::Unsupported)
        );
    }
}

#[cfg(all(feature = "aws-lc-rs", feature = "rust-crypto"))]
mod cross_backend {
    use super::*;
    use aws_lc::AwsLc;
    use rust_crypto::RustCrypto;

    #[test]
    fn each_backend_verifies_the_others_signatures() {
        for algorithm in [
            SignatureAlgorithm::Es256,
            SignatureAlgorithm::MlDsa44,
            SignatureAlgorithm::MlDsa65,
            SignatureAlgorithm::MlDsa87,
        ] {
            let aws = AwsLc::generate_signing_key(algorithm).unwrap();
            let rc = RustCrypto::signing_key_from_jwk(
                algorithm,
                &AwsLc::signing_key_to_jwk(&aws).unwrap(),
            )
            .unwrap();
            assert_eq!(
                RustCrypto::public_jwk(&rc),
                AwsLc::public_jwk(&aws),
                "{algorithm:?}"
            );
            let rc_public =
                RustCrypto::verifying_key_from_jwk(algorithm, &AwsLc::public_jwk(&aws)).unwrap();
            let aws_public =
                AwsLc::verifying_key_from_jwk(algorithm, &RustCrypto::public_jwk(&rc)).unwrap();
            assert!(
                RustCrypto::verify(&rc_public, b"m", &AwsLc::sign(&aws, b"m").unwrap()),
                "{algorithm:?}"
            );
            assert!(
                AwsLc::verify(&aws_public, b"m", &RustCrypto::sign(&rc, b"m").unwrap()),
                "{algorithm:?}"
            );
        }
        let rsa = AwsLc::generate_signing_key(SignatureAlgorithm::Rs256).unwrap();
        let public =
            RustCrypto::verifying_key_from_jwk(SignatureAlgorithm::Rs256, &AwsLc::public_jwk(&rsa))
                .unwrap();
        assert!(RustCrypto::verify(
            &public,
            b"m",
            &AwsLc::sign(&rsa, b"m").unwrap()
        ));
    }

    #[test]
    fn sealed_values_open_in_the_other_backend() {
        let (key, nonce) = ([3; 32], [4; 12]);
        let sealed = AwsLc::aes_256_gcm_seal(&key, &nonce, b"cross");
        assert_eq!(
            RustCrypto::aes_256_gcm_open(&key, &nonce, &sealed).unwrap(),
            b"cross"
        );
        let sealed = RustCrypto::aes_256_gcm_seal(&key, &nonce, b"cross");
        assert_eq!(
            AwsLc::aes_256_gcm_open(&key, &nonce, &sealed).unwrap(),
            b"cross"
        );
    }
}

#[test]
fn jwk_thumbprints_match_the_shared_vectors() {
    let file = vectors("jwk-thumbprint.json");
    for case in file["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let result = super::jwk::jwk_thumbprint(case["jwk"].as_object().unwrap());
        match case.get("thumbprint").and_then(Value::as_str) {
            Some(expected) => assert_eq!(result.as_deref(), Ok(expected), "{name}"),
            None => assert_eq!(result, Err(CryptoError::InvalidKey), "{name}"),
        }
    }
}

#[test]
fn jwk_thumbprints_refuse_non_string_members() {
    let jwk = serde_json::json!({ "kty": "OKP", "crv": "Ed25519", "x": 5 });
    assert_eq!(
        super::jwk::jwk_thumbprint(jwk.as_object().unwrap()),
        Err(CryptoError::InvalidKey)
    );
    let jwk = serde_json::json!({ "kty": ["EC"] });
    assert_eq!(
        super::jwk::jwk_thumbprint(jwk.as_object().unwrap()),
        Err(CryptoError::InvalidKey)
    );
}

#[test]
fn public_helpers_hash_compare_and_generate_tokens() {
    assert_eq!(
        super::sha256_hash(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert!(super::timing_safe_equal_string("abc", "abc"));
    assert!(!super::timing_safe_equal_string("abc", "abd"));
    assert!(!super::timing_safe_equal_string("abc", "abcd"));
    assert!(super::timing_safe_equal_string("é", "é"));
    let token = super::random_token(32);
    assert_eq!(token.len(), 43);
    assert_eq!(super::base64url_decode(&token).unwrap().len(), 32);
    assert_ne!(token, super::random_token(32));
    assert_eq!(super::random_token(0), "");
}

#[test]
fn random_uuids_are_version_4() {
    let uuid = super::random_uuid();
    assert_eq!(uuid.len(), 36);
    let parts: Vec<&str> = uuid.split('-').collect();
    assert_eq!(
        parts.iter().map(|part| part.len()).collect::<Vec<_>>(),
        [8, 4, 4, 4, 12]
    );
    assert!(parts[2].starts_with('4'));
    assert!(matches!(
        parts[3].chars().next(),
        Some('8' | '9' | 'a' | 'b')
    ));
    assert_ne!(uuid, random_uuid());
}
