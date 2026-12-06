use udibo_oauth2::crypto::PrivateKey;

use super::*;

enum C {
    I(i64),
    B(Vec<u8>),
    T(&'static str),
    M(Vec<(C, C)>),
}

fn head(out: &mut Vec<u8>, major: u8, value: u64) {
    let major = major << 5;
    if value < 24 {
        out.push(major | value as u8);
    } else if value < 0x100 {
        out.extend([major | 24, value as u8]);
    } else if value < 0x1_0000 {
        out.push(major | 25);
        out.extend((value as u16).to_be_bytes());
    } else {
        out.push(major | 26);
        out.extend((value as u32).to_be_bytes());
    }
}

fn enc(value: &C) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        C::I(n) if *n >= 0 => head(&mut out, 0, n.unsigned_abs()),
        C::I(n) => head(&mut out, 1, n.unsigned_abs() - 1),
        C::B(bytes) => {
            head(&mut out, 2, bytes.len() as u64);
            out.extend(bytes);
        }
        C::T(text) => {
            head(&mut out, 3, text.len() as u64);
            out.extend(text.as_bytes());
        }
        C::M(entries) => {
            head(&mut out, 5, entries.len() as u64);
            for (key, value) in entries {
                out.extend(enc(key));
                out.extend(enc(value));
            }
        }
    }
    out
}

fn b64(value: &serde_json::Map<String, Value>, member: &str) -> Vec<u8> {
    base64url_decode(value[member].as_str().unwrap()).unwrap()
}

fn cose_key_of(key: &PrivateKey) -> Vec<u8> {
    let jwk = key.public_jwk();
    let entries = match key.algorithm() {
        PublicKeyAlgorithm::Es256 => vec![
            (C::I(1), C::I(2)),
            (C::I(3), C::I(-7)),
            (C::I(-1), C::I(1)),
            (C::I(-2), C::B(b64(&jwk, "x"))),
            (C::I(-3), C::B(b64(&jwk, "y"))),
        ],
        PublicKeyAlgorithm::EdDsa => vec![
            (C::I(1), C::I(1)),
            (C::I(3), C::I(-8)),
            (C::I(-1), C::I(6)),
            (C::I(-2), C::B(b64(&jwk, "x"))),
        ],
        PublicKeyAlgorithm::Rs256 => vec![
            (C::I(1), C::I(3)),
            (C::I(3), C::I(-257)),
            (C::I(-1), C::B(b64(&jwk, "n"))),
            (C::I(-2), C::B(b64(&jwk, "e"))),
        ],
        PublicKeyAlgorithm::MlDsa44 => ml_dsa_entries(-48, &jwk),
        PublicKeyAlgorithm::MlDsa65 => ml_dsa_entries(-49, &jwk),
        _ => ml_dsa_entries(-50, &jwk),
    };
    enc(&C::M(entries))
}

fn ml_dsa_entries(alg: i64, jwk: &serde_json::Map<String, Value>) -> Vec<(C, C)> {
    vec![
        (C::I(1), C::I(7)),
        (C::I(3), C::I(alg)),
        (C::I(-1), C::B(b64(jwk, "pub"))),
    ]
}

fn es256_cose_entries() -> (Vec<u8>, Vec<u8>) {
    let jwk = PrivateKey::generate(PublicKeyAlgorithm::Es256)
        .unwrap()
        .public_jwk();
    (b64(&jwk, "x"), b64(&jwk, "y"))
}

const RP_ID: &str = "login.example.com";
const ORIGIN: &str = "https://login.example.com";
const CHALLENGE: &str = "Y2hhbGxlbmdl";

fn origins() -> Vec<String> {
    vec![ORIGIN.to_owned()]
}

fn auth_data(flags: u8, count: u32, tail: &[u8]) -> Vec<u8> {
    let mut out = digest(HashAlgorithm::Sha256, RP_ID.as_bytes());
    out.push(flags);
    out.extend(count.to_be_bytes());
    out.extend(tail);
    out
}

fn attested_tail(credential_id: &[u8], cose_key: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 16];
    out.extend((credential_id.len() as u16).to_be_bytes());
    out.extend(credential_id);
    out.extend(cose_key);
    out
}

mod authenticator_data {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    #[derive(serde::Deserialize)]
    struct Case {
        name: String,
        authenticator_data: String,
        expected: Expected,
    }

    #[derive(serde::Deserialize)]
    struct Expected {
        rust: Outcome,
    }

    #[derive(serde::Deserialize)]
    struct Outcome {
        credential_public_key: Option<String>,
        #[serde(default)]
        refused: bool,
    }

    fn from_hex(hex: &str) -> Vec<u8> {
        (0..hex.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn passes_the_shared_authenticator_data_vectors() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../conformance/vectors/passkey-authenticator-data.json"
        );
        let vectors: Vectors =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        assert!(!vectors.cases.is_empty());
        for case in vectors.cases {
            let bytes = from_hex(&case.authenticator_data);
            let parsed = parse_authenticator_data(&bytes);
            if case.expected.rust.refused {
                assert_eq!(parsed, Err(Invalid), "{}", case.name);
            } else {
                let key = parsed.unwrap().attested.unwrap().public_key;
                assert_eq!(
                    Some(key.to_vec()),
                    case.expected
                        .rust
                        .credential_public_key
                        .as_deref()
                        .map(from_hex),
                    "{}",
                    case.name
                );
            }
        }
    }

    #[test]
    fn reads_the_header_and_the_attested_credential() {
        let key = cose_key_of(&PrivateKey::generate(PublicKeyAlgorithm::EdDsa).unwrap());
        let bytes = auth_data(FLAG_UP | FLAG_AT, 7, &attested_tail(&[9; 16], &key));
        let data = parse_authenticator_data(&bytes).unwrap();
        assert_eq!(data.sign_count, 7);
        let attested = data.attested.unwrap();
        assert_eq!(attested.credential_id, [9; 16]);
        assert_eq!(attested.public_key, key.as_slice());
        assert_eq!(attested.aaguid, [0; 16]);
    }

    #[test]
    fn refuses_every_truncation_without_panicking() {
        let key = cose_key_of(&PrivateKey::generate(PublicKeyAlgorithm::Es256).unwrap());
        let extensions = enc(&C::M(vec![(C::T("credProtect"), C::I(1))]));
        let mut tail = attested_tail(&[1; 32], &key);
        tail.extend(&extensions);
        let bytes = auth_data(FLAG_UP | FLAG_AT | FLAG_ED, 0, &tail);
        assert!(parse_authenticator_data(&bytes).is_ok());
        for len in 0..bytes.len() {
            assert_eq!(
                parse_authenticator_data(&bytes[..len]),
                Err(Invalid),
                "{len}"
            );
        }
    }

    #[test]
    fn refuses_bytes_after_the_credential_key_or_the_extensions() {
        let key = cose_key_of(&PrivateKey::generate(PublicKeyAlgorithm::EdDsa).unwrap());
        let mut tail = attested_tail(&[1; 16], &key);
        tail.push(0);
        assert_eq!(
            parse_authenticator_data(&auth_data(FLAG_UP | FLAG_AT, 0, &tail)),
            Err(Invalid)
        );
        assert_eq!(
            parse_authenticator_data(&auth_data(FLAG_UP, 0, &[0])),
            Err(Invalid)
        );
        let mut extensions = enc(&C::M(Vec::new()));
        extensions.push(0xa0);
        assert_eq!(
            parse_authenticator_data(&auth_data(FLAG_UP | FLAG_ED, 0, &extensions)),
            Err(Invalid)
        );
    }

    #[test]
    fn refuses_a_credential_id_length_past_the_end() {
        let mut tail = vec![0; 16];
        tail.extend([0xff, 0xff]);
        tail.extend([1; 8]);
        assert_eq!(
            parse_authenticator_data(&auth_data(FLAG_UP | FLAG_AT, 0, &tail)),
            Err(Invalid)
        );
    }

    #[test]
    fn refuses_a_credential_key_that_is_not_minimally_encoded() {
        let key = cose_key_of(&PrivateKey::generate(PublicKeyAlgorithm::EdDsa).unwrap());
        let mut padded = vec![0xb8, key[0] & 0x1f];
        padded.extend(&key[1..]);
        assert_eq!(
            parse_authenticator_data(&auth_data(
                FLAG_UP | FLAG_AT,
                0,
                &attested_tail(&[1; 16], &padded)
            )),
            Err(Invalid)
        );
    }

    #[test]
    fn refuses_extensions_that_are_not_a_map() {
        assert_eq!(
            parse_authenticator_data(&auth_data(FLAG_UP | FLAG_ED, 0, &enc(&C::I(1)))),
            Err(Invalid)
        );
        assert!(
            parse_authenticator_data(&auth_data(FLAG_UP | FLAG_ED, 0, &enc(&C::M(vec![])))).is_ok()
        );
    }

    #[test]
    fn refuses_backed_up_without_backup_eligible() {
        let bytes = auth_data(FLAG_UP | FLAG_BS, 0, &[]);
        assert_eq!(
            parse_authenticator_data(&bytes).unwrap().backup(),
            Err(Invalid)
        );
        let bytes = auth_data(FLAG_UP | FLAG_BE, 0, &[]);
        assert_eq!(
            parse_authenticator_data(&bytes).unwrap().backup(),
            Ok((true, false))
        );
    }

    #[test]
    fn never_panics_on_arbitrary_input() {
        let mut state = 0x2545_f491_4f6c_dd1d_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let key = cose_key_of(&PrivateKey::generate(PublicKeyAlgorithm::Es256).unwrap());
        let seed = auth_data(FLAG_UP | FLAG_AT, 0, &attested_tail(&[1; 16], &key));
        for _ in 0..20_000 {
            let mut bytes = seed.clone();
            let len = (next() as usize) % (bytes.len() + 8);
            bytes.resize(len, 0);
            for _ in 0..(next() % 6) {
                if !bytes.is_empty() {
                    let at = (next() as usize) % bytes.len();
                    bytes[at] = next() as u8;
                }
            }
            if let Ok(data) = parse_authenticator_data(&bytes) {
                let _ = data.backup();
                if let Some(attested) = data.attested {
                    let _ = read_cose_key(attested.public_key);
                }
            }
            let _ = der_signature_to_raw(&bytes);
        }
    }
}

mod cose {
    use super::*;

    #[test]
    fn reads_a_key_of_each_algorithm_and_verifies_its_signatures() {
        for algorithm in [
            PublicKeyAlgorithm::Es256,
            PublicKeyAlgorithm::EdDsa,
            PublicKeyAlgorithm::Rs256,
            PublicKeyAlgorithm::MlDsa44,
            PublicKeyAlgorithm::MlDsa65,
            PublicKeyAlgorithm::MlDsa87,
        ] {
            let key = PrivateKey::generate(algorithm).unwrap();
            let (passkey_algorithm, verifying) = read_cose_key(&cose_key_of(&key)).unwrap();
            assert_eq!(passkey_algorithm.as_str(), algorithm.as_str());
            let signature = key.sign(b"signed").unwrap();
            assert!(verifying.verify(b"signed", &signature), "{algorithm:?}");
            assert!(!verifying.verify(b"other", &signature), "{algorithm:?}");
        }
    }

    #[test]
    fn refuses_an_ec2_key_with_the_wrong_type_curve_or_sizes() {
        let (x, y) = es256_cose_entries();
        let key = |kty: i64, crv: i64, x: Vec<u8>, y: Vec<u8>| {
            enc(&C::M(vec![
                (C::I(1), C::I(kty)),
                (C::I(3), C::I(-7)),
                (C::I(-1), C::I(crv)),
                (C::I(-2), C::B(x)),
                (C::I(-3), C::B(y)),
            ]))
        };
        assert!(read_cose_key(&key(2, 1, x.clone(), y.clone())).is_ok());
        assert!(read_cose_key(&key(1, 1, x.clone(), y.clone())).is_err());
        assert!(read_cose_key(&key(2, 2, x.clone(), y.clone())).is_err());
        assert!(read_cose_key(&key(2, 1, x[1..].to_vec(), y.clone())).is_err());
        let mut long = y.clone();
        long.push(0);
        assert!(read_cose_key(&key(2, 1, x.clone(), long)).is_err());
        let mut off_curve = y;
        off_curve[31] ^= 1;
        assert!(read_cose_key(&key(2, 1, x, off_curve)).is_err());
    }

    #[test]
    fn refuses_an_okp_key_on_another_curve_or_of_another_size() {
        let jwk = PrivateKey::generate(PublicKeyAlgorithm::EdDsa)
            .unwrap()
            .public_jwk();
        let x = b64(&jwk, "x");
        let key = |crv: i64, x: Vec<u8>| {
            enc(&C::M(vec![
                (C::I(1), C::I(1)),
                (C::I(3), C::I(-8)),
                (C::I(-1), C::I(crv)),
                (C::I(-2), C::B(x)),
            ]))
        };
        assert!(read_cose_key(&key(6, x.clone())).is_ok());
        assert!(read_cose_key(&key(7, x.clone())).is_err());
        assert!(read_cose_key(&key(6, x[..31].to_vec())).is_err());
    }

    #[test]
    fn refuses_an_rsa_key_under_2048_bits() {
        let key = enc(&C::M(vec![
            (C::I(1), C::I(3)),
            (C::I(3), C::I(-257)),
            (C::I(-1), C::B(vec![0xc5; 128])),
            (C::I(-2), C::B(vec![1, 0, 1])),
        ]));
        assert!(read_cose_key(&key).is_err());
    }

    #[test]
    fn refuses_an_ml_dsa_key_of_another_variants_size() {
        let jwk = PrivateKey::generate(PublicKeyAlgorithm::MlDsa44)
            .unwrap()
            .public_jwk();
        assert!(read_cose_key(&enc(&C::M(ml_dsa_entries(-49, &jwk)))).is_err());
        assert!(read_cose_key(&enc(&C::M(ml_dsa_entries(-48, &jwk)))).is_ok());
    }

    #[test]
    fn refuses_unknown_algorithms_and_non_minimal_encodings() {
        let (x, y) = es256_cose_entries();
        let entries = |alg: i64| {
            vec![
                (C::I(1), C::I(2)),
                (C::I(3), C::I(alg)),
                (C::I(-1), C::I(1)),
                (C::I(-2), C::B(x.clone())),
                (C::I(-3), C::B(y.clone())),
            ]
        };
        assert!(read_cose_key(&enc(&C::M(entries(-35)))).is_err());
        assert!(read_cose_key(&enc(&C::M(entries(-65535)))).is_err());
        let mut padded = vec![0xb8, 5];
        padded.extend(&enc(&C::M(entries(-7)))[1..]);
        assert!(read_cose_key(&padded).is_err());
        assert!(read_cose_key(&[]).is_err());
    }
}

mod der {
    use super::*;

    fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
        let mut body = vec![0x02, r.len() as u8];
        body.extend(r);
        body.extend([0x02, s.len() as u8]);
        body.extend(s);
        let mut out = vec![0x30, body.len() as u8];
        out.extend(body);
        out
    }

    #[test]
    fn left_pads_short_integers_and_strips_the_sign_byte() {
        let mut r = vec![0];
        r.extend([0x80; 32]);
        let raw = der_signature_to_raw(&der(&r, &[1])).unwrap();
        assert_eq!(&raw[..32], &[0x80; 32]);
        assert_eq!(&raw[32..63], &[0; 31]);
        assert_eq!(raw[63], 1);
    }

    #[test]
    fn refuses_signatures_that_are_not_strict_der() {
        let ok = [0x11; 32];
        assert!(der_signature_to_raw(&der(&ok, &ok)).is_ok());
        assert_eq!(
            der_signature_to_raw(&der(&[0x80], &ok)),
            Err(Invalid),
            "negative"
        );
        assert_eq!(
            der_signature_to_raw(&der(&[0, 1], &ok)),
            Err(Invalid),
            "padded"
        );
        assert_eq!(der_signature_to_raw(&der(&[], &ok)), Err(Invalid), "empty");
        assert_eq!(
            der_signature_to_raw(&der(&[0x11; 33], &ok)),
            Err(Invalid),
            "too long"
        );
        let mut trailing = der(&ok, &ok);
        trailing.push(0);
        assert_eq!(der_signature_to_raw(&trailing), Err(Invalid), "trailing");
        let mut long_form = der(&ok, &ok);
        long_form.splice(1..2, [0x81, 68]);
        assert_eq!(der_signature_to_raw(&long_form), Err(Invalid), "long form");
        let mut wrong_tag = der(&ok, &ok);
        wrong_tag[0] = 0x31;
        assert_eq!(der_signature_to_raw(&wrong_tag), Err(Invalid), "tag");
        let mut extra = der(&ok, &ok);
        extra[1] -= 1;
        assert_eq!(der_signature_to_raw(&extra), Err(Invalid), "length");
    }
}

mod client_data {
    use super::*;

    fn check(json: &[u8], ceremony: Ceremony) -> Result<Vec<u8>, Invalid> {
        check_with_top_origins(json, ceremony, &[])
    }

    fn check_with_top_origins(
        json: &[u8],
        ceremony: Ceremony,
        top_origins: &[String],
    ) -> Result<Vec<u8>, Invalid> {
        let origins = origins();
        check_client_data(
            &base64url_encode(json),
            ceremony,
            &Expected {
                challenge: CHALLENGE,
                origins: &origins,
                top_origins,
                rp_id: RP_ID,
            },
        )
    }

    fn create(extra: &str) -> Vec<u8> {
        format!(
            r#"{{"type":"webauthn.create","challenge":"{CHALLENGE}","origin":"{ORIGIN}"{extra}}}"#
        )
        .into_bytes()
    }

    fn get(extra: &str) -> Vec<u8> {
        format!(r#"{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":"{ORIGIN}"{extra}}}"#)
            .into_bytes()
    }

    #[test]
    fn accepts_the_expected_type_challenge_and_origin() {
        assert!(check(&get(""), Ceremony::Get).is_ok());
        assert!(check(&get(""), Ceremony::Create).is_err());
        assert!(check(&get(r#","crossOrigin":false"#), Ceremony::Get).is_ok());
    }

    #[test]
    fn refuses_a_byte_order_mark_invalid_utf8_and_duplicate_members() {
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend(get(""));
        assert_eq!(check(&bom, Ceremony::Get), Err(Invalid));
        let mut invalid = get("");
        invalid.insert(1, 0xff);
        assert_eq!(check(&invalid, Ceremony::Get), Err(Invalid));
        assert_eq!(
            check(&get(r#","origin":"https://evil.test""#), Ceremony::Get),
            Err(Invalid)
        );
    }

    #[test]
    fn refuses_client_data_that_is_not_an_object() {
        let json = format!(r#"["webauthn.get","{CHALLENGE}","{ORIGIN}",null,null]"#);
        assert_eq!(check(json.as_bytes(), Ceremony::Get), Err(Invalid));
        assert_eq!(check(b"null", Ceremony::Get), Err(Invalid));
    }

    #[test]
    fn refuses_another_origin_or_a_non_string_one() {
        let json =
            format!(r#"{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":["{ORIGIN}"]}}"#);
        assert_eq!(check(json.as_bytes(), Ceremony::Get), Err(Invalid));
        let json =
            format!(r#"{{"type":"webauthn.get","challenge":"{CHALLENGE}","origin":"{ORIGIN}/"}}"#);
        assert_eq!(check(json.as_bytes(), Ceremony::Get), Err(Invalid));
    }

    #[test]
    fn refuses_a_cross_origin_ceremony_by_default() {
        for ceremony in [Ceremony::Create, Ceremony::Get] {
            let json = |extra: &str| match ceremony {
                Ceremony::Create => create(extra),
                Ceremony::Get => get(extra),
            };
            for extra in [
                r#","crossOrigin":true"#,
                r#","crossOrigin":true,"topOrigin":"https://a.test""#,
                r#","crossOrigin":1"#,
                r#","topOrigin":"https://a.test""#,
                r#","crossOrigin":false,"topOrigin":"https://a.test""#,
                r#","topOrigin":{}"#,
            ] {
                assert_eq!(check(&json(extra), ceremony), Err(Invalid), "{extra}");
            }
            for extra in [
                r#","crossOrigin":false"#,
                r#","crossOrigin":null"#,
                r#","topOrigin":"""#,
                r#","topOrigin":null"#,
                r#","topOrigin":0"#,
            ] {
                assert!(check(&json(extra), ceremony).is_ok(), "{extra}");
            }
        }
    }

    #[test]
    fn accepts_a_cross_origin_ceremony_only_under_an_allowed_top_origin() {
        let allowed = vec!["https://portal.test".to_owned()];
        for ceremony in [Ceremony::Create, Ceremony::Get] {
            let json = |extra: &str| match ceremony {
                Ceremony::Create => create(extra),
                Ceremony::Get => get(extra),
            };
            let accepted = |extra: &str| check_with_top_origins(&json(extra), ceremony, &allowed);
            assert!(accepted(r#","crossOrigin":true,"topOrigin":"https://portal.test""#).is_ok());
            assert_eq!(
                accepted(r#","crossOrigin":true,"topOrigin":"https://evil.test""#),
                Err(Invalid)
            );
            assert_eq!(accepted(r#","crossOrigin":true"#), Err(Invalid));
            assert_eq!(
                accepted(r#","crossOrigin":true,"topOrigin":["https://portal.test"]"#),
                Err(Invalid)
            );
            assert_eq!(
                accepted(r#","crossOrigin":false,"topOrigin":"https://portal.test""#),
                Err(Invalid)
            );
            assert!(accepted("").is_ok());
        }
    }

    #[test]
    fn checks_the_token_binding_status_each_ceremony_accepts() {
        let create = |status: &str| {
            format!(
                r#"{{"type":"webauthn.create","challenge":"{CHALLENGE}","origin":"{ORIGIN}","tokenBinding":{{"status":"{status}"}}}}"#
            )
            .into_bytes()
        };
        let binding = |status: &str| get(&format!(r#","tokenBinding":{{"status":"{status}"}}"#));
        assert!(check(&create("not-supported"), Ceremony::Create).is_ok());
        assert!(check(&create("notSupported"), Ceremony::Create).is_err());
        assert!(check(&binding("notSupported"), Ceremony::Get).is_ok());
        assert!(check(&binding("not-supported"), Ceremony::Get).is_err());
        assert!(check(&binding("present"), Ceremony::Get).is_ok());
        assert!(check(&binding("bogus"), Ceremony::Get).is_err());
        assert!(check(&get(r#","tokenBinding":"present""#), Ceremony::Get).is_err());
        assert!(check(&get(r#","tokenBinding":false"#), Ceremony::Get).is_ok());
    }
}

#[test]
fn accepts_only_canonical_unpadded_base64url() {
    assert!(is_canonical_base64url("AQID"));
    assert!(is_canonical_base64url("AQ"));
    assert!(!is_canonical_base64url("AR"));
    assert!(!is_canonical_base64url("AQ=="));
    assert!(!is_canonical_base64url("A+/="));
}

#[test]
fn formats_the_aaguid_as_a_uuid() {
    let bytes: Vec<u8> = (0..16).collect();
    assert_eq!(
        format_aaguid(&bytes),
        "00010203-0405-0607-0809-0a0b0c0d0e0f"
    );
}

mod ceremonies {
    use super::*;

    fn client_data(kind: &str) -> Vec<u8> {
        format!(r#"{{"type":"{kind}","challenge":"{CHALLENGE}","origin":"{ORIGIN}"}}"#).into_bytes()
    }

    fn register(auth_data: Vec<u8>, credential_id: &[u8]) -> Result<VerifiedRegistration, Invalid> {
        let attestation = enc(&C::M(vec![
            (C::T("fmt"), C::T("none")),
            (C::T("attStmt"), C::M(Vec::new())),
            (C::T("authData"), C::B(auth_data)),
        ]));
        let id = base64url_encode(credential_id);
        let origins = origins();
        verify_registration(
            &RegistrationInput {
                id: &id,
                raw_id: &id,
                kind: "public-key",
                client_data_json: &base64url_encode(&client_data("webauthn.create")),
                attestation_object: &base64url_encode(&attestation),
                transports: &[],
            },
            &Expected {
                challenge: CHALLENGE,
                origins: &origins,
                top_origins: &[],
                rp_id: RP_ID,
            },
            &[PasskeyAlgorithm::EdDsa],
        )
    }

    fn ed25519() -> (PrivateKey, Vec<u8>) {
        let key = PrivateKey::generate(PublicKeyAlgorithm::EdDsa).unwrap();
        let cose = cose_key_of(&key);
        (key, cose)
    }

    fn with_rp_hash(mut auth_data: Vec<u8>, rp_id: &str) -> Vec<u8> {
        auth_data.splice(..32, digest(HashAlgorithm::Sha256, rp_id.as_bytes()));
        auth_data
    }

    #[test]
    fn registers_only_for_this_rp_id_with_user_presence() {
        let (_, cose) = ed25519();
        let id = [7; 16];
        let tail = attested_tail(&id, &cose);
        assert!(register(auth_data(FLAG_UP | FLAG_AT, 0, &tail), &id).is_ok());
        assert_eq!(
            register(
                with_rp_hash(auth_data(FLAG_UP | FLAG_AT, 0, &tail), "example.com"),
                &id
            ),
            Err(Invalid)
        );
        assert_eq!(register(auth_data(FLAG_AT, 0, &tail), &id), Err(Invalid));
        assert_eq!(register(auth_data(FLAG_UP, 0, &[]), &id), Err(Invalid));
    }

    #[test]
    fn registers_credential_ids_of_1_to_1023_bytes() {
        let (_, cose) = ed25519();
        for (len, ok) in [(1, true), (1023, true), (1024, false)] {
            let id = vec![3; len];
            let bytes = auth_data(FLAG_UP | FLAG_AT, 0, &attested_tail(&id, &cose));
            assert_eq!(register(bytes, &id).is_ok(), ok, "{len}");
        }
        let bytes = auth_data(FLAG_UP | FLAG_AT, 0, &attested_tail(&[], &cose));
        assert_eq!(register(bytes, &[]), Err(Invalid));
    }

    fn assert_with(
        key: &PrivateKey,
        cose: &[u8],
        auth_data: Vec<u8>,
    ) -> Result<VerifiedAssertion, Invalid> {
        let client_data = client_data("webauthn.get");
        let mut signed = auth_data.clone();
        signed.extend(digest(HashAlgorithm::Sha256, &client_data));
        let signature = key.sign(&signed).unwrap();
        let origins = origins();
        verify_assertion(
            &AssertionInput {
                id: "AQID",
                raw_id: "AQID",
                kind: "public-key",
                client_data_json: &base64url_encode(&client_data),
                authenticator_data: &base64url_encode(&auth_data),
                signature: &base64url_encode(&signature),
            },
            &Expected {
                challenge: CHALLENGE,
                origins: &origins,
                top_origins: &[],
                rp_id: RP_ID,
            },
            cose,
        )
    }

    #[test]
    fn verifies_assertions_only_for_this_rp_id_with_user_presence() {
        let (key, cose) = ed25519();
        let verified = assert_with(&key, &cose, auth_data(FLAG_UP | FLAG_UV, 4, &[])).unwrap();
        assert_eq!(verified.sign_count, 4);
        assert!(verified.user_verified);
        assert_eq!(
            assert_with(
                &key,
                &cose,
                with_rp_hash(auth_data(FLAG_UP, 4, &[]), "example.com")
            ),
            Err(Invalid)
        );
        assert_eq!(assert_with(&key, &cose, auth_data(0, 4, &[])), Err(Invalid));
    }
}
