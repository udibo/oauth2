use crate::error::ServiceError;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use futures_executor::block_on;
use serde_json::json;

use super::*;
use crate::models::{ActorClaim, TokenConfirmation};
use crate::scope::BasicScope;

fn vectors(name: &str) -> Value {
    let path = format!(
        "{}/../../../conformance/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        other => panic!("not an object: {other}"),
    }
}

fn es256() -> SigningKey {
    SigningKey::generate(SigningAlgorithm::Es256).unwrap()
}

fn decode(token: &str, index: usize) -> Map<String, Value> {
    let part = token.split('.').nth(index).unwrap();
    object(serde_json::from_slice(&base64url_decode(part).unwrap()).unwrap())
}

fn error_text(error: &OAuth2Error) -> String {
    error.description().unwrap_or_default().to_owned()
}

#[derive(Debug)]
struct At(SystemTime);

impl Clock for At {
    fn now(&self) -> SystemTime {
        self.0
    }
}

fn at(seconds: u64) -> At {
    At(UNIX_EPOCH + Duration::from_secs(seconds))
}

mod signing_and_verifying {
    use super::*;

    #[test]
    fn signs_a_jwt_that_verifies_against_the_published_public_jwk() {
        let key = es256();
        let token = key
            .sign_jwt(&json!({"sub": "user-1"}), &Map::new())
            .unwrap();
        let header = decode(&token, 0);
        assert_eq!(header["alg"], "ES256");
        assert_eq!(header["typ"], "JWT");
        assert_eq!(header["kid"], key.kid());
        let payload = verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).unwrap();
        assert_eq!(payload["sub"], "user-1");
    }

    #[test]
    fn rejects_a_tampered_token_and_a_wrong_key() {
        let key = es256();
        let token = key.sign_jwt(&json!({"sub": "a"}), &Map::new()).unwrap();
        let mut parts: Vec<&str> = token.split('.').collect();
        let forged = base64url_encode(br#"{"sub":"b"}"#);
        parts[1] = &forged;
        let tampered = parts.join(".");
        let options = VerifyJwtOptions::default();
        assert!(verify_jwt(&tampered, key.public_jwk(), &options).is_none());
        assert!(verify_jwt(&token, es256().public_jwk(), &options).is_none());
        assert!(verify_jwt("a.b", key.public_jwk(), &options).is_none());
        assert!(verify_jwt(&format!("{token}.x"), key.public_jwk(), &options).is_none());
    }

    #[test]
    fn round_trips_non_ascii_claim_values() {
        let key = es256();
        let token = key
            .sign_jwt(&json!({"name": "Zoë 日本"}), &Map::new())
            .unwrap();
        let payload = verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).unwrap();
        assert_eq!(payload["name"], "Zoë 日本");
    }

    #[test]
    fn rejects_a_token_whose_exp_has_passed_unless_told_to_ignore_it() {
        let key = es256();
        let token = key.sign_jwt(&json!({"exp": 1000}), &Map::new()).unwrap();
        let before = at(999);
        let after = at(1000);
        let jwk = key.public_jwk();
        assert!(
            verify_jwt(
                &token,
                jwk,
                &VerifyJwtOptions::default().with_clock(&before)
            )
            .is_some()
        );
        assert!(verify_jwt(&token, jwk, &VerifyJwtOptions::default().with_clock(&after)).is_none());
        assert!(
            verify_jwt(
                &token,
                jwk,
                &VerifyJwtOptions::default()
                    .with_clock(&after)
                    .ignoring_expiration()
            )
            .is_some()
        );
        let none = key.sign_jwt(&json!({}), &Map::new()).unwrap();
        assert!(verify_jwt(&none, jwk, &VerifyJwtOptions::default().with_clock(&after)).is_some());
    }

    #[test]
    fn refuses_a_token_whose_header_names_another_algorithm_than_the_keys() {
        let key = es256();
        let mut header = Map::new();
        header.insert("alg".into(), json!("ES384"));
        let token = key.sign_jwt(&json!({}), &header).unwrap();
        assert!(verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).is_none());
    }

    #[test]
    fn refuses_a_payload_that_is_not_an_object() {
        let key = es256();
        let token = key.sign_jwt(&json!([1, 2]), &Map::new()).unwrap();
        assert!(verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).is_none());
    }

    #[test]
    fn puts_header_members_after_alg_typ_and_kid_replacing_them_in_place() {
        let key = es256();
        let mut header = Map::new();
        header.insert("typ".into(), json!("at+jwt"));
        header.insert("cty".into(), json!("x"));
        let token = key.sign_jwt(&json!({}), &header).unwrap();
        let raw = base64url_decode(token.split('.').next().unwrap()).unwrap();
        assert_eq!(
            String::from_utf8(raw).unwrap(),
            format!(
                r#"{{"alg":"ES256","typ":"at+jwt","kid":"{}","cty":"x"}}"#,
                key.kid()
            )
        );
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn signs_the_shared_rs256_vectors_exactly() {
        #[derive(Serialize)]
        struct Payload<'a> {
            iss: &'a str,
            aud: &'a str,
            sub: &'a str,
            client_id: &'a str,
            iat: u64,
            exp: u64,
            jti: &'a str,
            scope: &'a str,
        }
        let file = vectors("jws.json");
        let cases = file["sign"].as_array().unwrap();
        assert_eq!(cases.len(), 2);
        for case in cases {
            let jwk = object(file["keys"][case["key"].as_str().unwrap()].clone());
            let key = SigningKey::from_jwk(&jwk).unwrap();
            let p = &case["payload"];
            let payload = Payload {
                iss: p["iss"].as_str().unwrap(),
                aud: p["aud"].as_str().unwrap(),
                sub: p["sub"].as_str().unwrap(),
                client_id: p["client_id"].as_str().unwrap(),
                iat: p["iat"].as_u64().unwrap(),
                exp: p["exp"].as_u64().unwrap(),
                jti: p["jti"].as_str().unwrap(),
                scope: p["scope"].as_str().unwrap(),
            };
            let mut header = object(case["header"].clone());
            header.remove("alg");
            header.remove("kid");
            let token = key.sign_jwt(&payload, &header).unwrap();
            assert_eq!(token, case["token"].as_str().unwrap(), "{}", case["name"]);
        }
    }

    #[test]
    fn checks_the_shared_vectors_signature_layer() {
        let file = vectors("jws.json");
        let now = at(file["now"].as_u64().unwrap());
        for case in file["verify"].as_array().unwrap() {
            let jwk = object(file["keys"][case["key"].as_str().unwrap()].clone());
            let verified = verify_jwt(
                case["token"].as_str().unwrap(),
                &jwk,
                &VerifyJwtOptions::default().with_clock(&now),
            );
            assert_eq!(
                verified.is_some(),
                case["signature_valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

mod keys {
    use super::*;

    #[test]
    fn round_trips_a_key_through_export_and_import() {
        let key = es256();
        let exported = key.to_jwk().unwrap();
        assert_eq!(exported["kid"], key.kid());
        assert_eq!(exported["alg"], "ES256");
        assert!(exported.contains_key("d"));
        let imported = SigningKey::from_jwk(&exported).unwrap();
        assert_eq!(imported.kid(), key.kid());
        assert_eq!(imported.public_jwk(), key.public_jwk());
        let token = imported.sign_jwt(&json!({}), &Map::new()).unwrap();
        assert!(verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).is_some());
    }

    #[test]
    fn gives_a_kid_less_jwk_its_rfc_7638_thumbprint_the_same_on_every_import() {
        let mut jwk = object(vectors("jws.json")["keys"]["es256-a"].clone());
        jwk.remove("kid");
        let first = SigningKey::from_jwk(&jwk).unwrap();
        let second = SigningKey::from_jwk(&jwk).unwrap();
        assert_eq!(first.kid(), jwk_thumbprint(&jwk).unwrap());
        assert_eq!(first.kid(), second.kid());
        assert_eq!(first.public_jwk()["kid"], first.kid());
    }

    #[test]
    fn keeps_the_kid_a_jwk_already_sets_and_refuses_one_that_is_not_a_string() {
        let mut jwk = object(vectors("jws.json")["keys"]["es256-a"].clone());
        assert_eq!(SigningKey::from_jwk(&jwk).unwrap().kid(), "es256-a");
        jwk.insert("kid".into(), json!(7));
        let error = SigningKey::from_jwk(&jwk).unwrap_err();
        assert_eq!(error_text(&error), "the signing key's kid must be a string");
    }

    #[test]
    fn publishes_only_public_material() {
        let key = es256();
        let names: Vec<&str> = key.public_jwk().keys().map(String::as_str).collect();
        assert_eq!(names, ["alg", "crv", "kid", "kty", "use", "x", "y"]);
        assert_eq!(key.public_jwk()["use"], "sig");
        let private = key.to_jwk().unwrap()["d"].as_str().unwrap().to_owned();
        let debug = format!("{key:?}");
        assert!(debug.contains(key.kid()) && !debug.contains(&private));
    }

    #[test]
    fn signs_and_publishes_ml_dsa_keys_as_akp_jwks() {
        for alg in [
            SigningAlgorithm::MlDsa44,
            SigningAlgorithm::MlDsa65,
            SigningAlgorithm::MlDsa87,
        ] {
            let key = SigningKey::generate(alg).unwrap();
            let names: Vec<&str> = key.public_jwk().keys().map(String::as_str).collect();
            assert_eq!(names, ["alg", "kid", "kty", "pub", "use"]);
            assert_eq!(key.public_jwk()["alg"], alg.as_str());
            let token = key.sign_jwt(&json!({}), &Map::new()).unwrap();
            assert!(verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).is_some());
            let imported = SigningKey::from_jwk(&key.to_jwk().unwrap()).unwrap();
            assert_eq!(imported.public_jwk(), key.public_jwk());
        }
    }

    #[test]
    fn reads_an_rsa_jwk_with_no_alg_as_rs256() {
        let mut jwk = object(vectors("jws.json")["keys"]["rs256-a"].clone());
        jwk.remove("alg");
        jwk.remove("kid");
        let result = SigningKey::from_jwk(&jwk);
        #[cfg(feature = "aws-lc-rs")]
        {
            let key = result.unwrap();
            assert_eq!(key.alg(), SigningAlgorithm::Rs256);
            assert_eq!(key.kid(), jwk_thumbprint(&jwk).unwrap());
            let names: Vec<&str> = key.public_jwk().keys().map(String::as_str).collect();
            assert_eq!(names, ["alg", "e", "kid", "kty", "n", "use"]);
        }
        #[cfg(not(feature = "aws-lc-rs"))]
        assert!(error_text(&result.unwrap_err()).starts_with("could not import the RS256"));
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn generates_a_2048_bit_rs256_key_that_round_trips() {
        let key = SigningKey::generate(SigningAlgorithm::Rs256).unwrap();
        let n = base64url_decode(key.public_jwk()["n"].as_str().unwrap()).unwrap();
        assert_eq!(n.len(), 256);
        let imported = SigningKey::from_jwk(&key.to_jwk().unwrap()).unwrap();
        let token = imported.sign_jwt(&json!({}), &Map::new()).unwrap();
        assert!(verify_jwt(&token, key.public_jwk(), &VerifyJwtOptions::default()).is_some());
        assert!(verify_jwt(&token, es256().public_jwk(), &VerifyJwtOptions::default()).is_none());
        let es = es256().sign_jwt(&json!({}), &Map::new()).unwrap();
        assert!(verify_jwt(&es, key.public_jwk(), &VerifyJwtOptions::default()).is_none());
    }

    #[cfg(feature = "aws-lc-rs")]
    #[test]
    fn refuses_an_rsa_key_whose_public_modulus_is_another_keys() {
        let file = vectors("jws.json");
        let mut jwk = object(file["keys"]["rs256-a"].clone());
        jwk.insert("n".into(), file["keys"]["rs256-b"]["n"].clone());
        let text = error_text(&SigningKey::from_jwk(&jwk).unwrap_err());
        assert!(
            text == "the RS256 signing key's public half does not verify its own signature"
                || text == "could not import the RS256 signing key: invalid key",
            "{text}"
        );
    }

    #[cfg(not(feature = "aws-lc-rs"))]
    #[test]
    fn refuses_rs256_generation_on_rust_crypto() {
        let error = SigningKey::generate(SigningAlgorithm::Rs256).unwrap_err();
        assert!(error_text(&error).starts_with("could not generate a RS256 signing key"));
    }

    #[test]
    fn refuses_a_jwk_whose_alg_does_not_match_its_key_type_or_is_unknown() {
        let mut jwk = object(vectors("jws.json")["keys"]["es256-a"].clone());
        jwk.insert("alg".into(), json!("RS256"));
        assert_eq!(
            error_text(&SigningKey::from_jwk(&jwk).unwrap_err()),
            "a RS256 signing key must be a RSA JWK"
        );
        jwk.insert("alg".into(), json!("HS256"));
        assert_eq!(
            error_text(&SigningKey::from_jwk(&jwk).unwrap_err()),
            "unsupported signing key algorithm: HS256"
        );
    }

    #[test]
    fn refuses_an_rsa_key_shorter_than_2048_bits() {
        let mut jwk = object(vectors("jws.json")["keys"]["rs256-a"].clone());
        let n = base64url_decode(jwk["n"].as_str().unwrap()).unwrap();
        jwk.insert("n".into(), json!(base64url_encode(&n[..255])));
        assert_eq!(
            error_text(&SigningKey::from_jwk(&jwk).unwrap_err()),
            "an RS256 signing key needs a modulus of at least 2048 bits"
        );
    }

    #[test]
    fn refuses_a_key_whose_public_half_does_not_match_its_private_half() {
        let file = vectors("jws.json");
        let mut jwk = object(file["keys"]["es256-a"].clone());
        jwk.insert("x".into(), file["keys"]["es256-b"]["x"].clone());
        jwk.insert("y".into(), file["keys"]["es256-b"]["y"].clone());
        let error = SigningKey::from_jwk(&jwk).unwrap_err();
        let text = error_text(&error);
        assert!(
            text == "the ES256 signing key's public half does not verify its own signature"
                || text.starts_with("could not import the ES256 signing key"),
            "{text}"
        );
    }
}

mod providers {
    use super::*;

    #[test]
    fn signs_with_the_first_key_by_default_and_with_the_key_for_a_named_algorithm() {
        let es = es256();
        let ml = SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap();
        let provider = StaticSigningKeyProvider::new([es.clone(), ml.clone()]).unwrap();
        block_on(async {
            assert_eq!(provider.signing_key(None).await.unwrap().kid(), es.kid());
            assert_eq!(
                provider
                    .signing_key(Some(SigningAlgorithm::MlDsa44))
                    .await
                    .unwrap()
                    .kid(),
                ml.kid()
            );
            let missing = provider
                .signing_key(Some(SigningAlgorithm::MlDsa87))
                .await
                .map_err(OAuth2Error::from)
                .unwrap_err();
            assert_eq!(error_text(&missing), "no current ML-DSA-87 signing key");
            assert_eq!(
                provider.public_jwks().await.unwrap().keys,
                [es.public_jwk().clone(), ml.public_jwk().clone()]
            );
        });
        assert_eq!(
            provider.signing_algorithms().as_ref(),
            [SigningAlgorithm::Es256, SigningAlgorithm::MlDsa44]
        );
    }

    #[test]
    fn refuses_two_current_keys_for_one_algorithm_a_shared_kid_and_no_keys() {
        let error = StaticSigningKeyProvider::new([es256(), es256()]).unwrap_err();
        assert!(error_text(&error).starts_with("more than one current ES256 signing key"));
        let key = es256();
        let mut twin = SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap();
        twin.kid = key.kid.clone();
        let error = StaticSigningKeyProvider::new([key, twin]).unwrap_err();
        assert!(error_text(&error).starts_with("two current signing keys share the kid"));
        let error = StaticSigningKeyProvider::new([]).unwrap_err();
        assert_eq!(error_text(&error), "at least one signing key is required");
        assert!(RotatingSigningKeyProvider::new([], [es256()]).is_err());
    }

    struct Bare(SigningKey);

    #[async_trait]
    impl SigningKeyProvider for Bare {
        async fn signing_key(
            &self,
            _alg: Option<SigningAlgorithm>,
        ) -> Result<SigningKey, ServiceError> {
            Ok(self.0.clone())
        }

        async fn public_jwks(&self) -> Result<Jwks, ServiceError> {
            Ok(Jwks::default())
        }
    }

    #[test]
    fn treats_a_provider_that_lists_no_algorithms_as_es256() {
        assert_eq!(
            Bare(es256()).signing_algorithms().as_ref(),
            [SigningAlgorithm::Es256]
        );
    }

    #[test]
    fn signs_with_the_current_key_only_and_publishes_current_then_previous() {
        let new = es256();
        let old = es256();
        let provider = RotatingSigningKeyProvider::new([new.clone()], [old.clone()]).unwrap();
        block_on(async {
            assert_eq!(provider.signing_key(None).await.unwrap().kid(), new.kid());
            let keys = provider.public_jwks().await.unwrap().keys;
            assert_eq!(keys, [new.public_jwk().clone(), old.public_jwk().clone()]);
            let token = old.sign_jwt(&json!({}), &Map::new()).unwrap();
            let kid = decode(&token, 0)["kid"].clone();
            let jwk = keys.iter().find(|jwk| jwk["kid"] == kid).unwrap();
            assert!(verify_jwt(&token, jwk, &VerifyJwtOptions::default()).is_some());
        });
    }

    #[test]
    fn stops_publishing_an_old_key_once_it_is_retired() {
        let new = es256();
        let provider = RotatingSigningKeyProvider::new([new.clone()], []).unwrap();
        let fixed = StaticSigningKeyProvider::new([new.clone()]).unwrap();
        block_on(async {
            assert_eq!(
                provider.public_jwks().await.unwrap(),
                fixed.public_jwks().await.unwrap()
            );
        });
        assert_eq!(provider.signing_algorithms(), fixed.signing_algorithms());
    }

    #[test]
    fn de_duplicates_a_previous_key_that_shares_a_current_kid() {
        let new = es256();
        let provider = RotatingSigningKeyProvider::new([new.clone()], [new.clone()]).unwrap();
        block_on(async {
            assert_eq!(provider.public_jwks().await.unwrap().keys.len(), 1);
        });
    }

    #[test]
    fn rotates_one_algorithm_while_another_stays_current() {
        let es = es256();
        let ml_new = SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap();
        let ml_old = SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap();
        let provider =
            RotatingSigningKeyProvider::new([es.clone(), ml_new.clone()], [ml_old.clone()])
                .unwrap();
        block_on(async {
            let key = provider
                .signing_key(Some(SigningAlgorithm::MlDsa44))
                .await
                .unwrap();
            assert_eq!(key.kid(), ml_new.kid());
            assert_eq!(provider.public_jwks().await.unwrap().keys.len(), 3);
        });
    }

    #[test]
    fn client_signing_key_refuses_an_algorithm_with_no_current_key_or_a_mismatched_key() {
        let provider = StaticSigningKeyProvider::new([es256()]).unwrap();
        block_on(async {
            let error = client_signing_key(
                &provider,
                "app",
                Some(SigningAlgorithm::MlDsa44),
                "ID tokens",
            )
            .await
            .unwrap_err();
            assert_eq!(
                error_text(&error),
                "client app requests ML-DSA-44 ID tokens, but no current ML-DSA-44 signing key is configured"
            );
            let liar = Bare(SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap());
            let error = client_signing_key(&liar, "app", Some(SigningAlgorithm::Es256), "x")
                .await
                .unwrap_err();
            assert_eq!(
                error_text(&error),
                "the signing key provider returned a ML-DSA-44 key for ES256"
            );
        });
    }
}

#[derive(Clone, Debug, Default)]
struct TestClient {
    id: String,
    access_alg: Option<SigningAlgorithm>,
    id_alg: Option<SigningAlgorithm>,
    format: AccessTokenFormat,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn id_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.id_alg
    }

    fn access_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.access_alg
    }

    fn access_token_format(&self) -> AccessTokenFormat {
        self.format
    }
}

fn client(id: &str) -> TestClient {
    TestClient {
        id: id.to_owned(),
        ..TestClient::default()
    }
}

#[derive(Clone, Debug)]
struct Types;

impl OAuth2Types for Types {
    type Client = TestClient;
    type User = String;
    type Scope = BasicScope;
}

mod jwt_token_generator {
    use super::*;

    const NOW: u64 = 1_767_225_600;

    fn generator(provider: StaticSigningKeyProvider) -> JwtTokenGenerator<Types> {
        JwtTokenGenerator::new(Arc::new(provider), "https://auth.example.com").with_clock(at(NOW))
    }

    fn issue(
        generator: &JwtTokenGenerator<Types>,
        request: &AccessTokenRequest<'_, Types>,
    ) -> Result<String, OAuth2Error> {
        block_on(generator.generate_access_token(request))
            .map(|token| token.expose_secret().to_owned())
            .map_err(OAuth2Error::from)
    }

    #[test]
    fn issues_an_at_jwt_with_the_protocol_claims() {
        let key = es256();
        let generator = generator(StaticSigningKeyProvider::new([key.clone()]).unwrap());
        let client = client("app");
        let user = "user-1".to_owned();
        let scope: BasicScope = "read write".parse().unwrap();
        let mut request = AccessTokenRequest::new(&client);
        request.user = Some(&user);
        request.scope = Some(&scope);
        let token = issue(&generator, &request).unwrap();
        assert_eq!(decode(&token, 0)["typ"], "at+jwt");
        let payload = verify_jwt(
            &token,
            key.public_jwk(),
            &VerifyJwtOptions::default().with_clock(&at(NOW)),
        )
        .unwrap();
        assert_eq!(payload["iss"], "https://auth.example.com");
        assert_eq!(payload["sub"], "user-1");
        assert_eq!(payload["client_id"], "app");
        assert_eq!(payload["aud"], "app");
        assert_eq!(payload["iat"], NOW);
        assert_eq!(payload["exp"], NOW + 3600);
        assert_eq!(payload["scope"], "read write");
        assert_eq!(payload["jti"].as_str().unwrap().len(), 36);
        assert!(!payload.contains_key("act") && !payload.contains_key("cnf"));
    }

    #[test]
    fn states_the_clients_id_as_sub_without_a_user_and_refuses_an_empty_user_id() {
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap());
        let client = client("machine");
        let token = issue(&generator, &AccessTokenRequest::new(&client)).unwrap();
        let payload = decode(&token, 1);
        assert_eq!(payload["sub"], "machine");
        assert!(!payload.contains_key("scope"));
        let empty = String::new();
        let mut request = AccessTokenRequest::new(&client);
        request.user = Some(&empty);
        let error = issue(&generator, &request).unwrap_err();
        assert_eq!(
            error_text(&error),
            "the user has no id to state as its subject"
        );
    }

    #[test]
    fn prefers_the_resource_then_the_configured_audience_then_the_client_id() {
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap())
            .with_audience("https://api.example.com");
        let client = client("app");
        let mut request = AccessTokenRequest::new(&client);
        assert_eq!(
            decode(&issue(&generator, &request).unwrap(), 1)["aud"],
            "https://api.example.com"
        );
        request.resource = Some("https://other.example.com/");
        assert_eq!(
            decode(&issue(&generator, &request).unwrap(), 1)["aud"],
            "https://other.example.com/"
        );
    }

    #[test]
    fn caps_exp_at_the_stored_expiry_and_the_lifetime() {
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap())
            .with_lifetime(Duration::from_secs(600));
        let client = client("app");
        let mut request = AccessTokenRequest::new(&client);
        assert_eq!(
            decode(&issue(&generator, &request).unwrap(), 1)["exp"],
            NOW + 600
        );
        request.expires_at = Some(UNIX_EPOCH + Duration::from_millis((NOW + 120) * 1000 + 999));
        assert_eq!(
            decode(&issue(&generator, &request).unwrap(), 1)["exp"],
            NOW + 120
        );
        request.expires_at = Some(UNIX_EPOCH + Duration::from_secs(NOW + 6000));
        assert_eq!(
            decode(&issue(&generator, &request).unwrap(), 1)["exp"],
            NOW + 600
        );
    }

    #[test]
    fn leaves_out_an_empty_scope() {
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap());
        let client = client("app");
        let scope = BasicScope::default();
        let mut request = AccessTokenRequest::new(&client);
        request.scope = Some(&scope);
        assert!(!decode(&issue(&generator, &request).unwrap(), 1).contains_key("scope"));
    }

    #[test]
    fn carries_the_actor_and_the_dpop_confirmation() {
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap());
        let client = client("app");
        let mut request = AccessTokenRequest::new(&client);
        request.extensions.actor = Some(ActorClaim {
            sub: "agent".into(),
            client_id: "agent-app".into(),
            act: None,
        });
        request.extensions.confirmation = Some(TokenConfirmation {
            jkt: "thumb".into(),
        });
        let payload = decode(&issue(&generator, &request).unwrap(), 1);
        assert_eq!(
            payload["act"],
            json!({"sub": "agent", "client_id": "agent-app"})
        );
        assert_eq!(payload["cnf"], json!({"jkt": "thumb"}));
    }

    type Call = (
        String,
        Option<String>,
        String,
        Option<AuthenticationContext>,
    );

    struct Claims {
        calls: Mutex<Vec<Call>>,
        claims: Map<String, Value>,
    }

    #[async_trait]
    impl UserClaims<Types> for Arc<Claims> {
        async fn user_claims(
            &self,
            user: &String,
            scope: Option<&BasicScope>,
            client: &TestClient,
            authentication_context: Option<&AuthenticationContext>,
        ) -> Result<Map<String, Value>, ServiceError> {
            self.calls.lock().unwrap().push((
                user.clone(),
                scope.map(ToString::to_string),
                client.id.clone(),
                authentication_context.cloned(),
            ));
            Ok(self.claims.clone())
        }
    }

    fn claims(claims: Value) -> Arc<Claims> {
        Arc::new(Claims {
            calls: Mutex::new(Vec::new()),
            claims: object(claims),
        })
    }

    #[test]
    fn merges_user_claims_into_the_resource_owners_token_under_the_protocol_claims() {
        let hook = claims(json!({
            "email": "ada@example.com",
            "iss": "evil", "sub": "evil", "aud": "evil", "client_id": "evil",
            "iat": 1, "exp": 1, "jti": "evil", "scope": "admin", "act": "evil", "cnf": "evil",
        }));
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap())
            .with_user_claims(hook.clone());
        let client = client("app");
        let user = "user-1".to_owned();
        let context = AuthenticationContext {
            auth_time: Some(NOW - 5),
            acr: Some("mfa".into()),
            amr: Some(vec!["pwd".into(), "otp".into()]),
        };
        let mut request = AccessTokenRequest::new(&client);
        request.user = Some(&user);
        request.authentication_context = Some(&context);
        let payload = decode(&issue(&generator, &request).unwrap(), 1);
        assert_eq!(payload["email"], "ada@example.com");
        assert_eq!(payload["iss"], "https://auth.example.com");
        assert_eq!(payload["sub"], "user-1");
        assert_eq!(payload["aud"], "app");
        assert_eq!(payload["client_id"], "app");
        assert_eq!(payload["iat"], NOW);
        assert_eq!(payload["exp"], NOW + 3600);
        assert_ne!(payload["jti"], "evil");
        for claim in ["scope", "act", "cnf"] {
            assert!(!payload.contains_key(claim), "{claim}");
        }
        assert_eq!(
            *hook.calls.lock().unwrap(),
            [("user-1".to_owned(), None, "app".to_owned(), Some(context))]
        );
    }

    #[test]
    fn never_asks_for_user_claims_for_a_machine_token() {
        let hook = claims(json!({"email": "x"}));
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap())
            .with_user_claims(hook.clone());
        let client = client("machine");
        let payload = decode(
            &issue(&generator, &AccessTokenRequest::new(&client)).unwrap(),
            1,
        );
        assert!(!payload.contains_key("email"));
        assert!(hook.calls.lock().unwrap().is_empty());
    }

    #[test]
    fn signs_a_clients_tokens_with_its_algorithm_and_others_with_the_default_key() {
        let es = es256();
        let ml = SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap();
        let generator = generator(StaticSigningKeyProvider::new([es.clone(), ml.clone()]).unwrap());
        let plain = client("plain");
        let quantum = TestClient {
            access_alg: Some(SigningAlgorithm::MlDsa44),
            ..client("quantum")
        };
        let token = issue(&generator, &AccessTokenRequest::new(&plain)).unwrap();
        assert_eq!(decode(&token, 0)["kid"], es.kid());
        let token = issue(&generator, &AccessTokenRequest::new(&quantum)).unwrap();
        assert_eq!(decode(&token, 0)["kid"], ml.kid());
        assert_eq!(decode(&token, 0)["alg"], "ML-DSA-44");
        let lonely = TestClient {
            access_alg: Some(SigningAlgorithm::MlDsa65),
            ..client("lonely")
        };
        let error = issue(&generator, &AccessTokenRequest::new(&lonely)).unwrap_err();
        assert_eq!(
            error_text(&error),
            "client lonely requests ML-DSA-65 access tokens, but no current ML-DSA-65 signing key is configured"
        );
    }

    #[test]
    fn issues_an_opaque_access_token_to_a_client_that_asks_for_one() {
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap());
        let opaque = TestClient {
            format: AccessTokenFormat::Opaque,
            ..client("opaque")
        };
        let token = issue(&generator, &AccessTokenRequest::new(&opaque)).unwrap();
        assert_eq!(token.len(), 43);
        assert!(!token.contains('.'));
        let user = "u".to_owned();
        let refresh =
            block_on(generator.generate_refresh_token(&RefreshTokenRequest::new(&opaque, &user)))
                .unwrap();
        assert_eq!(refresh.expose_secret().len(), 43);
    }

    #[test]
    fn refuses_an_access_token_over_its_budget_and_issues_one_at_it() {
        let client = client("app");
        let request = AccessTokenRequest::new(&client);
        let unlimited =
            generator(StaticSigningKeyProvider::new([es256()]).unwrap()).without_max_token_bytes();
        let size = issue(&unlimited, &request).unwrap().len();
        let at_budget = generator(StaticSigningKeyProvider::new([es256()]).unwrap())
            .with_max_token_bytes(NonZeroUsize::new(size).unwrap());
        assert_eq!(issue(&at_budget, &request).unwrap().len(), size);
        let under = generator(StaticSigningKeyProvider::new([es256()]).unwrap())
            .with_max_token_bytes(NonZeroUsize::new(size - 1).unwrap());
        let error = issue(&under, &request).unwrap_err();
        assert_eq!(
            error_text(&error),
            format!(
                "the ES256 access token for client app is {size} bytes, over the {}-byte max_token_bytes budget: release fewer claims, sign with a smaller algorithm, or raise max_token_bytes if every resource server accepts larger headers",
                size - 1
            )
        );
        assert_eq!(error.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn defaults_the_budgets_to_the_spec_values() {
        assert_eq!(DEFAULT_MAX_ID_TOKEN_BYTES, 3900);
        assert_eq!(DEFAULT_MAX_ACCESS_TOKEN_BYTES, 7900);
        let generator = generator(StaticSigningKeyProvider::new([es256()]).unwrap());
        assert_eq!(generator.max_token_bytes.map(NonZeroUsize::get), Some(7900));
    }
}

mod token_sizes {
    use super::*;

    const ISSUER: &str = "https://auth.example.com";

    #[test]
    fn reports_the_expected_size_of_each_token_a_client_would_receive() {
        let provider = StaticSigningKeyProvider::new([
            es256(),
            SigningKey::generate(SigningAlgorithm::MlDsa44).unwrap(),
        ])
        .unwrap();
        let client = TestClient {
            id_alg: Some(SigningAlgorithm::MlDsa44),
            ..client("dashboard")
        };
        let sizes = block_on(check_client_token_sizes(
            &client,
            &CheckClientTokenSizesOptions::new(&provider, ISSUER),
        ))
        .unwrap();
        let id = sizes.id_token.unwrap();
        let access = sizes.access_token.unwrap();
        assert_eq!(id.alg, SigningAlgorithm::MlDsa44);
        assert!(
            id.bytes > 3000 && id.bytes < DEFAULT_MAX_ID_TOKEN_BYTES,
            "{}",
            id.bytes
        );
        assert_eq!(access.alg, SigningAlgorithm::Es256);
        assert!(access.bytes < 600, "{}", access.bytes);
    }

    #[test]
    fn skips_the_id_token_on_request_and_the_access_token_for_an_opaque_client() {
        let provider = StaticSigningKeyProvider::new([es256()]).unwrap();
        let options = CheckClientTokenSizesOptions::new(&provider, ISSUER);
        let sizes = block_on(check_client_token_sizes(
            &client("machine"),
            &options.clone().without_id_token(),
        ))
        .unwrap();
        assert!(sizes.id_token.is_none() && sizes.access_token.is_some());
        let opaque = TestClient {
            format: AccessTokenFormat::Opaque,
            ..client("opaque")
        };
        let sizes = block_on(check_client_token_sizes(&opaque, &options)).unwrap();
        assert!(sizes.id_token.is_some() && sizes.access_token.is_none());
    }

    #[test]
    fn accepts_a_token_exactly_at_its_budget_and_refuses_it_one_byte_under() {
        let provider = StaticSigningKeyProvider::new([es256()]).unwrap();
        let clock = at(1_767_225_600);
        let client = client("app");
        let options = CheckClientTokenSizesOptions::new(&provider, ISSUER).with_clock(&clock);
        let sizes = block_on(check_client_token_sizes(&client, &options)).unwrap();
        let id = sizes.id_token.unwrap().bytes;
        let access = sizes.access_token.unwrap().bytes;
        let exact = options
            .clone()
            .with_max_id_token_bytes(NonZeroUsize::new(id).unwrap())
            .with_max_access_token_bytes(NonZeroUsize::new(access).unwrap());
        block_on(check_client_token_sizes(&client, &exact)).unwrap();
        let error = block_on(check_client_token_sizes(
            &client,
            &options
                .clone()
                .with_max_id_token_bytes(NonZeroUsize::new(id - 1).unwrap()),
        ))
        .unwrap_err();
        assert_eq!(
            error_text(&error),
            format!(
                "the ES256 ID token for client app would be about {id} bytes, over the {}-byte max_id_token_bytes budget",
                id - 1
            )
        );
        let error = block_on(check_client_token_sizes(
            &client,
            &options.with_max_access_token_bytes(NonZeroUsize::new(access - 1).unwrap()),
        ))
        .unwrap_err();
        assert!(
            error_text(&error).starts_with("the ES256 access token for client app would be about")
        );
    }

    #[test]
    fn counts_the_claims_subject_audience_and_scope_the_caller_passes() {
        let provider = StaticSigningKeyProvider::new([es256()]).unwrap();
        let client = client("app");
        let base = CheckClientTokenSizesOptions::new(&provider, ISSUER);
        let plain = block_on(check_client_token_sizes(&client, &base)).unwrap();
        let padded = block_on(check_client_token_sizes(
            &client,
            &base
                .clone()
                .with_id_token_claims(object(json!({"name": "x".repeat(300)})))
                .with_access_token_claims(object(json!({"roles": "y".repeat(300)})))
                .with_scope("openid profile"),
        ))
        .unwrap();
        assert!(padded.id_token.unwrap().bytes >= plain.id_token.unwrap().bytes + 400);
        assert!(padded.access_token.unwrap().bytes >= plain.access_token.unwrap().bytes + 400);
        let error = block_on(check_client_token_sizes(
            &client,
            &base.with_id_token_claims(object(json!({"name": "x".repeat(4000)}))),
        ))
        .unwrap_err();
        assert!(error_text(&error).contains("max_id_token_bytes"));
    }

    #[test]
    fn refuses_a_client_whose_id_or_access_token_algorithm_has_no_current_key() {
        let provider = StaticSigningKeyProvider::new([es256()]).unwrap();
        let options = CheckClientTokenSizesOptions::new(&provider, ISSUER);
        let id = TestClient {
            id_alg: Some(SigningAlgorithm::MlDsa44),
            ..client("a")
        };
        let error = block_on(check_client_token_sizes(&id, &options)).unwrap_err();
        assert!(error_text(&error).contains("requests ML-DSA-44 ID tokens"));
        let access = TestClient {
            access_alg: Some(SigningAlgorithm::MlDsa44),
            ..client("b")
        };
        let error = block_on(check_client_token_sizes(&access, &options)).unwrap_err();
        assert!(error_text(&error).contains("requests ML-DSA-44 access tokens"));
    }
}
