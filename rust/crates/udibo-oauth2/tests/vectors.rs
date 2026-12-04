//! Runs the shared vectors in `conformance/vectors/` that the ported modules cover.

use serde::Deserialize;
use udibo_oauth2::basic_auth::{BasicAuth, encode_basic_auth, parse_basic_auth};
use udibo_oauth2::error::ErrorCode;
use udibo_oauth2::pkce::{ChallengeMethods, validate_code_verifier};
use udibo_oauth2::scope::{BasicScope, Scope};

#[expect(
    clippy::unwrap_used,
    reason = "a missing or malformed vector file fails the test"
)]
fn load<T: for<'de> Deserialize<'de>>(name: &str) -> T {
    let path = format!(
        "{}/../../../conformance/vectors/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap()
}

#[derive(Deserialize)]
struct ScopeVectors {
    cases: Vec<ScopeCase>,
}

#[derive(Deserialize)]
struct ScopeCase {
    name: String,
    input: String,
    tokens: Option<Vec<String>>,
}

#[test]
fn scope_vectors() {
    let vectors: ScopeVectors = load("scope.json");
    for case in vectors.cases {
        let parsed = case.input.parse::<BasicScope>();
        match case.tokens {
            Some(tokens) => {
                let scope = parsed.unwrap_or_else(|e| panic!("{}: {e}", case.name));
                assert_eq!(scope.tokens().collect::<Vec<_>>(), tokens, "{}", case.name);
                assert_eq!(scope.to_string(), tokens.join(" "), "{}", case.name);
            }
            None => {
                assert_eq!(
                    parsed.unwrap_err().code(),
                    ErrorCode::InvalidScope,
                    "{}",
                    case.name
                );
            }
        }
    }
}

#[derive(Deserialize)]
struct PkceVectors {
    challenges: Vec<ChallengeCase>,
    verifiers: Vec<VerifierCase>,
}

#[derive(Deserialize)]
struct ChallengeCase {
    name: String,
    verifier: String,
    method: String,
    challenge: String,
}

#[derive(Deserialize)]
struct VerifierCase {
    name: String,
    verifier: String,
    valid: bool,
}

#[test]
fn pkce_vectors() {
    let vectors: PkceVectors = load("pkce.json");
    let methods = ChallengeMethods::default();
    for case in vectors.challenges {
        let method = methods.get(Some(&case.method)).unwrap();
        assert_eq!(
            method.challenge(&case.verifier),
            case.challenge,
            "{}",
            case.name
        );
    }
    for case in vectors.verifiers {
        assert_eq!(
            validate_code_verifier(&case.verifier),
            case.valid,
            "{}",
            case.name
        );
    }
}

#[derive(Deserialize)]
struct BasicAuthVectors {
    parse: Vec<ParseCase>,
    encode: Vec<EncodeCase>,
}

#[derive(Deserialize)]
struct ParseCase {
    name: String,
    header: String,
    credentials: Option<Credentials>,
}

#[derive(Deserialize)]
struct Credentials {
    name: String,
    pass: String,
}

#[derive(Deserialize)]
struct EncodeCase {
    client_id: String,
    client_secret: String,
    header: String,
}

#[test]
fn basic_auth_vectors() {
    let vectors: BasicAuthVectors = load("basic-auth.json");
    for case in vectors.parse {
        let parsed = parse_basic_auth(Some(&case.header));
        match case.credentials {
            Some(Credentials { name, pass }) => {
                assert_eq!(parsed, Ok(BasicAuth { name, pass }), "{}", case.name);
            }
            None => {
                assert_eq!(
                    parsed.unwrap_err().code(),
                    ErrorCode::InvalidClient,
                    "{}",
                    case.name
                );
            }
        }
    }
    for case in vectors.encode {
        assert_eq!(
            encode_basic_auth(&case.client_id, &case.client_secret),
            case.header
        );
    }
}
