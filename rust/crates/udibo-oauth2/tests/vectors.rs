//! Runs the shared vectors in `conformance/vectors/` that the ported modules cover.

use serde::Deserialize;
use udibo_oauth2::basic_auth::{BasicAuth, encode_basic_auth, parse_basic_auth};
use udibo_oauth2::error::{ErrorCode, OAuth2Error};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::pkce::{ChallengeMethods, validate_code_verifier};
use udibo_oauth2::scope::Scope;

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
        let parsed = case.input.parse::<Scope>();
        match case.tokens {
            Some(tokens) => {
                let scope = parsed.unwrap_or_else(|e| panic!("{}: {e}", case.name));
                assert_eq!(scope.tokens().collect::<Vec<_>>(), tokens, "{}", case.name);
                assert_eq!(scope.to_string(), tokens.join(" "), "{}", case.name);
            }
            None => {
                assert_eq!(
                    OAuth2Error::from(parsed.unwrap_err()).code(),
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

#[derive(Deserialize)]
struct ErrorResponseVectors {
    cases: Vec<ErrorResponseCase>,
}

#[derive(Deserialize)]
struct ErrorResponseCase {
    name: String,
    code: String,
    message: Option<String>,
    error_uri: Option<String>,
    #[serde(default)]
    extensions: serde_json::Map<String, serde_json::Value>,
    status: u16,
    oauth2: RenderedError,
    problem_details: RenderedError,
}

#[derive(Deserialize)]
struct RenderedError {
    content_type: String,
    body: serde_json::Value,
}

fn assert_rendered(name: &str, response: &udibo_oauth2::Response, expected: &RenderedError) {
    assert_eq!(
        response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .map(|v| v.to_str().ok()),
        Some(Some(expected.content_type.as_str())),
        "{name}: content type"
    );
    let body: serde_json::Value =
        serde_json::from_slice(response.body()).unwrap_or(serde_json::Value::Null);
    assert_eq!(body, expected.body, "{name}: body");
}

#[test]
fn error_response_vectors() {
    use udibo_oauth2::error::{ErrorFormat, OAuth2Error};
    let vectors: ErrorResponseVectors = load("error-responses.json");
    for case in vectors.cases {
        let code: ErrorCode = case
            .code
            .parse()
            .unwrap_or_else(|_| panic!("{}: unknown code", case.name));
        let mut error = OAuth2Error::new(code, case.message.unwrap_or_default());
        if let Some(uri) = case.error_uri {
            error = error.with_uri(uri);
        }
        for (name, value) in case.extensions {
            error = error.with_extension(name, value);
        }
        assert_eq!(
            error.status().as_u16(),
            case.status,
            "{}: status",
            case.name
        );
        let oauth2 = ErrorFormat::OAuth2.response(&error);
        assert_eq!(
            oauth2.status().as_u16(),
            case.status,
            "{}: status",
            case.name
        );
        assert_rendered(&case.name, &oauth2, &case.oauth2);
        let problem = ErrorFormat::ProblemDetails.response(&error);
        assert_eq!(
            problem.status().as_u16(),
            case.status,
            "{}: status",
            case.name
        );
        assert_rendered(&case.name, &problem, &case.problem_details);
    }
}

#[derive(Deserialize)]
struct GrantTypeVectors {
    cases: Vec<GrantTypeCase>,
}

#[derive(Deserialize)]
struct GrantTypeCase {
    name: String,
    value: String,
    valid: bool,
    known: bool,
}

#[test]
fn grant_type_vectors() {
    let vectors: GrantTypeVectors = load("grant-type.json");
    let mut known = Vec::new();
    for case in vectors.cases {
        match case.value.parse::<GrantType>() {
            Ok(grant_type) => {
                assert!(case.valid, "{}: accepted", case.name);
                assert_eq!(grant_type.as_str(), case.value, "{}", case.name);
                assert_eq!(!grant_type.is_extension(), case.known, "{}", case.name);
                if case.known {
                    known.push(grant_type);
                }
            }
            Err(_) => assert!(!case.valid, "{}: refused", case.name),
        }
    }
    assert!(
        GrantType::KNOWN
            .iter()
            .all(|grant_type| known.contains(grant_type))
    );
    assert_eq!(known.len(), GrantType::KNOWN.len());
}

#[cfg(all(feature = "authorization", feature = "public-suffix"))]
#[derive(Deserialize)]
struct RedirectUriVectors {
    cases: Vec<RedirectUriCase>,
}

#[cfg(all(feature = "authorization", feature = "public-suffix"))]
#[derive(Deserialize)]
struct RedirectUriCase {
    name: String,
    registered: Vec<String>,
    redirect_uri: String,
    public_suffix_list: bool,
    #[serde(rename = "match")]
    matched: Option<String>,
}

#[cfg(all(feature = "authorization", feature = "public-suffix"))]
#[test]
fn redirect_uri_vectors() {
    use udibo_oauth2::authorization::redirect_uri::{IsPublicSuffix, match_redirect_uri};
    use udibo_oauth2::public_suffix::is_public_suffix;

    let vectors: RedirectUriVectors = load("redirect-uri.json");
    assert!(!vectors.cases.is_empty());
    for case in vectors.cases {
        let list: Option<&IsPublicSuffix> = case
            .public_suffix_list
            .then_some(&is_public_suffix as &IsPublicSuffix);
        assert_eq!(
            match_redirect_uri(&case.registered, &case.redirect_uri, list),
            case.matched.as_deref(),
            "{}",
            case.name
        );
    }
}

#[cfg(feature = "client")]
mod check_answer {
    use std::collections::BTreeMap;

    use bytes::Bytes;
    use serde::Deserialize;
    use serde_json::Value;
    use udibo_oauth2::client::{CheckPermissionsOptions, CheckResource, check_permissions};
    use udibo_oauth2::error::ErrorCode;
    use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};

    use super::load;

    #[derive(Deserialize)]
    struct Vectors {
        cases: Vec<Case>,
    }

    #[derive(Deserialize)]
    struct Case {
        name: String,
        permissions: Vec<String>,
        resource: Option<CheckResource>,
        answer: Value,
        accepted: bool,
        result: Option<Answer>,
    }

    #[derive(Deserialize)]
    struct Answer {
        subject: String,
        resource: Option<CheckResource>,
        results: BTreeMap<String, bool>,
    }

    struct Answering(Value);

    #[async_trait::async_trait]
    impl HttpClient for Answering {
        async fn send(
            &self,
            _request: http::Request<Bytes>,
            _limits: HttpLimits,
        ) -> Result<http::Response<Bytes>, HttpError> {
            Ok(http::Response::builder()
                .header(http::header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(self.0.to_string()))
                .unwrap_or_default())
        }
    }

    #[test]
    fn check_answer_vectors() {
        let vectors: Vectors = load("check-answer.json");
        for case in vectors.cases {
            let mut options = CheckPermissionsOptions::new(
                "https://tenant.example.com/api/check",
                "token-1",
                case.permissions.clone(),
            );
            if let Some(resource) = case.resource.clone() {
                options = options.with_resource(resource);
            }
            let answered = futures_executor::block_on(check_permissions(
                &Answering(case.answer.clone()),
                &options,
            ));
            match (case.accepted, answered, case.result) {
                (true, Ok(result), Some(expected)) => {
                    assert_eq!(result.subject, expected.subject, "{}", case.name);
                    assert_eq!(result.resource, expected.resource, "{}", case.name);
                    assert_eq!(result.results, expected.results, "{}", case.name);
                }
                (false, Err(error), None) => {
                    assert_eq!(error.code(), ErrorCode::Server, "{}", case.name);
                    assert!(error.is_upstream(), "{} is not marked upstream", case.name);
                }
                (accepted, answered, _) => {
                    panic!(
                        "{}: expected accepted={accepted}, got {answered:?}",
                        case.name
                    )
                }
            }
        }
    }
}

#[cfg(any(feature = "resource", feature = "client", feature = "reqwest"))]
#[derive(Deserialize)]
struct PrivateAddressVectors {
    cases: Vec<PrivateAddressCase>,
}

#[cfg(any(feature = "resource", feature = "client", feature = "reqwest"))]
#[derive(Deserialize)]
struct PrivateAddressCase {
    name: String,
    url: String,
    address: String,
    public: bool,
}

#[cfg(any(feature = "resource", feature = "client", feature = "reqwest"))]
#[test]
fn private_address_vectors() {
    let vectors: PrivateAddressVectors = load("private-address.json");
    assert!(!vectors.cases.is_empty());
    for case in vectors.cases {
        let url = url::Url::parse(&case.url).unwrap_or_else(|e| panic!("{}: {e}", case.name));
        let address = match url.host() {
            Some(url::Host::Ipv4(address)) => std::net::IpAddr::V4(address),
            Some(url::Host::Ipv6(address)) => std::net::IpAddr::V6(address),
            other => panic!("{}: {other:?} is not an IP host", case.name),
        };
        assert_eq!(Some(address), case.address.parse().ok(), "{}", case.name);
        assert_eq!(
            udibo_oauth2::transport::is_public_address(address),
            case.public,
            "{}",
            case.name
        );
    }
}

#[cfg(feature = "authorization")]
#[derive(Deserialize)]
struct TextVectors {
    #[serde(rename = "formDecode")]
    form_decode: Vec<FormDecodeCase>,
    #[serde(rename = "nonNegativeInteger")]
    non_negative_integer: Vec<NonNegativeIntegerCase>,
}

#[cfg(feature = "authorization")]
#[derive(Deserialize)]
struct FormDecodeCase {
    name: String,
    body: String,
    pairs: Vec<(String, String)>,
}

#[cfg(feature = "authorization")]
#[derive(Deserialize)]
struct NonNegativeIntegerCase {
    name: String,
    input: String,
    value: Option<u64>,
}

#[cfg(feature = "authorization")]
#[test]
fn text_vectors() {
    use udibo_oauth2::authorization::{Form, parse_authentication_request};

    let vectors: TextVectors = load("text.json");
    assert!(!vectors.form_decode.is_empty());
    for case in vectors.form_decode {
        let form = Form::parse(case.body.as_bytes());
        let pairs: Vec<(String, String)> = form
            .iter()
            .map(|(name, value)| (name.to_owned(), value.to_owned()))
            .collect();
        assert_eq!(pairs, case.pairs, "{}", case.name);
    }
    assert!(!vectors.non_negative_integer.is_empty());
    for case in vectors.non_negative_integer {
        let mut body = b"max_age=".to_vec();
        body.extend(
            url::form_urlencoded::byte_serialize(case.input.as_bytes()).flat_map(str::bytes),
        );
        let parsed = parse_authentication_request(&Form::parse(&body), &[] as &[&str]);
        match case.value {
            Some(value) => assert_eq!(
                parsed.map(|request| request.max_age),
                Ok(Some(value)),
                "{}",
                case.name
            ),
            None => assert_eq!(
                parsed.map_err(|error| error.code()),
                Err(ErrorCode::InvalidRequest),
                "{}",
                case.name
            ),
        }
    }
}
