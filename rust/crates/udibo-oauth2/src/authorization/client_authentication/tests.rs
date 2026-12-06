use crate::error::ServiceError;
use std::sync::Mutex;

use futures_executor::block_on;
use http::HeaderValue;

use super::*;
use crate::basic_auth::encode_basic_auth;
use crate::models::Client;
use crate::services::async_trait;

#[derive(Clone, Debug)]
struct TestClient {
    id: String,
}

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.id
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = String;
}

#[derive(Default)]
struct Clients {
    seen: Mutex<Vec<(String, Option<String>)>>,
}

#[async_trait]
impl ClientService<App> for Clients {
    async fn get(&self, id: &str) -> Result<Option<TestClient>, ServiceError> {
        Ok((id == "endpoint-client" || id == "public-client")
            .then(|| TestClient { id: id.to_owned() }))
    }

    async fn get_authenticated(
        &self,
        id: &str,
        secret: Option<&str>,
    ) -> Result<Option<TestClient>, ServiceError> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push((id.to_owned(), secret.map(str::to_owned)));
        }
        let ok = match id {
            "endpoint-client" => secret == Some("secret"),
            "public-client" => secret.is_none_or(str::is_empty),
            _ => false,
        };
        Ok(ok.then(|| TestClient { id: id.to_owned() }))
    }

    async fn get_user(&self, _client: &TestClient) -> Result<Option<String>, ServiceError> {
        Ok(None)
    }
}

const ASSERTION_TYPE: &str = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";

fn headers(authorizations: &[&str]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    for value in authorizations {
        headers.append(AUTHORIZATION, HeaderValue::from_str(value).unwrap());
    }
    headers
}

fn basic(id: &str, secret: &str) -> String {
    encode_basic_auth(id, secret)
}

fn form(pairs: &[(&str, &str)]) -> Form {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish();
    Form::parse(body.as_bytes())
}

fn extract(
    authorizations: &[&str],
    pairs: &[(&str, &str)],
) -> Result<PresentedCredentials, OAuth2Error> {
    extract_client_credentials(&headers(authorizations), &form(pairs))
}

fn refusal(authorizations: &[&str], pairs: &[(&str, &str)]) -> (ErrorCode, String) {
    let error = extract(authorizations, pairs).unwrap_err();
    (error.code(), error.exposed_description().to_owned())
}

fn multiple() -> (ErrorCode, String) {
    (
        ErrorCode::InvalidRequest,
        "multiple client authentication methods".to_owned(),
    )
}

#[test]
fn rejects_a_request_presenting_no_client_credentials() {
    assert_eq!(
        refusal(&[], &[]),
        (
            ErrorCode::InvalidClient,
            "client authentication required".to_owned()
        )
    );
}

#[test]
fn rejects_an_unsupported_authorization_header() {
    assert_eq!(
        refusal(&["Bearer some-token"], &[]),
        (
            ErrorCode::InvalidClient,
            "unsupported authorization header".to_owned()
        )
    );
}

#[test]
fn treats_an_empty_authorization_header_as_absent() {
    assert_eq!(
        refusal(&[""], &[]),
        (
            ErrorCode::InvalidClient,
            "client authentication required".to_owned()
        )
    );
}

#[test]
fn falls_back_to_body_credentials_when_the_authorization_header_is_not_basic() {
    let presented = extract(
        &["Bearer some-token"],
        &[
            ("client_id", "endpoint-client"),
            ("client_secret", "secret"),
        ],
    )
    .unwrap();
    assert_eq!(presented.transport, CredentialTransport::Body);
    assert_eq!(presented.credentials.client_id, "endpoint-client");
    assert_eq!(presented.secret(), Some("secret"));
}

#[test]
fn reads_basic_credentials() {
    let presented = extract(&[&basic("endpoint-client", "secret")], &[]).unwrap();
    assert_eq!(presented.transport, CredentialTransport::Basic);
    assert_eq!(presented.credentials.client_id, "endpoint-client");
    assert_eq!(presented.secret(), Some("secret"));
}

#[test]
fn reads_a_body_client_id_alone_as_a_public_client() {
    let presented = extract(&[], &[("client_id", "public-client")]).unwrap();
    assert_eq!(presented.transport, CredentialTransport::Body);
    assert!(presented.credentials.client_secret.is_none());
}

#[test]
fn refuses_basic_credentials_together_with_another_method() {
    let header = basic("endpoint-client", "secret");
    for extra in [
        &[
            ("client_id", "endpoint-client"),
            ("client_secret", "secret"),
        ][..],
        &[("client_secret", "secret")],
        &[
            ("client_assertion_type", ASSERTION_TYPE),
            ("client_assertion", "header.payload.signature"),
        ],
        &[("client_assertion_type", ASSERTION_TYPE)],
    ] {
        assert_eq!(refusal(&[&header], extra), multiple(), "{extra:?}");
    }
}

#[test]
fn refuses_a_body_secret_together_with_a_client_assertion() {
    for assertion in [
        ("client_assertion_type", ASSERTION_TYPE),
        ("client_assertion", "header.payload.signature"),
    ] {
        assert_eq!(
            refusal(
                &[],
                &[
                    ("client_id", "endpoint-client"),
                    ("client_secret", "secret"),
                    assertion
                ]
            ),
            multiple()
        );
    }
}

#[test]
fn recognizes_the_basic_scheme_case_insensitively_and_before_a_tab() {
    let encoded = basic("endpoint-client", "secret");
    let token = encoded.strip_prefix("Basic ").unwrap();
    for header in [
        format!("basic {token}"),
        format!("BASIC {token}"),
        format!("Basic\t{token}"),
    ] {
        assert_eq!(
            refusal(
                &[&header],
                &[
                    ("client_id", "endpoint-client"),
                    ("client_secret", "secret")
                ]
            ),
            multiple(),
            "{header}"
        );
    }
}

#[test]
fn refuses_basic_credentials_sent_as_a_second_authorization_header_with_body_credentials() {
    assert_eq!(
        refusal(
            &["Bearer some-token", &basic("endpoint-client", "secret")],
            &[
                ("client_id", "endpoint-client"),
                ("client_secret", "secret")
            ]
        ),
        multiple()
    );
}

#[test]
fn finds_the_basic_scheme_only_at_the_start_of_a_comma_separated_segment() {
    let body = [
        ("client_id", "endpoint-client"),
        ("client_secret", "secret"),
    ];
    assert_eq!(refusal(&["Bearer x,  Basic abc"], &body), multiple());
    assert_eq!(refusal(&["Bearer x, Basic"], &body), multiple());
    for header in [
        "Basic,Bearer x",
        "Basicx abc",
        "Bearer Basic abc",
        "xBasic abc",
    ] {
        assert!(extract(&[header], &body).is_ok(), "{header}");
    }
}

#[test]
fn refuses_a_malformed_basic_header_together_with_a_body_client_secret() {
    assert_eq!(
        refusal(
            &["Basic invalid!!!"],
            &[
                ("client_id", "endpoint-client"),
                ("client_secret", "secret")
            ]
        ),
        multiple()
    );
}

#[test]
fn refuses_basic_credentials_alongside_a_body_client_id_naming_another_client() {
    assert_eq!(
        refusal(
            &[&basic("endpoint-client", "secret")],
            &[("client_id", "other-client")]
        ),
        (
            ErrorCode::InvalidRequest,
            "client_id does not match the Basic credentials".to_owned()
        )
    );
}

#[test]
fn accepts_basic_credentials_alongside_a_body_client_id_naming_the_same_client() {
    let presented = extract(
        &[&basic("endpoint-client", "secret")],
        &[("client_id", "endpoint-client")],
    )
    .unwrap();
    assert_eq!(presented.transport, CredentialTransport::Basic);
}

#[test]
fn answers_a_malformed_basic_header_with_invalid_client_even_when_the_body_names_a_client() {
    let (code, _) = refusal(&["Basic invalid!!!"], &[("client_id", "endpoint-client")]);
    assert_eq!(code, ErrorCode::InvalidClient);
}

#[test]
fn reads_header_bytes_that_are_not_utf_8_as_latin_1() {
    let mut map = HeaderMap::new();
    map.insert(
        AUTHORIZATION,
        HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
    );
    let presented =
        extract_client_credentials(&map, &form(&[("client_id", "public-client")])).unwrap();
    assert_eq!(presented.credentials.client_id, "public-client");
    map.insert(
        AUTHORIZATION,
        HeaderValue::from_bytes(b"Bearer \xff").unwrap(),
    );
    assert_eq!(
        extract_client_credentials(&map, &Form::default())
            .unwrap_err()
            .exposed_description(),
        "unsupported authorization header"
    );
}

fn authenticate(
    authorizations: &[&str],
    pairs: &[(&str, &str)],
) -> Result<AuthenticatedClient<App>, OAuth2Error> {
    let presented = extract(authorizations, pairs)?;
    block_on(authenticate_client_credentials(
        &presented,
        &Clients::default(),
    ))
}

#[test]
fn records_a_secret_verified_from_basic_as_client_secret_basic() {
    let client = authenticate(&[&basic("endpoint-client", "secret")], &[]).unwrap();
    assert_eq!(client.client.id, "endpoint-client");
    assert_eq!(client.method, ClientAuthMethod::ClientSecretBasic);
    assert_eq!(client.method.as_str(), "client_secret_basic");
}

#[test]
fn records_a_secret_verified_from_the_body_as_client_secret_post() {
    let client = authenticate(
        &[],
        &[
            ("client_id", "endpoint-client"),
            ("client_secret", "secret"),
        ],
    )
    .unwrap();
    assert_eq!(client.method, ClientAuthMethod::ClientSecretPost);
}

#[test]
fn records_a_client_id_alone_as_none() {
    let client = authenticate(&[], &[("client_id", "public-client")]).unwrap();
    assert_eq!(client.method, ClientAuthMethod::None);
    assert!(!client.method.verified_secret());
}

#[test]
fn records_an_empty_secret_as_none_but_still_presents_it_to_the_client_service() {
    let clients = Clients::default();
    for (authorizations, pairs) in [
        (vec![basic("public-client", "")], vec![]),
        (
            vec![],
            vec![("client_id", "public-client"), ("client_secret", "")],
        ),
    ] {
        let headers: Vec<&str> = authorizations.iter().map(String::as_str).collect();
        let presented = extract(&headers, &pairs).unwrap();
        let client = block_on(authenticate_client_credentials(&presented, &clients)).unwrap();
        assert_eq!(client.method, ClientAuthMethod::None);
    }
    let seen = clients.seen.lock().unwrap().clone();
    assert_eq!(
        seen,
        [
            ("public-client".to_owned(), Some(String::new())),
            ("public-client".to_owned(), Some(String::new())),
        ]
    );
}

#[test]
fn refuses_credentials_no_client_matches() {
    let error = authenticate(&[&basic("endpoint-client", "wrong")], &[]).unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidClient);
    assert_eq!(error.exposed_description(), "client authentication failed");
}

#[test]
fn trims_spaces_and_tabs_around_each_header_value_as_fetch_headers_do() {
    let encoded = basic("endpoint-client", "secret");
    let presented = extract(&[&format!("\t{encoded} \t")], &[]).unwrap();
    assert_eq!(presented.credentials.client_id, "endpoint-client");
    assert_eq!(presented.secret(), Some("secret"));
    assert_eq!(
        refusal(&["Basic  ", "Basicx"], &[("client_assertion", "+")]),
        (
            ErrorCode::InvalidClient,
            "unsupported authorization header".to_owned()
        )
    );
}

#[test]
fn joins_repeated_authorization_headers_with_a_comma_and_a_space() {
    assert_eq!(
        refusal(
            &["Bearer x", "Basic"],
            &[
                ("client_id", "endpoint-client"),
                ("client_secret", "secret")
            ]
        ),
        multiple()
    );
    let mut map = HeaderMap::new();
    map.append(AUTHORIZATION, HeaderValue::from_static("Bearer x"));
    map.append(AUTHORIZATION, HeaderValue::from_static("Basicx"));
    let body = form(&[
        ("client_id", "endpoint-client"),
        ("client_secret", "secret"),
    ]);
    assert!(extract_client_credentials(&map, &body).is_ok());
}

#[test]
fn fixed_answer_settles_application_failures() {
    assert_eq!(fixed_answer(Ok::<_, OAuth2Error>(7)).unwrap(), Some(7));
    let refused = OAuth2Error::new(ErrorCode::AccessDenied, "no");
    assert_eq!(fixed_answer::<(), _>(Err(refused)).unwrap(), None);
    let down = OAuth2Error::new(ErrorCode::Server, "down");
    assert_eq!(fixed_answer::<(), _>(Err(down.clone())).unwrap_err(), down);
    let busy = OAuth2Error::new(ErrorCode::TemporarilyUnavailable, "busy");
    let converted = fixed_answer::<(), _>(Err(busy)).unwrap_err();
    assert_eq!(converted.code(), ErrorCode::Server);
    assert!(std::error::Error::source(&converted).is_some());
    let plain = ServiceError::from(std::io::Error::other("database down"));
    let converted = fixed_answer::<(), _>(Err(plain)).unwrap_err();
    assert_eq!(converted.code(), ErrorCode::Server);
}
