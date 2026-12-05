//! `describe("authorization response issuer (RFC 9207)")`. A
//! `resolve_origin` that throws has no Rust form: it answers an `Option`.

use std::sync::Arc;

use bytes::Bytes;
use http::StatusCode;
use http::header::LOCATION;
use http::request::Parts;
use serde_json::json;
use udibo_oauth2::Response;
use udibo_oauth2::authorization::AuthorizationServer;
use udibo_oauth2::authorization::grants::AuthorizationCodeGrant;
use udibo_oauth2::bff::{BffBuilder, BffCallbackError, OnCallbackError};
use udibo_oauth2::client::{DirectClient, DirectClientOptions};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::services::{Resolver, async_trait};
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits};
use udibo_oauth2_testing::MemoryContext;

use crate::{
    App, CLIENT_ID, CLIENT_SECRET, Context, Embedded, Endpoints, Fixture, ISSUER, REDIRECT_URI,
    Req, SESSION, Setup, SignedIn, TestApp, TestClient, authorize_at, body_text, cookie_value,
    fixture, header, jar, json, query_param,
};

const OTHER_ISSUER: &str = "https://evil.example";
const UNCHECKED_ISSUER: &str = "the authorization response issuer could not be checked";

fn issuer_client(
    fixture: &Fixture,
    http: Arc<dyn HttpClient>,
    client_id: &str,
) -> Arc<DirectClient> {
    let _ = fixture;
    Arc::new(
        DirectClient::new(
            DirectClientOptions::new(client_id, http)
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_issuer(ISSUER)
                .with_allow_insecure_endpoints(true),
        )
        .unwrap(),
    )
}

fn issuer_bff(fixture: &Fixture, edit: impl FnOnce(BffBuilder) -> BffBuilder) -> App {
    let client = issuer_client(fixture, fixture.http.clone(), CLIENT_ID);
    App::new(
        edit(fixture.setup(Setup {
            client: Some(client),
            ..Setup::default()
        }))
        .build()
        .unwrap(),
    )
}

fn with_iss(callback_path: &str, iss: Option<&str>) -> String {
    let mut url = url::Url::parse(&format!("{ISSUER}{callback_path}")).unwrap();
    let mut pairs: Vec<(String, String)> = url
        .query_pairs()
        .filter(|(name, _)| name != "iss")
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    if let Some(iss) = iss {
        pairs.push(("iss".to_owned(), iss.to_owned()));
    }
    url.query_pairs_mut().clear().extend_pairs(&pairs);
    format!("{}?{}", url.path(), url.query().unwrap_or(""))
}

#[test]
fn opens_a_session_when_the_callback_names_the_issuer() {
    let fixture = fixture();
    let app = issuer_bff(&fixture, |bff| bff);
    let begun = app.begin_login(&fixture, "/auth/login");
    assert_eq!(
        query_param(&format!("{ISSUER}{}", begun.callback_path), "iss").as_deref(),
        Some(ISSUER)
    );
    let response = app.send(Req::get(&begun.callback_path).cookies(&begun.cookies));
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/home"));
    assert!(cookie_value(&response, SESSION).is_some());
}

#[test]
fn refuses_a_callback_naming_another_issuer_without_redeeming_the_code() {
    let fixture = fixture();
    let app = issuer_bff(&fixture, |bff| bff);
    let begun = app.begin_login(&fixture, "/auth/login");

    let refused = app.send(
        Req::get(&with_iss(&begun.callback_path, Some(OTHER_ISSUER))).cookies(&begun.cookies),
    );
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let body = json(&refused);
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("does not match"),
        "{body}"
    );
    assert_eq!(cookie_value(&refused, SESSION), None);

    let genuine = app.send(Req::get(&begun.callback_path).cookies(&begun.cookies));
    assert_eq!(genuine.status(), StatusCode::FOUND);
    assert!(cookie_value(&genuine, SESSION).is_some());
}

#[test]
fn refuses_a_callback_without_iss_when_the_issuer_advertises_it() {
    let fixture = fixture();
    let app = issuer_bff(&fixture, |bff| bff);
    let begun = app.begin_login(&fixture, "/auth/login");
    let response =
        app.send(Req::get(&with_iss(&begun.callback_path, None)).cookies(&begun.cookies));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json(&response);
    assert_eq!(body["error"], "invalid_request");
    assert!(
        body["error_description"]
            .as_str()
            .unwrap()
            .contains("missing `iss`"),
        "{body}"
    );
}

#[test]
fn refuses_an_error_callback_naming_another_issuer_instead_of_reporting_its_error() {
    let fixture = fixture();
    let app = issuer_bff(&fixture, |bff| bff);
    let response = app.get(&format!(
        "/auth/callback?error=access_denied&state=x&iss={}",
        url::form_urlencoded::byte_serialize(OTHER_ISSUER.as_bytes()).collect::<String>()
    ));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(json(&response)["error"], "invalid_request");
}

#[derive(Default)]
struct Seen(std::sync::Mutex<Vec<BffCallbackError>>);

#[async_trait]
impl OnCallbackError for Seen {
    async fn on_callback_error(&self, _request: &Parts, error: BffCallbackError) -> Response {
        let target = format!("/sign-in?error={}", error.error);
        self.0.lock().unwrap().push(error);
        let mut response = Response::new(Bytes::new());
        *response.status_mut() = StatusCode::FOUND;
        response
            .headers_mut()
            .insert(LOCATION, target.parse().unwrap());
        response
    }
}

#[test]
fn routes_an_issuer_refusal_through_on_callback_error() {
    let fixture = fixture();
    let seen = Arc::new(Seen::default());
    let app = issuer_bff(&fixture, |bff| bff.on_callback_error(seen.clone()));
    let begun = app.begin_login(&fixture, "/auth/login");
    let response = app.send(
        Req::get(&with_iss(&begun.callback_path, Some(OTHER_ISSUER))).cookies(&begun.cookies),
    );
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        header(&response, LOCATION).as_deref(),
        Some("/sign-in?error=invalid_request")
    );
    let seen = seen.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].error, "invalid_request");
    assert!(seen[0].error_description.contains("does not match"));
    let cause = seen[0].cause.as_ref().unwrap();
    let cause = cause.downcast_ref::<OAuth2Error>().unwrap();
    assert_eq!(cause.code().as_str(), "invalid_request");
}

enum Discovery {
    Status(u16),
    NotFoundJson(&'static str),
    Unreachable,
}

#[async_trait]
impl HttpClient for Discovery {
    async fn send(
        &self,
        _request: http::Request<Bytes>,
        _limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let (status, body) = match self {
            Self::Status(status) => (*status, Bytes::new()),
            Self::NotFoundJson(sentinel) => (
                404,
                Bytes::from(
                    json!({ "error": "not_found", "error_description": sentinel }).to_string(),
                ),
            ),
            Self::Unreachable => {
                return Err(HttpError::transport(std::io::Error::other("fetch failed")));
            }
        };
        let mut response = http::Response::new(body);
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        Ok(response)
    }
}

fn discovery_failing(discovery: Discovery) -> App {
    let fixture = fixture();
    let client = issuer_client(&fixture, Arc::new(discovery), CLIENT_ID);
    App::new(
        fixture
            .setup(Setup {
                client: Some(client),
                ..Setup::default()
            })
            .build()
            .unwrap(),
    )
}

fn callback_naming_the_issuer() -> String {
    format!(
        "/auth/callback?code=abc&state=x&iss={}",
        url::form_urlencoded::byte_serialize(ISSUER.as_bytes()).collect::<String>()
    )
}

#[test]
fn reports_a_discovery_failure_at_the_callback_as_server_error() {
    let app = discovery_failing(Discovery::Status(503));
    let response = app.get(&callback_naming_the_issuer());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(&response),
        json!({ "error": "server_error", "error_description": UNCHECKED_ISSUER })
    );
}

#[test]
fn keeps_the_discovery_endpoints_own_error_out_of_the_callback_response() {
    let sentinel = "sentinel-text-from-the-discovery-endpoint";
    let app = discovery_failing(Discovery::NotFoundJson(sentinel));
    let response = app.get(&callback_naming_the_issuer());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(&response),
        json!({ "error": "server_error", "error_description": UNCHECKED_ISSUER })
    );
    assert!(!body_text(&response).contains(sentinel));
}

#[test]
fn reports_an_unreachable_discovery_endpoint_at_the_callback_as_temporarily_unavailable() {
    let app = discovery_failing(Discovery::Unreachable);
    let response = app.get(&callback_naming_the_issuer());
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        json(&response),
        json!({ "error": "temporarily_unavailable", "error_description": UNCHECKED_ISSUER })
    );
}

/// Gives each request the issuer of the origin it reached.
struct PerOrigin(Context);

#[async_trait]
impl Resolver<TestApp> for PerOrigin {
    type Context = Context;

    async fn resolve(&self, request: &Parts) -> Result<Context, ServiceError> {
        let origin = request
            .uri
            .scheme_str()
            .zip(request.uri.authority())
            .map(|(scheme, authority)| format!("{scheme}://{authority}"))
            .unwrap_or_else(|| ISSUER.to_owned());
        let mut context = MemoryContext::<TestApp>::new(Some(&origin));
        context.users = self.0.users.clone();
        context.clients = self.0.clients.clone();
        context.codes = self.0.codes.clone();
        context.tokens = self.0.tokens.clone();
        Ok(Arc::new(context))
    }
}

#[test]
fn accepts_the_issuer_of_the_origin_resolve_origin_retargeted_sign_in_at() {
    const PREVIEW: &str = "http://preview.localhost";
    let fixture = fixture();
    fixture
        .clients
        .add(
            TestClient {
                id: "preview-bff".to_owned(),
                grants: vec![GrantType::AuthorizationCode],
                redirect_uris: vec![REDIRECT_URI.to_owned(), format!("{PREVIEW}/auth/callback")],
            },
            Some(CLIENT_SECRET),
            Some("user-1"),
        )
        .unwrap();
    let mut shared = MemoryContext::<TestApp>::new(Some(ISSUER));
    shared.users = fixture.users.clone();
    shared.clients = fixture.clients.clone();
    shared.codes = fixture.codes.clone();
    shared.tokens = fixture.tokens.clone();
    let server: Arc<dyn Endpoints> = Arc::new(
        AuthorizationServer::builder(PerOrigin(Arc::new(shared)))
            .authorization_code(AuthorizationCodeGrant::new())
            .build()
            .unwrap(),
    );
    let client = issuer_client(&fixture, Embedded::over(server.clone()), "preview-bff");
    let app = App::new(
        fixture
            .setup(Setup {
                client: Some(client),
                ..Setup::default()
            })
            .resolve_origin(Arc::new(|_| Some(PREVIEW.to_owned())))
            .build()
            .unwrap(),
    );

    let login = app.get(&format!("{PREVIEW}/auth/login"));
    assert_eq!(login.status(), StatusCode::FOUND, "{login:?}");
    let callback = authorize_at(
        server.as_ref(),
        &header(&login, LOCATION).unwrap(),
        SignedIn::default(),
    );
    assert_eq!(query_param(&callback, "iss").as_deref(), Some(PREVIEW));

    let response = app.send(Req::get(&callback).cookies(&jar(&login)));
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert_eq!(header(&response, LOCATION).as_deref(), Some("/home"));
    assert!(cookie_value(&response, SESSION).is_some());
}
