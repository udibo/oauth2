//! `describe("protect convenience")` and `describe("auth errors keep the
//! session cookie a refresh set")`. [`guard`] runs the axum adapter's
//! `protect` middleware in front of a route answering 200 with the
//! authenticated user's id.
//!
//! Not ported: "works after an upstream middleware has already consumed the
//! request body" (`protect` reads the request head, never its body) and the
//! two "rejects with a clear error when constructed without resourceServer"
//! cases (`protect` takes the resource server as an argument, and a
//! required scope as another, in place of `requireScope`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, COOKIE, HOST, SET_COOKIE, WWW_AUTHENTICATE};
use http::request::Parts;
use http::{HeaderValue, StatusCode};
use udibo_oauth2::bff::{AttachToken, Bff, EncryptedCookieSessionStore};
use udibo_oauth2::client::TokenBundle;
use udibo_oauth2::error::{ServiceError, error_response};
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{Resolver, ResourceContext, async_trait};
use udibo_oauth2::{Request, Response};
use udibo_oauth2_axum::bff::BffRoutes;
use udibo_oauth2_axum::resource::{Protected, Require};
use udibo_oauth2_testing::bff::{
    AuthenticatedTestSession, TestSession, create_authenticated_test_session, create_test_session,
    read_test_session,
};
use udibo_oauth2_testing::{MemoryClientService, MemoryTokenStore, MemoryUserService};

use crate::{
    App, Fixture, Req, SESSION, TestApp, body_text, fixture, fixture_with, run, set_cookies,
    test_client, test_user, text,
};

/// A resolved context that reads tokens from one store.
pub(crate) struct Tokens(pub(crate) Arc<MemoryTokenStore<TestApp>>);

impl ResourceContext<TestApp> for Tokens {
    type TokenReader = MemoryTokenStore<TestApp>;

    fn token_reader(&self) -> &Self::TokenReader {
        &self.0
    }
}

/// Resolves the fixture's token store for requests whose `Host` is
/// `tenant`, an empty one otherwise, and records each request it resolves.
pub(crate) struct ByHost {
    tenant: Option<&'static str>,
    tokens: Arc<MemoryTokenStore<TestApp>>,
    empty: Arc<MemoryTokenStore<TestApp>>,
    resolved: Arc<Mutex<Vec<String>>>,
}

impl ByHost {
    fn new(fixture: &Fixture, tenant: Option<&'static str>) -> Self {
        Self {
            tenant,
            tokens: Arc::clone(&fixture.tokens),
            empty: Arc::new(empty_token_store()),
            resolved: Arc::new(Mutex::new(Vec::new())),
        }
    }

    fn recorded(&self) -> Recorded {
        Recorded(Arc::clone(&self.resolved))
    }
}

fn empty_token_store() -> MemoryTokenStore<TestApp> {
    let users: Arc<MemoryUserService<TestApp>> = Arc::new(MemoryUserService::new());
    let clients = Arc::new(MemoryClientService::new(users.clone()));
    MemoryTokenStore::new(clients, users)
}

/// The requests a [`ByHost`] resolved, by URI.
struct Recorded(Arc<Mutex<Vec<String>>>);

impl Recorded {
    fn resolved(&self) -> Vec<String> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

#[async_trait]
impl Resolver<TestApp> for ByHost {
    type Context = Tokens;

    async fn resolve(&self, request: &Parts) -> Result<Tokens, ServiceError> {
        self.resolved
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(request.uri.to_string());
        let host = request
            .headers
            .get(HOST)
            .and_then(|value| value.to_str().ok());
        let tokens = match self.tenant {
            Some(tenant) if host != Some(tenant) => Arc::clone(&self.empty),
            _ => Arc::clone(&self.tokens),
        };
        Ok(Tokens(tokens))
    }
}

/// A resource server over the fixture's token store.
pub(crate) fn resource_server(fixture: &Fixture) -> Arc<ResourceServer<TestApp, ByHost>> {
    Arc::new(ResourceServer::new(ByHost::new(fixture, None)))
}

/// Guards the request with the axum adapter's `protect` middleware, in
/// front of a route answering 200 with the authenticated user's id.
pub(crate) async fn guard<R>(
    bff: &Bff,
    resource: &Arc<ResourceServer<TestApp, R>>,
    request: Request,
    required_scope: Option<&Scope>,
) -> Response
where
    R: Resolver<TestApp> + Send + Sync + 'static,
    R::Context: ResourceContext<TestApp>,
{
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let routes = BffRoutes::new(bff.clone()).on_error(|error| panic!("protect failed: {error}"));
    let router = axum::Router::new()
        .fallback(|Protected(authenticated): Protected<TestApp>| async move {
            authenticated
                .user()
                .map(|user| user.id.clone())
                .unwrap_or_default()
        })
        .layer(axum::middleware::from_fn(
            routes.protect(resource.clone(), required_scope.cloned()),
        ));
    let response = router
        .oneshot(request.map(axum::body::Body::from))
        .await
        .unwrap_or_else(|never| match never {});
    let (parts, body) = response.into_parts();
    Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
}

fn protected_session(fixture: &Fixture, bff: &Bff) -> String {
    run(create_authenticated_test_session(
        bff,
        fixture.tokens.as_ref(),
        AuthenticatedTestSession::new(test_client()).with_user(test_user()),
    ))
    .unwrap()
}

fn access_token(bff: &Bff, cookie: &str) -> String {
    run(read_test_session(bff, cookie))
        .unwrap()
        .unwrap()
        .tokens
        .access_token
        .expose_secret()
        .to_owned()
}

fn plain_bff(fixture: &Fixture) -> Bff {
    fixture.bff().build().unwrap()
}

#[test]
fn composes_attach_token_and_the_resource_server_against_a_resource_server() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = protected_session(&fixture, &bff);

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/me").cookie(&cookie).build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(&response), "user-1");
}

#[test]
fn composes_against_the_authorization_servers_own_context() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = Arc::new(ResourceServer::new(fixture.server.resolver().clone()));
    let cookie = protected_session(&fixture, &bff);

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/whoami").cookie(&cookie).build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn authenticates_the_session_against_a_resolver_keyed_on_the_real_host() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = Arc::new(ResourceServer::new(ByHost::new(
        &fixture,
        Some("tenant-ok.local"),
    )));
    let cookie = protected_session(&fixture, &bff);

    let ok = run(guard(
        &bff,
        &resource,
        Req::get("http://tenant-ok.local/api/me")
            .cookie(&cookie)
            .build(),
        None,
    ));
    assert_eq!(ok.status(), StatusCode::OK);
    assert_eq!(body_text(&ok), "user-1");

    let bad = run(guard(
        &bff,
        &resource,
        Req::get("http://tenant-bad.local/api/me")
            .cookie(&cookie)
            .build(),
        None,
    ));
    assert_eq!(bad.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn returns_401_when_no_session_cookie_is_attached() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);

    let response = run(guard(&bff, &resource, Req::get("/api/me").build(), None));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

#[test]
fn accepts_a_direct_bearer_token_with_no_session_cookie() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = protected_session(&fixture, &bff);
    let token = access_token(&bff, &cookie);

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/me")
            .header("authorization", &format!("Bearer {token}"))
            .build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(&response), "user-1");
}

#[test]
fn rejects_an_invalid_inbound_bearer_token_with_401() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/me")
            .header("authorization", "Bearer not-a-real-token")
            .build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
}

/// A request as a server reads it off the wire, with no `Host` header:
/// `target` is the request target, origin-form or absolute-form.
fn hostless(target: &str, header: (http::HeaderName, String)) -> Request {
    let mut request = http::Request::builder()
        .uri(target)
        .version(http::Version::HTTP_10)
        .body(Bytes::new())
        .unwrap();
    request
        .headers_mut()
        .insert(header.0, HeaderValue::from_str(&header.1).unwrap());
    request
}

struct Listening {
    bff: Bff,
    resolver: Recorded,
    resource: Arc<ResourceServer<TestApp, ByHost>>,
    cookie: String,
    access_token: String,
}

fn listen() -> Listening {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let by_host = ByHost::new(&fixture, None);
    let resolver = by_host.recorded();
    let resource = Arc::new(ResourceServer::new(by_host));
    let cookie = protected_session(&fixture, &bff);
    let access_token = access_token(&bff, &cookie);
    Listening {
        bff,
        resolver,
        resource,
        cookie,
        access_token,
    }
}

#[test]
fn absolute_form_with_no_host_refuses_the_bearer_path_before_resolving() {
    let listening = listen();

    let refused = run(guard(
        &listening.bff,
        &listening.resource,
        hostless(
            "http://evil.example/api/me",
            (AUTHORIZATION, format!("Bearer {}", listening.access_token)),
        ),
        None,
    ));

    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(crate::json(&refused)["error"], "invalid_request");
    assert!(listening.resolver.resolved().is_empty());
}

#[test]
fn absolute_form_with_no_host_refuses_the_session_path_before_resolving() {
    let listening = listen();

    let refused = run(guard(
        &listening.bff,
        &listening.resource,
        hostless(
            "http://evil.example/api/me",
            (COOKIE, listening.cookie.clone()),
        ),
        None,
    ));

    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(crate::json(&refused)["error"], "invalid_request");
    assert!(listening.resolver.resolved().is_empty());
}

#[test]
fn absolute_form_naming_another_host_than_host_is_refused() {
    let listening = listen();

    let refused = run(guard(
        &listening.bff,
        &listening.resource,
        Req::get("http://evil.example/api/me")
            .header("host", "localhost")
            .header(
                "authorization",
                &format!("Bearer {}", listening.access_token),
            )
            .build(),
        None,
    ));

    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert!(listening.resolver.resolved().is_empty());
}

#[test]
fn absolute_form_whose_host_spells_out_the_default_port_is_served() {
    let listening = listen();

    let served = run(guard(
        &listening.bff,
        &listening.resource,
        Req::get("http://localhost/api/me")
            .header("host", "LOCALHOST:80")
            .cookie(&listening.cookie)
            .build(),
        None,
    ));

    assert_eq!(served.status(), StatusCode::OK, "{}", body_text(&served));
}

#[test]
fn serves_an_origin_form_target_with_no_host_header() {
    let listening = listen();

    let served = run(guard(
        &listening.bff,
        &listening.resource,
        hostless(
            "/api/me",
            (AUTHORIZATION, format!("Bearer {}", listening.access_token)),
        ),
        None,
    ));

    assert_eq!(served.status(), StatusCode::OK, "{}", body_text(&served));
    assert_eq!(listening.resolver.resolved().len(), 1);
}

#[test]
fn a_required_scope_the_token_grants_is_served() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);
    let read: Scope = "read".parse().unwrap();
    let cookie = run(create_authenticated_test_session(
        &bff,
        fixture.tokens.as_ref(),
        AuthenticatedTestSession::new(test_client())
            .with_user(test_user())
            .with_scope(read.clone()),
    ))
    .unwrap();

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/me").cookie(&cookie).build(),
        Some(&read),
    ));

    assert_eq!(response.status(), StatusCode::OK);
}

#[test]
fn a_required_scope_is_checked_with_the_resource_servers_predicate() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = Arc::new(
        ResourceServer::new(ByHost::new(&fixture, None)).with_scope_predicate(
            |granted: &Scope, required: &Scope| {
                required.tokens().all(|token| {
                    granted.contains(token)
                        || token
                            .split_once(':')
                            .is_some_and(|(parent, _)| granted.contains(parent))
                })
            },
        ),
    );
    let cookie = run(create_authenticated_test_session(
        &bff,
        fixture.tokens.as_ref(),
        AuthenticatedTestSession::new(test_client())
            .with_user(test_user())
            .with_scope("repo".parse().unwrap()),
    ))
    .unwrap();

    for (required, status) in [
        ("repo:read", StatusCode::OK),
        ("admin", StatusCode::FORBIDDEN),
    ] {
        let response = run(guard(
            &bff,
            &resource,
            Req::get("/api/me").cookie(&cookie).build(),
            Some(&required.parse().unwrap()),
        ));
        assert_eq!(response.status(), status, "{required}");
    }
}

fn refused_refresh_bff(fixture: &Fixture) -> Bff {
    fixture
        .bff()
        .refresh_skew(Duration::from_secs(60))
        .build()
        .unwrap()
}

fn dead_session(bff: &Bff) -> String {
    let mut tokens = TokenBundle::new("expiring-access-token");
    tokens.access_token_expires_at = Some(SystemTime::now() + Duration::from_secs(5));
    run(create_test_session(
        bff,
        TestSession::default()
            .with_tokens(tokens)
            .with_refresh_token("refresh-the-server-never-issued"),
    ))
    .unwrap()
}

fn session_cookie_cleared(response: &Response) -> bool {
    set_cookies(response)
        .iter()
        .any(|cookie| cookie.starts_with(&format!("{SESSION}=;")) && cookie.contains("Max-Age=0"))
}

#[test]
fn clears_the_session_cookie_on_protects_401() {
    let fixture = fixture();
    let bff = refused_refresh_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = dead_session(&bff);

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/me").cookie(&cookie).build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(
        session_cookie_cleared(&response),
        "a browser keeps a cookie nobody told it to drop, and sends the dead refresh token again on every request"
    );
}

#[test]
fn clears_the_session_cookie_when_attach_token_hands_off_to_a_resource_servers_401() {
    let fixture = fixture();
    let bff = refused_refresh_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = dead_session(&bff);
    let (mut parts, _) = Req::get("/api/me").cookie(&cookie).build().into_parts();

    let response = match run(bff.attach_token(&mut parts)).unwrap() {
        AttachToken::Respond(response) => response,
        AttachToken::Continue { set_cookies } => {
            let request = http::Request::from_parts(parts, Bytes::new());
            let mut response = match run(resource.authenticate(&request, None)) {
                Ok(_) => text(StatusCode::OK, "ok"),
                Err(error) => error_response(&error),
            };
            for cookie in set_cookies {
                response.headers_mut().append(SET_COOKIE, cookie);
            }
            response
        }
        _ => panic!("unknown AttachToken outcome"),
    };

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(session_cookie_cleared(&response));
}

#[test]
fn keeps_a_refreshed_cookie_on_a_scope_checks_403() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = EncryptedCookieSessionStore::builder("0123456789abcdef0123456789abcdef")
        .build()
        .unwrap();
    let app = App::new(
        fixture
            .bff_with_store(Arc::new(store))
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    );
    let resource = resource_server(&fixture);
    let cookie = app.login_cookie(&fixture);
    let admin: Scope = "admin".parse().unwrap();

    let response = run(guard(
        &app.bff,
        &resource,
        Req::get("/api/admin").cookie(&cookie).build(),
        Some(&admin),
    ));

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let rotated = crate::cookie_value(&response, SESSION);
    assert!(
        rotated.is_some_and(|rotated| format!("{SESSION}={rotated}") != cookie),
        "the browser must receive the cookie sealing the rotated refresh token, or its next request replays the old one"
    );
}

#[test]
fn keeps_the_challenge_on_the_401_it_clears_the_cookie_on() {
    let fixture = fixture();
    let bff = refused_refresh_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = dead_session(&bff);

    let response = run(guard(
        &bff,
        &resource,
        Req::get("/api/me").cookie(&cookie).build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response.headers().get(WWW_AUTHENTICATE).unwrap();
    assert!(challenge.to_str().unwrap().starts_with("Bearer"));
    let content_type = response.headers().get(CONTENT_TYPE).unwrap();
    assert!(content_type.to_str().unwrap().contains("json"));
}

#[test]
fn serves_an_http2_request_whose_host_is_only_its_authority() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = protected_session(&fixture, &bff);
    let mut request = http::Request::builder()
        .uri("http://localhost/api/me")
        .version(http::Version::HTTP_2)
        .body(Bytes::new())
        .unwrap();
    request
        .headers_mut()
        .insert(COOKIE, HeaderValue::from_str(&cookie).unwrap());

    let response = run(guard(&bff, &resource, request, None));

    assert_eq!(
        response.status(),
        StatusCode::OK,
        "{}",
        body_text(&response)
    );
}

/// The resource server's `Require` layer reads the context the BFF's
/// `protect` stored, as TypeScript's `requireScope` reads the context its
/// `protect` set.
fn require_write(
    bff: &Bff,
    resource: &Arc<ResourceServer<TestApp, ByHost>>,
    cookie: &str,
) -> Response {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let routes = BffRoutes::new(bff.clone());
    let router = axum::Router::new()
        .route(
            "/api/items",
            axum::routing::post(|| async { "created" }).layer(Require::scope(
                resource.clone(),
                "write".parse::<Scope>().unwrap(),
            )),
        )
        .layer(axum::middleware::from_fn(
            routes.protect(resource.clone(), None),
        ));
    let request = Req::post("/api/items").cookie(cookie).build();
    run(async move {
        let response = router
            .oneshot(request.map(axum::body::Body::from))
            .await
            .unwrap_or_else(|never| match never {});
        let (parts, body) = response.into_parts();
        Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
    })
}

fn scoped_session(fixture: &Fixture, bff: &Bff, scope: &str) -> String {
    run(create_authenticated_test_session(
        bff,
        fixture.tokens.as_ref(),
        AuthenticatedTestSession::new(test_client())
            .with_user(test_user())
            .with_scope(scope.parse().unwrap()),
    ))
    .unwrap()
}

#[test]
fn lets_the_resource_servers_require_layer_check_scope_behind_bff_protect() {
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);

    let refused = require_write(&bff, &resource, &scoped_session(&fixture, &bff, "read"));
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);

    let served = require_write(
        &bff,
        &resource,
        &scoped_session(&fixture, &bff, "read write"),
    );
    assert_eq!(served.status(), StatusCode::OK);
    assert_eq!(body_text(&served), "created");
}

#[test]
fn hands_the_rotated_cookie_to_the_browser_when_the_refreshed_request_is_served() {
    let fixture = fixture_with(Duration::from_secs(1));
    let store = EncryptedCookieSessionStore::builder("0123456789abcdef0123456789abcdef")
        .build()
        .unwrap();
    let app = App::new(
        fixture
            .bff_with_store(Arc::new(store))
            .refresh_skew(Duration::from_secs(60))
            .build()
            .unwrap(),
    );
    let resource = resource_server(&fixture);
    let cookie = app.login_cookie(&fixture);

    let response = run(guard(
        &app.bff,
        &resource,
        Req::get("/api/me").cookie(&cookie).build(),
        None,
    ));

    assert_eq!(response.status(), StatusCode::OK);
    let rotated = crate::cookie_value(&response, SESSION);
    assert!(
        rotated.is_some_and(|rotated| format!("{SESSION}={rotated}") != cookie),
        "the browser must receive the cookie sealing the rotated refresh token, or its next request replays the old one"
    );
}

#[test]
fn hands_inner_routers_the_path_they_were_routed_by() {
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;
    let fixture = fixture();
    let bff = plain_bff(&fixture);
    let resource = resource_server(&fixture);
    let cookie = protected_session(&fixture, &bff);
    let routes = BffRoutes::new(bff.clone());
    let versioned = axum::Router::new().route(
        "/x",
        axum::routing::get(|uri: http::Uri| async move { uri.path().to_owned() }),
    );
    let api = axum::Router::new()
        .nest_service("/v1", versioned)
        .layer(axum::middleware::from_fn(routes.protect(resource, None)));
    let app = axum::Router::new().nest("/api", api);
    let request = Req::get("/api/v1/x").cookie(&cookie).build();

    let response = run(async move {
        let response = app
            .oneshot(request.map(axum::body::Body::from))
            .await
            .unwrap_or_else(|never| match never {});
        let (parts, body) = response.into_parts();
        Response::from_parts(parts, body.collect().await.unwrap().to_bytes())
    });

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(body_text(&response), "/x");
}
