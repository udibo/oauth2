#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use axum::body::to_bytes;
use serde_json::json;
use tower::ServiceExt as _;
use udibo_oauth2::pkce::{generate_code_challenge, generate_code_verifier};

use super::*;
use crate::idp::config::{default_config, parse_config};

const ADMIN_TOKEN: &str = "test-admin-token";
const CALLBACK: &str = "http://localhost:3000/callback";

struct Ran {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Ran {
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap()
    }

    fn header(&self, name: &str) -> &str {
        self.headers
            .get(name)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
    }

    fn location_param(&self, name: &str) -> Option<String> {
        let location = url::Url::parse(self.header("location")).ok()?;
        location
            .query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    }

    /// The `name=value` the response's `Set-Cookie` sets.
    fn cookie(&self) -> String {
        self.header("set-cookie")
            .split(';')
            .next()
            .unwrap_or_default()
            .to_owned()
    }
}

async fn provider_with(config: DevIdpConfig) -> Arc<Provider> {
    provider(config).await
}

async fn provider(config: DevIdpConfig) -> Arc<Provider> {
    let listening = start(StartOptions {
        config: DevIdpConfig { port: 0, ..config },
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: Some(ADMIN_TOKEN.to_owned()),
        allow_remote_access: false,
    })
    .await
    .unwrap();
    listening.provider
}

/// Sends `request` with the provider's own `Host` unless it names one.
async fn send(provider: &Arc<Provider>, mut request: http::Request<Body>) -> Ran {
    if !request.headers().contains_key(http::header::HOST) {
        let host = url::Url::parse(&provider.issuer).unwrap();
        let host = host_authority(
            bind_host(host.host_str().unwrap()),
            host.port_or_known_default().unwrap(),
        );
        request
            .headers_mut()
            .insert(http::header::HOST, HeaderValue::from_str(&host).unwrap());
    }
    let response = router(provider.clone()).oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    Ran {
        status,
        headers,
        body: String::from_utf8(body.to_vec()).unwrap(),
    }
}

fn get(uri: &str) -> http::request::Builder {
    http::Request::get(uri)
}

fn admin(path: &str, body: &Value) -> http::Request<Body> {
    http::Request::post(path)
        .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
        .header("content-type", "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
}

fn form(path: &str, cookie: Option<&str>, body: &str) -> http::Request<Body> {
    let mut request =
        http::Request::post(path).header("content-type", "application/x-www-form-urlencoded");
    if let Some(cookie) = cookie {
        request = request.header("cookie", cookie);
    }
    request.body(Body::from(body.to_owned())).unwrap()
}

/// The `form_token` a page was rendered with.
fn form_token_of(page: &str) -> String {
    let marker = r#"name="form_token" value=""#;
    let start = page.find(marker).expect("no form_token") + marker.len();
    let end = start + page[start..].find('"').unwrap();
    page[start..end].to_owned()
}

/// A fresh sign-in form token.
async fn login_token(provider: &Arc<Provider>) -> String {
    let page = send(provider, get("/login").body(Body::empty()).unwrap()).await;
    form_token_of(&page.body)
}

fn encoded(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn authorize_uri(client_id: &str, challenge: &str) -> String {
    let query = form_urlencoded::Serializer::new(String::new())
        .append_pair("response_type", "code")
        .append_pair("client_id", client_id)
        .append_pair("redirect_uri", CALLBACK)
        .append_pair("scope", "openid profile")
        .append_pair("state", "s1")
        .append_pair("code_challenge", challenge)
        .append_pair("code_challenge_method", "S256")
        .finish();
    format!("/authorize?{query}")
}

#[test]
fn treats_only_loopback_names_and_addresses_as_loopback() {
    for host in ["localhost", "127.0.0.1", "127.8.0.1", "::1", "[::1]"] {
        assert!(is_loopback_hostname(host), "{host}");
    }
    for host in ["0.0.0.0", "::", "192.168.1.2", "idp", "128.0.0.1"] {
        assert!(!is_loopback_hostname(host), "{host}");
    }
}

#[tokio::test]
async fn refuses_a_non_loopback_bind_without_the_opt_in() {
    let config = DevIdpConfig {
        hostname: "0.0.0.0".to_owned(),
        port: 0,
        ..default_config()
    };
    let error = start(StartOptions {
        config,
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: None,
        allow_remote_access: false,
    })
    .await
    .err()
    .unwrap();
    assert!(error.starts_with("refusing to bind 0.0.0.0"), "{error}");
}

#[tokio::test]
async fn pins_the_issuer_to_the_bound_address_and_serves_discovery() {
    let listening = start(StartOptions {
        config: DevIdpConfig {
            port: 0,
            ..default_config()
        },
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: None,
        allow_remote_access: false,
    })
    .await
    .unwrap();
    assert_eq!(listening.issuer(), listening.url);
    assert_eq!(listening.admin_token().len(), 22);
    let ran = send(
        &listening.provider,
        get("/.well-known/openid-configuration")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    assert_eq!(ran.json()["issuer"], json!(listening.url));
}

#[tokio::test]
async fn ignores_a_forged_host_when_stamping_the_issuer() {
    let listening = start(StartOptions {
        config: DevIdpConfig {
            hostname: "0.0.0.0".to_owned(),
            port: 0,
            ..default_config()
        },
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: None,
        allow_remote_access: true,
    })
    .await
    .unwrap();
    let ran = send(
        &listening.provider,
        get("/.well-known/openid-configuration")
            .header("host", "evil.test")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    assert_eq!(
        ran.json()["issuer"],
        json!(format!("http://localhost:{}", listening.address.port()))
    );
}

#[tokio::test]
async fn refuses_a_host_that_is_not_this_server_while_bound_to_loopback() {
    let provider = provider(default_config()).await;
    let port = url::Url::parse(&provider.issuer).unwrap().port().unwrap();
    for path in ["/", "/token", "/.well-known/openid-configuration"] {
        let ran = send(
            &provider,
            get(path)
                .header("host", format!("evil.test:{port}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::MISDIRECTED_REQUEST, "{path}");
        assert_eq!(ran.header("x-content-type-options"), "nosniff");
    }
    for host in [
        format!("127.0.0.1:{port}"),
        format!("localhost:{port}"),
        format!("LOCALHOST:{port}"),
        format!("[::1]:{port}"),
    ] {
        let ran = send(
            &provider,
            get("/jwks")
                .header("host", &host)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn answers_the_configured_issuer_host() {
    let mut config = default_config();
    config.issuer = Some("http://idp.test:9000".to_owned());
    let provider = provider(config).await;
    for host in ["idp.test:9000"] {
        let ran = send(
            &provider,
            get("/jwks")
                .header("host", host)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::OK, "{host}");
    }
    let mut config = default_config();
    config.issuer = Some("https://idp.test".to_owned());
    let provider = provider_with(config).await;
    for host in ["idp.test", "idp.test:443"] {
        let ran = send(
            &provider,
            get("/jwks")
                .header("host", host)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn sends_the_page_security_headers_on_html_and_nosniff_on_everything() {
    let provider = provider(default_config()).await;
    let page = send(&provider, get("/").body(Body::empty()).unwrap()).await;
    assert_eq!(
        page.header("content-security-policy"),
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"
    );
    assert_eq!(page.header("x-frame-options"), "DENY");
    assert_eq!(page.header("referrer-policy"), "no-referrer");
    for path in ["/jwks", "/token", "/nowhere"] {
        let ran = send(&provider, get(path).body(Body::empty()).unwrap()).await;
        assert_eq!(ran.header("x-content-type-options"), "nosniff", "{path}");
    }
}

#[tokio::test]
async fn refuses_a_client_asking_for_an_algorithm_the_provider_has_no_key_for() {
    let config = parse_config(&json!({
        "users": [],
        "clients": [{
            "id": "rs",
            "redirectUris": [CALLBACK],
            "grants": ["authorization_code"],
            "idTokenSignedResponseAlg": "RS256",
        }],
    }))
    .unwrap();
    let error = start(StartOptions {
        config: DevIdpConfig { port: 0, ..config },
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: None,
        allow_remote_access: false,
    })
    .await
    .err()
    .unwrap();
    assert!(
        error.starts_with(
            "client rs asks for RS256 ID tokens, but the provider has no RS256 signing key"
        ),
        "{error}"
    );
}

#[tokio::test]
async fn guards_the_admin_api_with_the_token_no_origin_and_json() {
    let provider = provider(default_config()).await;
    let ran = send(
        &provider,
        get("/__admin/state").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        ran.json()["error"],
        "the admin API requires the x-admin-token header; its value is printed at startup"
    );
    let ran = send(
        &provider,
        get("/__admin/state")
            .header(ADMIN_TOKEN_HEADER, "wrong")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::UNAUTHORIZED);
    let ran = send(
        &provider,
        get("/__admin/state")
            .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
            .header("origin", "http://localhost:3000")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::FORBIDDEN);
    let ran = send(
        &provider,
        http::Request::post("/__admin/reset")
            .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
            .header("content-type", "text/plain")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    let ran = send(
        &provider,
        get("/__admin/state")
            .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    let state = ran.json();
    assert_eq!(
        state["users"],
        json!([{ "id": "user-alice", "username": "alice@example.com" }])
    );
    assert_eq!(state["clients"][0]["confidential"], json!(true));
    assert_eq!(state["clients"][1]["accessTokenFormat"], json!("opaque"));
    assert_eq!(state["sessions"], json!(0));
}

#[tokio::test]
async fn mints_tokens_for_a_seeded_user_through_the_code_flow() {
    let provider = provider(default_config()).await;
    let ran = send(
        &provider,
        admin(
            "/__admin/tokens",
            &json!({ "username": "alice@example.com", "clientId": "dev-client", "scope": "openid email" }),
        ),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK, "{}", ran.body);
    let tokens = ran.json();
    assert_eq!(tokens["scope"], json!("openid email"));
    assert!(tokens["id_token"].is_string());
    assert!(tokens["refresh_token"].is_string());

    let ran = send(
        &provider,
        get("/userinfo")
            .header(
                "authorization",
                format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
            )
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        ran.json(),
        json!({ "sub": "user-alice", "email": "alice@example.com", "email_verified": true })
    );
}

#[tokio::test]
async fn names_what_is_wrong_with_an_admin_token_request() {
    let provider = provider(default_config()).await;
    for (body, message) in [
        (
            json!({ "clientId": "dev-client" }),
            "no seeded user matched \"userId\" or \"username\"",
        ),
        (
            json!({ "userId": "user-alice" }),
            "\"clientId\" is required",
        ),
        (
            json!({ "userId": "user-alice", "clientId": "nope" }),
            "unknown client \"nope\"",
        ),
    ] {
        let ran = send(&provider, admin("/__admin/tokens", &body)).await;
        assert_eq!(ran.status, StatusCode::BAD_REQUEST);
        assert_eq!(ran.json()["error"], json!(message));
    }
    let ran = send(
        &provider,
        http::Request::post("/__admin/session")
            .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
            .header("content-type", "application/json")
            .body(Body::from("[1]"))
            .unwrap(),
    )
    .await;
    assert_eq!(ran.json()["error"], json!("body must be a JSON object"));
}

#[tokio::test]
async fn issues_jwt_access_tokens_with_the_clients_audience() {
    let mut config = default_config();
    config.clients[0].access_token_format = config::AccessTokenFormat::Jwt;
    config.clients[0].audience = Some("https://api.example.com".to_owned());
    let provider = provider(config).await;
    let ran = send(
        &provider,
        admin(
            "/__admin/tokens",
            &json!({ "userId": "user-alice", "clientId": "dev-client" }),
        ),
    )
    .await;
    let token = ran.json()["access_token"].as_str().unwrap().to_owned();
    let payload = token.split('.').nth(1).unwrap();
    let claims: Value = serde_json::from_slice(&base64url_decode(payload).unwrap()).unwrap();
    assert_eq!(claims["aud"], json!("https://api.example.com"));
    assert_eq!(claims["sub"], json!("user-alice"));
}

#[tokio::test]
async fn signs_in_from_the_login_page_then_issues_a_code() {
    let provider = provider(default_config()).await;
    let challenge = generate_code_challenge(&generate_code_verifier());
    let authorize = authorize_uri("dev-public-client", &challenge);
    let ran = send(&provider, get(&authorize).body(Body::empty()).unwrap()).await;
    assert_eq!(ran.status, StatusCode::OK);
    assert!(ran.body.contains(r#"id="sign-in-form""#));

    let wrong = format!(
        "return_to={}&username=alice%40example.com&password=nope&form_token={}",
        encoded(&authorize),
        form_token_of(&ran.body)
    );
    let ran = send(&provider, form("/login", None, &wrong)).await;
    assert_eq!(ran.status, StatusCode::UNAUTHORIZED);
    assert!(ran.body.contains("Unknown username or password."));

    let quick = format!(
        "return_to={}&as=alice%40example.com&form_token={}",
        encoded(&authorize),
        form_token_of(&ran.body)
    );
    let ran = send(&provider, form("/login", None, &quick)).await;
    assert_eq!(ran.status, StatusCode::SEE_OTHER);
    assert_eq!(ran.header("location"), authorize);
    assert!(ran.header("set-cookie").contains("HttpOnly; SameSite=Lax"));
    let cookie = ran.cookie();

    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::FOUND, "{}", ran.body);
    assert!(ran.location_param("code").is_some());
    assert_eq!(ran.location_param("state").as_deref(), Some("s1"));
}

#[tokio::test]
async fn keeps_return_to_on_the_provider() {
    let provider = provider(default_config()).await;
    let ran = send(
        &provider,
        form(
            "/login",
            None,
            &format!(
                "return_to=https%3A%2F%2Fevil.test&as=alice%40example.com&form_token={}",
                login_token(&provider).await
            ),
        ),
    )
    .await;
    assert_eq!(ran.header("location"), "/");
}

#[tokio::test]
async fn issues_a_code_for_prompt_consent_when_consent_is_automatic() {
    let provider = provider(default_config()).await;
    let session = send(
        &provider,
        admin("/__admin/session", &json!({ "userId": "user-alice" })),
    )
    .await;
    let cookie = session.cookie();
    let challenge = generate_code_challenge(&generate_code_verifier());
    let authorize = format!(
        "{}&prompt=consent",
        authorize_uri("dev-public-client", &challenge)
    );

    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::FOUND);
    assert!(ran.location_param("code").is_some());
}

#[tokio::test]
async fn asks_for_consent_when_prompted_and_honours_the_decision_once() {
    let mut config = default_config();
    config.consent = ConsentMode::Prompt;
    let provider = provider(config).await;
    let session = send(
        &provider,
        admin("/__admin/session", &json!({ "userId": "user-alice" })),
    )
    .await;
    assert_eq!(session.json()["cookie"], json!(SESSION_COOKIE));
    let cookie = session.cookie();
    let challenge = generate_code_challenge(&generate_code_verifier());
    let authorize = authorize_uri("dev-public-client", &challenge);

    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    assert!(
        ran.body
            .contains(r#"<p class="mono" id="requested-scope">openid profile</p>"#)
    );

    let decide = |decision: &str, page: &str| {
        format!(
            "return_to={}&decision={decision}&form_token={}",
            encoded(&authorize),
            form_token_of(page)
        )
    };
    let ran = send(
        &provider,
        form("/consent", Some(&cookie), &decide("deny", &ran.body)),
    )
    .await;
    assert_eq!(ran.status, StatusCode::SEE_OTHER);
    let both = format!("{cookie}; {}", ran.cookie());
    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &both)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        ran.location_param("error").as_deref(),
        Some("access_denied")
    );

    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &both)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK, "a decision is used once");

    let ran = send(
        &provider,
        form("/consent", Some(&cookie), &decide("approve", &ran.body)),
    )
    .await;
    let both = format!("{cookie}; {}", ran.cookie());
    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &both)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(ran.location_param("code").is_some());
}

#[tokio::test]
async fn refuses_a_consent_submission_that_is_not_for_an_authorize_url() {
    let mut config = default_config();
    config.consent = ConsentMode::Prompt;
    let provider = provider(config).await;
    let cookie = send(
        &provider,
        admin("/__admin/session", &json!({ "userId": "user-alice" })),
    )
    .await
    .cookie();
    let ran = send(
        &provider,
        form(
            "/consent",
            Some(&cookie),
            "return_to=%2Fjwks&decision=approve",
        ),
    )
    .await;
    assert_eq!(ran.status, StatusCode::BAD_REQUEST);
    assert!(ran.body.contains("Invalid consent request"));
    let ran = send(&provider, get("/consent").body(Body::empty()).unwrap()).await;
    assert_eq!(ran.status, StatusCode::METHOD_NOT_ALLOWED);
}

#[tokio::test]
async fn answers_cors_for_registered_origins_only() {
    let provider = provider(default_config()).await;
    let preflight = |origin: &str| {
        http::Request::options("/token")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap()
    };
    let ran = send(&provider, preflight("http://localhost:3000")).await;
    assert_eq!(ran.status, StatusCode::NO_CONTENT);
    assert_eq!(
        ran.header("access-control-allow-origin"),
        "http://localhost:3000"
    );
    assert_eq!(ran.header("access-control-max-age"), "600");
    let ran = send(&provider, preflight("https://evil.test")).await;
    assert_eq!(ran.status, StatusCode::FORBIDDEN);
    assert_eq!(ran.header("vary"), "Origin");

    let ran = send(
        &provider,
        get("/jwks")
            .header("origin", "http://localhost:5173")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(
        ran.header("access-control-allow-origin"),
        "http://localhost:5173"
    );
    assert!(
        ran.headers
            .get_all("vary")
            .iter()
            .any(|value| value == "Origin")
    );
    let ran = send(
        &provider,
        get("/")
            .header("origin", "http://localhost:5173")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(ran.headers.get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn signs_out_and_redirects_only_to_a_registered_uri() {
    let provider = provider(default_config()).await;
    let cookie = send(
        &provider,
        admin("/__admin/session", &json!({ "userId": "user-alice" })),
    )
    .await
    .cookie();
    let ran = send(
        &provider,
        get("/logout")
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    assert!(ran.body.contains("Signed out"));
    assert!(ran.header("set-cookie").contains("Max-Age=0"));

    let registered = format!(
        "/end_session?post_logout_redirect_uri={}&state=x",
        form_urlencoded::byte_serialize(CALLBACK.as_bytes()).collect::<String>()
    );
    let ran = send(&provider, get(&registered).body(Body::empty()).unwrap()).await;
    assert_eq!(ran.status, StatusCode::SEE_OTHER);
    assert_eq!(ran.header("location"), format!("{CALLBACK}?state=x"));

    let ran = send(
        &provider,
        get("/end_session?post_logout_redirect_uri=https%3A%2F%2Fevil.test%2F")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::BAD_REQUEST);
    assert!(ran.body.contains("Invalid logout request"));
}

#[tokio::test]
async fn reset_drops_every_session() {
    let provider = provider(default_config()).await;
    send(
        &provider,
        admin("/__admin/session", &json!({ "userId": "user-alice" })),
    )
    .await;
    let state = || {
        get("/__admin/state")
            .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
            .body(Body::empty())
            .unwrap()
    };
    assert_eq!(send(&provider, state()).await.json()["sessions"], json!(1));
    let ran = send(&provider, admin("/__admin/reset", &json!({}))).await;
    assert_eq!(ran.json(), json!({ "reset": true }));
    assert_eq!(send(&provider, state()).await.json()["sessions"], json!(0));
}

#[tokio::test]
async fn answers_an_unknown_route_and_an_oversized_body_as_json() {
    let provider = provider(default_config()).await;
    let ran = send(&provider, get("/nope").body(Body::empty()).unwrap()).await;
    assert_eq!(ran.status, StatusCode::NOT_FOUND);
    assert_eq!(ran.json(), json!({ "error": "no route for /nope" }));
    let max = provider.max_body_bytes();
    let ran = send(&provider, form("/login", None, &"a".repeat(max + 1))).await;
    assert_eq!(ran.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(
        ran.json(),
        json!({ "error": format!("request body exceeds {max} bytes") })
    );
}

#[test]
fn reads_a_percent_encoded_cookie_and_writes_one_back() {
    let mut headers = HeaderMap::new();
    headers.insert(
        COOKIE,
        HeaderValue::from_static("a=1; dev_idp_session=x%20y+z"),
    );
    assert_eq!(
        read_cookie(&headers, SESSION_COOKIE).as_deref(),
        Some("x y+z")
    );
    assert_eq!(read_cookie(&headers, "missing"), None);
    assert_eq!(
        cookie("c", "x y", Some(5)),
        "c=x%20y; Path=/; HttpOnly; SameSite=Lax; Max-Age=5"
    );
}

#[tokio::test]
async fn issues_a_password_grant_refresh_token_only_with_the_refresh_grant() {
    for refresh in [true, false] {
        let mut config = default_config();
        config.grants.password = true;
        config.grants.refresh_token = refresh;
        config.clients[0].grants.push("password".to_owned());
        let provider = provider(config).await;
        let ran = send(
            &provider,
            form(
                "/token",
                None,
                "grant_type=password&username=alice%40example.com&password=password\
                 &client_id=dev-client&client_secret=dev-secret&scope=openid",
            ),
        )
        .await;
        assert_eq!(ran.status, StatusCode::OK, "{}", ran.body);
        assert_eq!(
            ran.json()["refresh_token"].is_string(),
            refresh,
            "refresh grant {refresh}"
        );
    }
}

fn post_form(path: &str, body: &str) -> http::Request<Body> {
    form(path, None, body)
}

#[tokio::test]
async fn refuses_a_sign_in_post_without_a_form_token_the_server_issued() {
    let provider = provider(default_config()).await;
    for token in ["", "&form_token=forged"] {
        let ran = send(
            &provider,
            post_form(
                "/login",
                &format!("return_to=%2F&as=alice%40example.com{token}"),
            ),
        )
        .await;
        assert_eq!(ran.status, StatusCode::FORBIDDEN, "{token}");
        assert_eq!(ran.header("set-cookie"), "");
        assert!(ran.body.contains("This sign-in form expired"));
    }
}

#[tokio::test]
async fn accepts_a_sign_in_form_token_once() {
    let provider = provider(default_config()).await;
    let body = format!(
        "return_to=%2F&username=alice%40example.com&password=password&form_token={}",
        login_token(&provider).await
    );
    assert_eq!(
        send(&provider, post_form("/login", &body)).await.status,
        StatusCode::SEE_OTHER
    );
    assert_eq!(
        send(&provider, post_form("/login", &body)).await.status,
        StatusCode::FORBIDDEN
    );
}

#[test]
fn expires_form_tokens_and_keeps_at_most_a_thousand() {
    let mut tokens = FormTokens::default();
    let stale = tokens.issue(FormPurpose::Login);
    if let Some(token) = tokens.tokens.get_mut(&stale) {
        token.created_at -= FORM_TOKEN_LIFETIME_SECONDS + 1;
    }
    assert_eq!(tokens.take(Some(&stale)), None);

    let first = tokens.issue(FormPurpose::Login);
    for _ in 0..MAX_FORM_TOKENS {
        tokens.issue(FormPurpose::Login);
    }
    assert_eq!(tokens.tokens.len(), MAX_FORM_TOKENS);
    assert_eq!(tokens.take(Some(&first)), None);
    assert_eq!(tokens.take(None), None);
}

#[tokio::test]
async fn turns_one_click_sign_in_off_when_bound_beyond_loopback() {
    let listening = start(StartOptions {
        config: DevIdpConfig {
            hostname: "0.0.0.0".to_owned(),
            port: 0,
            ..default_config()
        },
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: None,
        allow_remote_access: true,
    })
    .await
    .unwrap();
    let provider = listening.provider;
    let page = send(&provider, get("/login").body(Body::empty()).unwrap()).await;
    assert!(!page.body.contains(r#"name="as""#));
    let ran = send(
        &provider,
        post_form(
            "/login",
            &format!(
                "return_to=%2F&as=alice%40example.com&form_token={}",
                form_token_of(&page.body)
            ),
        ),
    )
    .await;
    assert_eq!(ran.status, StatusCode::UNAUTHORIZED);
    assert_eq!(ran.header("set-cookie"), "");
    assert!(ran.body.contains("One-click sign-in is off"));
}

/// A prompted-consent provider, a signed-in browser's cookie, and the
/// consent page it was shown for `authorize`.
async fn at_consent(authorize: &str) -> (Arc<Provider>, String, String) {
    let mut config = default_config();
    config.consent = ConsentMode::Prompt;
    let provider = provider(config).await;
    let (cookie, page) = consent_for(&provider, authorize).await;
    (provider, cookie, page)
}

async fn consent_for(provider: &Arc<Provider>, authorize: &str) -> (String, String) {
    let cookie = send(
        provider,
        admin("/__admin/session", &json!({ "userId": "user-alice" })),
    )
    .await
    .cookie();
    let page = send(
        provider,
        get(authorize)
            .header("cookie", &cookie)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert!(page.body.contains(r#"id="consent-form""#));
    (cookie, page.body)
}

fn fresh_authorize(client_id: &str) -> String {
    authorize_uri(
        client_id,
        &generate_code_challenge(&generate_code_verifier()),
    )
}

#[tokio::test]
async fn refuses_a_consent_post_without_the_token_from_this_browsers_consent_page() {
    let authorize = fresh_authorize("dev-public-client");
    let (provider, cookie, _) = at_consent(&authorize).await;
    let (_, others_page) = consent_for(&provider, &authorize).await;
    for token in [
        String::new(),
        "forged".to_owned(),
        form_token_of(&others_page),
    ] {
        let ran = send(
            &provider,
            form(
                "/consent",
                Some(&cookie),
                &format!(
                    "return_to={}&decision=approve&form_token={token}",
                    encoded(&authorize)
                ),
            ),
        )
        .await;
        assert_eq!(ran.status, StatusCode::FORBIDDEN, "{token}");
        assert_eq!(ran.header("set-cookie"), "");
    }
}

#[tokio::test]
async fn refuses_a_consent_token_presented_for_another_authorization_request() {
    let authorize = fresh_authorize("dev-public-client");
    let (provider, cookie, page) = at_consent(&authorize).await;
    let ran = send(
        &provider,
        form(
            "/consent",
            Some(&cookie),
            &format!(
                "return_to={}&decision=approve&form_token={}",
                encoded(&fresh_authorize("dev-public-client")),
                form_token_of(&page)
            ),
        ),
    )
    .await;
    assert_eq!(ran.status, StatusCode::FORBIDDEN);
}

/// Approves `authorize` and returns the cookies that carry the decision.
async fn approve(provider: &Arc<Provider>, cookie: &str, authorize: &str, page: &str) -> String {
    let ran = send(
        provider,
        form(
            "/consent",
            Some(cookie),
            &format!(
                "return_to={}&decision=approve&form_token={}",
                encoded(authorize),
                form_token_of(page)
            ),
        ),
    )
    .await;
    assert_eq!(ran.status, StatusCode::SEE_OTHER);
    format!("{cookie}; {}", ran.cookie())
}

#[tokio::test]
async fn applies_a_consent_decision_only_to_the_request_it_was_made_for() {
    let mut config = default_config();
    config.consent = ConsentMode::Prompt;
    config.clients[0].redirect_uris.push(CALLBACK.to_owned());
    let provider = provider(config).await;
    let authorize = fresh_authorize("dev-public-client");

    for other in [
        fresh_authorize("dev-public-client"),
        fresh_authorize("dev-client"),
    ] {
        let (cookie, page) = consent_for(&provider, &authorize).await;
        let both = approve(&provider, &cookie, &authorize, &page).await;
        let ran = send(
            &provider,
            get(&other)
                .header("cookie", &both)
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::OK, "{other}");
        assert!(ran.body.contains(r#"id="consent-form""#));
    }
}

#[tokio::test]
async fn refuses_a_consent_decision_made_by_another_user_or_too_long_ago() {
    let authorize = fresh_authorize("dev-public-client");
    let (provider, cookie, _) = at_consent(&authorize).await;
    for (user_id, age) in [
        ("user-bob", 0),
        ("user-alice", CONSENT_LIFETIME_SECONDS + 1),
    ] {
        let id = random_token(16);
        lock(&provider.state().consents).insert(
            id.clone(),
            ConsentDecision {
                user_id: user_id.to_owned(),
                client_id: "dev-public-client".to_owned(),
                return_to: authorize.clone(),
                created_at: now_seconds() - age,
                approved: true,
            },
        );
        let ran = send(
            &provider,
            get(&authorize)
                .header("cookie", format!("{cookie}; {CONSENT_COOKIE}={id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::OK, "{user_id} {age}");
        assert!(ran.body.contains(r#"id="consent-form""#));
    }
}

#[tokio::test]
async fn drops_a_consent_decision_and_its_session_on_reset() {
    let authorize = fresh_authorize("dev-public-client");
    let (provider, cookie, page) = at_consent(&authorize).await;
    let both = approve(&provider, &cookie, &authorize, &page).await;
    send(&provider, admin("/__admin/reset", &json!({}))).await;
    let ran = send(
        &provider,
        get(&authorize)
            .header("cookie", &both)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    assert!(ran.body.contains(r#"id="sign-in-form""#));
}

#[tokio::test]
async fn shows_the_sign_in_page_for_a_signed_out_post_to_authorize() {
    let provider = provider(default_config()).await;
    let authorize = fresh_authorize("dev-public-client");
    let query = authorize.split_once('?').unwrap().1.to_owned();
    let ran = send(&provider, post_form("/authorize", &query)).await;
    assert_eq!(ran.status, StatusCode::OK, "{}", ran.body);
    assert!(ran.body.contains(r#"id="sign-in-form""#));
}

#[tokio::test]
async fn refuses_admin_requests_from_a_browser_and_odd_tokens() {
    let provider = provider(default_config()).await;
    let ran = send(
        &provider,
        http::Request::post("/__admin/session")
            .header(ADMIN_TOKEN_HEADER, ADMIN_TOKEN)
            .header("content-type", "application/json")
            .header("origin", "http://localhost:3000")
            .body(Body::from("{\"userId\":\"user-alice\"}"))
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::FORBIDDEN);
    assert_eq!(ran.header("set-cookie"), "");
    let ran = send(
        &provider,
        http::Request::options("/__admin/state")
            .header("origin", "http://localhost:3000")
            .header("access-control-request-method", "GET")
            .header("access-control-request-headers", ADMIN_TOKEN_HEADER)
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::FORBIDDEN);
    assert_eq!(ran.header("access-control-allow-origin"), "");
    for token in [
        HeaderValue::from_static(""),
        HeaderValue::from_bytes("tést-admin-token".as_bytes()).unwrap(),
    ] {
        let ran = send(
            &provider,
            get("/__admin/state")
                .header(ADMIN_TOKEN_HEADER, token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(ran.status, StatusCode::UNAUTHORIZED, "{token:?}");
    }
}

#[tokio::test]
async fn sends_no_cors_header_to_an_origin_it_does_not_know() {
    let provider = provider(default_config()).await;
    let ran = send(
        &provider,
        get("/jwks")
            .header("origin", "https://evil.test")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(ran.status, StatusCode::OK);
    assert_eq!(ran.header("access-control-allow-origin"), "");
    assert_eq!(ran.header("vary"), "Origin");
}

#[tokio::test]
async fn refuses_a_caller_chosen_admin_token_shorter_than_sixteen_characters() {
    let error = start(StartOptions {
        config: DevIdpConfig {
            port: 0,
            ..default_config()
        },
        signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
        admin_token: Some("fifteen-chars!!".to_owned()),
        allow_remote_access: false,
    })
    .await
    .err()
    .unwrap();
    assert_eq!(error, "the admin token must be at least 16 characters");
}

#[tokio::test]
async fn keeps_passwords_secrets_and_keys_off_the_status_page() {
    let provider = provider(default_config()).await;
    let page = send(&provider, get("/").body(Body::empty()).unwrap()).await;
    assert!(page.body.contains("alice@example.com"));
    assert!(page.body.contains("confidential client"));
    assert!(!page.body.contains("dev-secret"));
    assert!(!page.body.contains("password</span>"));
    let jwks = send(&provider, get("/jwks").body(Body::empty()).unwrap()).await;
    assert!(!jwks.body.contains("\"d\""));
}

/// A config with two clients, `app-a` and `app-b`, each with its own
/// redirect URI.
fn two_clients() -> DevIdpConfig {
    parse_config(&json!({
        "users": [{ "id": "user-alice", "username": "alice", "password": "pw" }],
        "clients": [
            { "id": "app-a", "secret": "a-secret", "redirectUris": ["http://localhost:3001/a"], "grants": ["authorization_code"] },
            { "id": "app-b", "secret": "b-secret", "redirectUris": ["http://localhost:3002/b"], "grants": ["authorization_code"] },
            { "id": "app-c", "secret": "c-secret", "redirectUris": ["http://localhost:3002/b"], "grants": ["authorization_code"] },
        ],
    }))
    .unwrap()
}

async fn id_token_for(provider: &Arc<Provider>, client_id: &str) -> String {
    let ran = send(
        provider,
        admin(
            "/__admin/tokens",
            &json!({ "username": "alice", "clientId": client_id, "scope": "openid" }),
        ),
    )
    .await;
    ran.json()["id_token"].as_str().unwrap().to_owned()
}

async fn log_out(provider: &Arc<Provider>, params: &[(&str, &str)]) -> Ran {
    let query = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(params)
        .finish();
    send(
        provider,
        get(&format!("/end_session?{query}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await
}

#[tokio::test]
async fn follows_the_client_an_id_token_hint_names_at_logout() {
    let provider = provider(two_clients()).await;
    let hint = id_token_for(&provider, "app-a").await;
    let a = "http://localhost:3001/a";
    let b = "http://localhost:3002/b";

    let ran = log_out(
        &provider,
        &[("id_token_hint", &hint), ("post_logout_redirect_uri", a)],
    )
    .await;
    assert_eq!(ran.status, StatusCode::SEE_OTHER, "{}", ran.body);
    assert_eq!(ran.header("location"), a);

    let ran = log_out(
        &provider,
        &[("id_token_hint", &hint), ("post_logout_redirect_uri", b)],
    )
    .await;
    assert_eq!(
        ran.status,
        StatusCode::BAD_REQUEST,
        "a hint for app-a with app-b's URI"
    );

    let ran = log_out(
        &provider,
        &[("client_id", "app-a"), ("post_logout_redirect_uri", b)],
    )
    .await;
    assert_eq!(
        ran.status,
        StatusCode::BAD_REQUEST,
        "app-a named with app-b's URI"
    );

    let ran = log_out(&provider, &[("post_logout_redirect_uri", b)]).await;
    assert_eq!(
        ran.status,
        StatusCode::SEE_OTHER,
        "two clients share the URI"
    );
    assert_eq!(ran.header("location"), b);
}

#[tokio::test]
async fn infers_the_client_from_the_uri_when_the_id_token_hint_is_not_this_providers() {
    let provider = provider(two_clients()).await;
    let other = provider_with(two_clients()).await;
    let foreign = id_token_for(&other, "app-a").await;
    let mut forged = id_token_for(&provider, "app-a").await;
    forged.push('A');
    let b = "http://localhost:3002/b";
    for hint in [foreign, forged] {
        assert!(
            !provider
                .names_client(&[("id_token_hint".to_owned(), hint.clone())])
                .await
        );
        let ran = log_out(
            &provider,
            &[("id_token_hint", &hint), ("post_logout_redirect_uri", b)],
        )
        .await;
        assert_eq!(ran.status, StatusCode::SEE_OTHER);
        assert_eq!(
            ran.header("location"),
            b,
            "only a registered URI is followed"
        );
        let ran = log_out(
            &provider,
            &[
                ("id_token_hint", &hint),
                ("post_logout_redirect_uri", "https://evil.test/"),
            ],
        )
        .await;
        assert_eq!(ran.status, StatusCode::BAD_REQUEST);
    }
    let valid = id_token_for(&provider, "app-a").await;
    assert!(
        provider
            .names_client(&[("id_token_hint".to_owned(), valid)])
            .await
    );
}

#[test]
fn answers_only_the_bound_address_and_issuer_beyond_loopback() {
    let address: SocketAddr = "192.0.2.2:9000".parse().unwrap();
    let hosts = served_hosts("http://idp.test:9000", address, "192.0.2.2", false);
    assert_eq!(
        hosts.into_iter().collect::<Vec<_>>(),
        ["192.0.2.2:9000", "idp.test:9000"]
    );
    let address: SocketAddr = "[::1]:9000".parse().unwrap();
    let hosts = served_hosts("http://[::1]:9000", address, "[::1]", true);
    for host in ["[::1]:9000", "localhost:9000", "127.0.0.1:9000"] {
        assert!(hosts.contains(host), "{host}");
    }
}

#[tokio::test]
async fn checks_the_host_on_every_bind_but_a_wildcard() {
    let start_on = |hostname: &str| {
        let hostname = hostname.to_owned();
        async move {
            start(StartOptions {
                config: DevIdpConfig {
                    hostname,
                    port: 0,
                    ..default_config()
                },
                signing_keys: vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()],
                admin_token: None,
                allow_remote_access: true,
            })
            .await
            .unwrap()
            .provider
        }
    };
    assert!(start_on("0.0.0.0").await.served_hosts.is_none());
    assert!(start_on("127.0.0.1").await.served_hosts.is_some());
}

#[tokio::test]
async fn refuses_a_consent_post_without_a_session_cookie() {
    let mut config = default_config();
    config.consent = ConsentMode::Prompt;
    let provider = provider(config).await;
    let ran = send(
        &provider,
        post_form(
            "/consent",
            "return_to=%2Fauthorize%3Fclient_id%3Ddev-client&decision=approve&form_token=",
        ),
    )
    .await;
    assert_eq!(ran.status, StatusCode::SEE_OTHER);
    assert_eq!(ran.header("location"), "/login");
    assert_eq!(ran.header("set-cookie"), "");
}
