//! The TypeScript example's `main.test.ts`, case for case, driven through
//! the axum router in process. Where the TypeScript cases spy on a store to
//! interleave a password reset with a request, these pause the request at
//! one of the example's `seams` instead.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use example_app_with_own_auth::sessions::now_seconds;
use example_app_with_own_auth::{App, Config};
use http::{HeaderMap, Method, Request, StatusCode};
use http_body_util::BodyExt as _;
use serde_json::Value;
use tower::ServiceExt as _;
use udibo_oauth2::bff::SessionStore as _;
use url::Url;

const ORIGIN: &str = "http://localhost:8001";

struct Res {
    status: StatusCode,
    headers: HeaderMap,
    body: String,
}

impl Res {
    fn location(&self) -> String {
        self.headers
            .get(http::header::LOCATION)
            .expect("a Location header")
            .to_str()
            .unwrap()
            .to_owned()
    }

    fn cookie(&self, name: &str) -> Option<String> {
        self.headers
            .get_all(http::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .find_map(|value| {
                let first = value.split(';').next()?;
                let (key, value) = first.split_once('=')?;
                (key.trim() == name && !value.is_empty()).then(|| value.to_owned())
            })
    }

    fn json(&self) -> Value {
        serde_json::from_str(&self.body).expect("a JSON body")
    }
}

#[derive(Clone)]
struct Harness {
    app: Arc<App>,
    router: Router,
}

fn encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn form(fields: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields)
        .finish()
}

fn to_path(url: &str) -> String {
    let url = Url::parse(ORIGIN).unwrap().join(url).unwrap();
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

fn query_param(url: &str, name: &str) -> Option<String> {
    Url::parse(ORIGIN)
        .unwrap()
        .join(url)
        .unwrap()
        .query_pairs()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

fn authorize_query(html: &str) -> String {
    let marker = "name=\"authorize_query\" value=\"";
    let start = html
        .find(marker)
        .expect("consent page is missing the authorize_query hidden input")
        + marker.len();
    let end = start + html[start..].find('"').unwrap();
    html[start..end].replace("&amp;", "&")
}

struct Pending {
    callback_path: String,
    login_state: String,
    idp_session: String,
}

struct AppSession {
    session: String,
    idp_session: String,
    access_token: String,
    refresh_token: String,
}

impl Harness {
    async fn new() -> Self {
        let app = App::new(Config::from_lookup(|_| None).unwrap())
            .await
            .unwrap();
        let router = app.router().unwrap();
        Self { app, router }
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        cookie: Option<&str>,
        extra: &[(&str, &str)],
        body: Option<String>,
    ) -> Res {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(http::header::HOST, "localhost:8001");
        if let Some(cookie) = cookie {
            request = request.header(http::header::COOKIE, cookie);
        }
        if body.is_some() {
            request = request.header(
                http::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            );
        }
        for (name, value) in extra {
            request = request.header(*name, *value);
        }
        let response = self
            .router
            .clone()
            .oneshot(request.body(Body::from(body.unwrap_or_default())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        Res {
            status,
            headers,
            body: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    async fn get(&self, path: &str, cookie: Option<&str>) -> Res {
        self.send(Method::GET, path, cookie, &[], None).await
    }

    async fn post(&self, path: &str, cookie: Option<&str>, fields: &[(&str, &str)]) -> Res {
        self.send(Method::POST, path, cookie, &[], Some(form(fields)))
            .await
    }

    async fn post_empty(&self, path: &str, cookie: Option<&str>) -> Res {
        self.send(Method::POST, path, cookie, &[], None).await
    }

    fn login_state_cookie(&self) -> String {
        self.app.bff.bff().login_state_cookie_name().to_owned()
    }

    async fn sign_in(&self, username: &str, return_to: &str) -> Res {
        self.post(
            "/login",
            None,
            &[
                ("username", username),
                ("password", "password"),
                ("return_to", return_to),
            ],
        )
        .await
    }

    /// Steps 1-6 of the sign-in: stops at the redirect to `/auth/callback`,
    /// so the code is minted but not yet exchanged.
    async fn authorize_through_login_form(&self, username: &str, consent: &str) -> Pending {
        let login = self
            .post_empty(
                &format!("/auth/login?return_to={}", encode("/welcome")),
                None,
            )
            .await;
        assert_eq!(login.status, StatusCode::FOUND);
        let login_state = login.cookie(&self.login_state_cookie()).unwrap();

        let redirect = self.get(&to_path(&login.location()), None).await;
        assert_eq!(redirect.status, StatusCode::FOUND);
        let login_url = redirect.location();
        assert!(login_url.starts_with("/login?return_to="), "{login_url}");
        let return_to = query_param(&login_url, "return_to").unwrap();

        let submit = self.sign_in(username, &return_to).await;
        assert_eq!(submit.status, StatusCode::FOUND);
        let idp_session = submit.cookie("idp_session").unwrap();
        let idp_cookie = format!("idp_session={idp_session}");

        let page = self
            .get(&to_path(&submit.location()), Some(&idp_cookie))
            .await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let consent_res = self
            .post(
                "/consent",
                Some(&idp_cookie),
                &[
                    ("decision", consent),
                    ("authorize_query", &authorize_query(&page.body)),
                ],
            )
            .await;
        assert_eq!(consent_res.status, StatusCode::FOUND);
        let consent_id = consent_res.cookie("consent_id").unwrap();

        let authorize = self
            .get(
                &to_path(&consent_res.location()),
                Some(&format!("{idp_cookie}; consent_id={consent_id}")),
            )
            .await;
        assert_eq!(authorize.status, StatusCode::FOUND);
        let callback = authorize.location();
        assert!(callback.contains("/auth/callback"), "{callback}");
        assert!(callback.contains("code="), "{callback}");
        Pending {
            callback_path: to_path(&callback),
            login_state,
            idp_session,
        }
    }

    async fn follow_callback(&self, pending: &Pending) -> Res {
        self.get(
            &pending.callback_path,
            Some(&format!(
                "{}={}",
                self.login_state_cookie(),
                pending.login_state
            )),
        )
        .await
    }

    /// Drives the OAuth2 dance up to the point where the page holds a BFF
    /// session cookie, as the page's "Sign in" button does.
    async fn sign_in_through_login_form(&self, username: &str) -> (String, String) {
        let pending = self.authorize_through_login_form(username, "approve").await;
        let callback = self.follow_callback(&pending).await;
        assert_eq!(callback.status, StatusCode::FOUND);
        (
            callback.cookie("oauth2_session").unwrap(),
            pending.idp_session,
        )
    }

    /// Completes an authorize flow that already has an IDP session, from a
    /// `/auth/login` URL or an authorize URL.
    async fn approve_consent_to_session(
        &self,
        start_url: &str,
        idp_session: &str,
        started_login_state: Option<&str>,
    ) -> String {
        let cookie = format!("idp_session={idp_session}");
        let mut authorize_url = start_url.to_owned();
        let mut login_state = started_login_state.map(str::to_owned);
        if to_path(&authorize_url).starts_with("/auth/login") {
            let res = self.get(&to_path(&authorize_url), Some(&cookie)).await;
            assert_eq!(res.status, StatusCode::FOUND, "{}", res.body);
            authorize_url = res.location();
            login_state = Some(res.cookie(&self.login_state_cookie()).unwrap());
        }
        let page = self.get(&to_path(&authorize_url), Some(&cookie)).await;
        assert_eq!(page.status, StatusCode::OK, "{}", page.body);
        let consent = self
            .post(
                "/consent",
                Some(&cookie),
                &[
                    ("decision", "approve"),
                    ("authorize_query", &authorize_query(&page.body)),
                ],
            )
            .await;
        assert_eq!(consent.status, StatusCode::FOUND);
        let consent_id = consent.cookie("consent_id").unwrap();
        let authorize = self
            .get(
                &to_path(&consent.location()),
                Some(&format!("{cookie}; consent_id={consent_id}")),
            )
            .await;
        assert_eq!(authorize.status, StatusCode::FOUND);
        let callback_url = authorize.location();
        assert!(callback_url.contains("/auth/callback"));
        let state_cookie =
            login_state.map(|state| format!("{}={state}", self.login_state_cookie()));
        let callback = self
            .get(&to_path(&callback_url), state_cookie.as_deref())
            .await;
        assert_eq!(callback.status, StatusCode::FOUND);
        callback.cookie("oauth2_session").unwrap()
    }

    async fn app_session(&self, username: &str) -> AppSession {
        let (session, idp_session) = self.sign_in_through_login_form(username).await;
        let stored = self.app.bff_sessions.read(&session).await.unwrap().unwrap();
        AppSession {
            session,
            idp_session,
            access_token: stored.tokens.access_token.expose_secret().to_owned(),
            refresh_token: stored.refresh_token.unwrap().expose_secret().to_owned(),
        }
    }

    async fn token_endpoint(&self, path: &str, fields: &[(&str, &str)]) -> Res {
        use base64::Engine as _;
        let basic = base64::engine::general_purpose::STANDARD.encode("spa:spa-secret");
        self.send(
            Method::POST,
            path,
            None,
            &[("authorization", &format!("Basic {basic}"))],
            Some(form(fields)),
        )
        .await
    }

    async fn refresh_status(&self, refresh_token: &str) -> StatusCode {
        self.token_endpoint(
            "/oauth2/token",
            &[
                ("grant_type", "refresh_token"),
                ("refresh_token", refresh_token),
            ],
        )
        .await
        .status
    }

    async fn is_active(&self, access_token: &str) -> bool {
        let res = self
            .token_endpoint("/oauth2/introspect", &[("token", access_token)])
            .await;
        assert_eq!(res.status, StatusCode::OK);
        res.json()["active"] == Value::Bool(true)
    }

    async fn reports_signed_in(&self, session: &str) -> bool {
        self.get("/auth/session", Some(&format!("oauth2_session={session}")))
            .await
            .json()["isAuthenticated"]
            == Value::Bool(true)
    }

    async fn api_me_status(&self, session: &str) -> StatusCode {
        self.get("/api/me", Some(&format!("oauth2_session={session}")))
            .await
            .status
    }

    async fn idp_session_is_live(&self, idp_session: &str) -> bool {
        self.get("/device", Some(&format!("idp_session={idp_session}")))
            .await
            .status
            == StatusCode::OK
    }

    async fn expect_signed_out(&self, session: &AppSession) {
        assert!(!self.reports_signed_in(&session.session).await);
        assert_eq!(
            self.api_me_status(&session.session).await,
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(
            self.refresh_status(&session.refresh_token).await,
            StatusCode::BAD_REQUEST
        );
        assert!(!self.is_active(&session.access_token).await);
    }

    async fn create_account(&self, username: &str, email: &str, password: &str) {
        let res = self
            .post(
                "/create-account",
                None,
                &[
                    ("username", username),
                    ("name", username),
                    ("email", email),
                    ("password", password),
                    ("return_to", "/"),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::FOUND, "{}", res.body);
    }

    /// Requests a reset for `email` and answers the emailed link's token.
    async fn reset_token_for(&self, email: &str) -> Option<String> {
        let before = self.app.mailbox.sent().len();
        let res = self
            .post("/forgot-password", None, &[("email", email)])
            .await;
        assert_eq!(res.status, StatusCode::OK);
        self.app
            .mailbox
            .sent()
            .into_iter()
            .skip(before)
            .find(|link| link.kind == "password-reset")
            .map(|link| {
                assert!(link.url.contains("/reset-password?token="), "{}", link.url);
                query_param(&link.url, "token").unwrap()
            })
    }

    async fn reset_password_for(&self, email: &str, password: &str) {
        let token = self.reset_token_for(email).await.unwrap();
        let res = self
            .post(
                "/reset-password",
                None,
                &[("token", &token), ("password", password)],
            )
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
    }

    async fn device_codes(&self, scope: &str) -> (String, String) {
        let res = self
            .token_endpoint("/oauth2/device_authorization", &[("scope", scope)])
            .await;
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        let codes = res.json();
        (
            codes["device_code"].as_str().unwrap().to_owned(),
            codes["user_code"].as_str().unwrap().to_owned(),
        )
    }

    async fn approved_device_code(&self, username: &str) -> String {
        let (device_code, user_code) = self.device_codes("read").await;
        let idp_session = self
            .sign_in(username, "/")
            .await
            .cookie("idp_session")
            .unwrap();
        let approve = self
            .post(
                "/device",
                Some(&format!("idp_session={idp_session}")),
                &[("user_code", &user_code), ("decision", "approve")],
            )
            .await;
        assert!(approve.body.contains("Device approved"), "{}", approve.body);
        device_code
    }

    async fn poll_device(&self, device_code: &str) -> Res {
        self.token_endpoint(
            "/oauth2/token",
            &[
                ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                ("device_code", device_code),
            ],
        )
        .await
    }
}

fn unique(prefix: &str) -> String {
    format!(
        "{prefix}-{}",
        udibo_oauth2::crypto::random_token(8)[..8].to_ascii_lowercase()
    )
}

mod app_with_own_auth_example {
    use super::*;

    #[tokio::test]
    async fn no_machine_client_gets_admin() {
        let t = Harness::new().await;
        let res = t
            .token_endpoint(
                "/oauth2/token",
                &[
                    ("grant_type", "client_credentials"),
                    ("scope", "read admin"),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["scope"], "read");
        let res = t
            .token_endpoint(
                "/oauth2/token",
                &[("grant_type", "client_credentials"), ("scope", "admin")],
            )
            .await;
        assert_eq!(res.status, StatusCode::BAD_REQUEST);
        assert_eq!(res.json()["error"], "invalid_scope");
    }

    #[tokio::test]
    async fn get_root_returns_the_spa_index_page() {
        let t = Harness::new().await;
        let res = t.get("/", None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.body.contains("App with own auth"));
        assert!(res.body.contains("action=\"/auth/login\""));
        assert!(res.body.contains(">Sign in<"));
    }

    #[tokio::test]
    async fn get_root_lists_the_seeded_user_credentials() {
        let t = Harness::new().await;
        let body = t.get("/", None).await.body;
        assert!(body.contains("<code>admin</code>"));
        assert!(body.contains("<code>user</code>"));
        assert!(body.contains("<code>password</code>"));
    }

    #[tokio::test]
    async fn get_root_links_to_create_account() {
        let t = Harness::new().await;
        assert!(
            t.get("/", None)
                .await
                .body
                .contains("href=\"/create-account\"")
        );
    }

    #[tokio::test]
    async fn login_form_links_to_create_account_with_return_to_and_forgot_password() {
        let t = Harness::new().await;
        let res = t
            .get(
                &format!(
                    "/login?return_to={}",
                    encode("/oauth2/authorize?client_id=spa")
                ),
                None,
            )
            .await;
        assert!(res.body.contains("/create-account?return_to="));
        assert!(res.body.contains("href=\"/forgot-password\""));
    }

    #[tokio::test]
    async fn get_create_account_renders_the_sign_up_form() {
        let t = Harness::new().await;
        let res = t.get("/create-account", None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.body.contains("Create your account"));
        assert!(res.body.contains("name=\"username\""));
        assert!(res.body.contains("name=\"password\""));
    }

    #[tokio::test]
    async fn create_account_from_scratch_starts_a_fresh_login_and_lands_authenticated() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/create-account",
                None,
                &[
                    ("username", "newbie"),
                    ("name", "New Bie"),
                    ("password", "hunter2hunter2"),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::FOUND, "{}", res.body);
        let idp_session = res.cookie("idp_session").unwrap();
        let location = res.location();
        assert!(location.starts_with("/auth/login?return_to="), "{location}");

        let session = t
            .approve_consent_to_session(&location, &idp_session, None)
            .await;
        let body = t
            .get("/auth/session", Some(&format!("oauth2_session={session}")))
            .await
            .json();
        assert_eq!(body["isAuthenticated"], true);
        assert_eq!(body["user"]["username"], "newbie");
    }

    #[tokio::test]
    async fn create_account_mid_authorize_resumes_the_in_flight_authorize_url() {
        let t = Harness::new().await;
        let authorize_url = "/oauth2/authorize?response_type=code&client_id=spa&state=abc";
        let res = t
            .post(
                "/create-account",
                None,
                &[
                    ("username", "midflow"),
                    ("password", "hunter2hunter2"),
                    ("return_to", authorize_url),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::FOUND);
        assert_eq!(res.location(), authorize_url);
    }

    #[tokio::test]
    async fn create_account_rejects_a_duplicate_username() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/create-account",
                None,
                &[("username", "admin"), ("password", "whatever12")],
            )
            .await;
        assert_eq!(res.status, StatusCode::CONFLICT);
        assert!(res.body.contains("taken"), "{}", res.body);
    }

    #[tokio::test]
    async fn create_account_rejects_a_too_short_password() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/create-account",
                None,
                &[("username", "weak-pw-user"), ("password", "short")],
            )
            .await;
        assert_eq!(res.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(res.body.contains("at least 8 characters"), "{}", res.body);
    }

    #[tokio::test]
    async fn create_account_refuses_an_off_site_return_to() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/create-account",
                None,
                &[
                    ("username", "offsite"),
                    ("password", "hunter2hunter2"),
                    ("return_to", "https://evil.example/phish"),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::FOUND);
        assert_eq!(res.location(), "/auth/login?return_to=%2F");
    }

    #[tokio::test]
    async fn get_forgot_password_renders_the_request_form() {
        let t = Harness::new().await;
        let res = t.get("/forgot-password", None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.body.contains("Reset your password"));
        assert!(res.body.contains("name=\"email\""));
    }

    #[tokio::test]
    async fn post_forgot_password_is_enumeration_safe() {
        let t = Harness::new().await;
        let known = t
            .post("/forgot-password", None, &[("email", "admin@example.test")])
            .await;
        let unknown = t
            .post(
                "/forgot-password",
                None,
                &[("email", "nobody@example.test")],
            )
            .await;
        assert_eq!(known.status, StatusCode::OK);
        assert_eq!(unknown.status, StatusCode::OK);
        assert_eq!(known.body, unknown.body);
        assert!(known.body.contains("If an account exists"));
    }

    #[tokio::test]
    async fn get_auth_session_returns_unauthenticated_without_a_cookie() {
        let t = Harness::new().await;
        let res = t.get("/auth/session", None).await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(
            res.json(),
            serde_json::json!({ "isAuthenticated": false, "user": null })
        );
    }

    #[tokio::test]
    async fn get_api_me_returns_401_without_a_session_cookie() {
        let t = Harness::new().await;
        assert_eq!(
            t.get("/api/me", None).await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn get_api_admin_returns_401_without_a_session_cookie() {
        let t = Harness::new().await;
        assert_eq!(
            t.get("/api/admin", None).await.status,
            StatusCode::UNAUTHORIZED
        );
    }

    #[tokio::test]
    async fn authorize_redirects_to_login_when_no_idp_session_exists() {
        let t = Harness::new().await;
        let query = form(&[
            ("response_type", "code"),
            ("client_id", "spa"),
            ("state", "xyz"),
            ("redirect_uri", "http://localhost:8001/auth/callback"),
            (
                "code_challenge",
                "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            ),
            ("code_challenge_method", "S256"),
        ]);
        let res = t.get(&format!("/oauth2/authorize?{query}"), None).await;
        assert_eq!(res.status, StatusCode::FOUND, "{}", res.body);
        assert!(res.location().starts_with("/login?return_to="));
    }

    #[tokio::test]
    async fn post_login_with_bad_credentials_returns_401_and_re_renders_the_form() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/login",
                None,
                &[("username", "user"), ("password", "wrong")],
            )
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        assert!(res.body.contains("Invalid username or password"));
    }

    #[tokio::test]
    async fn post_login_refuses_an_off_site_return_to() {
        let t = Harness::new().await;
        for evil in ["https://evil.example/phish", "//evil.example"] {
            let res = t.sign_in("admin", evil).await;
            assert_eq!(res.status, StatusCode::FOUND);
            assert_eq!(res.location(), "/");
        }
        let ok = t
            .sign_in("admin", "/oauth2/authorize?response_type=code")
            .await;
        assert_eq!(ok.status, StatusCode::FOUND);
        assert_eq!(ok.location(), "/oauth2/authorize?response_type=code");
    }

    #[tokio::test]
    async fn end_to_end_login_form_api_logout_clears_both_sessions() {
        let t = Harness::new().await;
        let (session, idp_session) = t.sign_in_through_login_form("user").await;
        let cookie = format!("oauth2_session={session}");

        let probe = t.get("/auth/session", Some(&cookie)).await.json();
        assert_eq!(probe["isAuthenticated"], true);
        assert_eq!(probe["user"]["sub"], "user-1");
        assert_eq!(probe["user"]["username"], "user");

        let api = t.get("/api/me", Some(&cookie)).await;
        assert_eq!(api.status, StatusCode::OK);
        assert_eq!(api.json()["sub"], "user-1");
        assert_eq!(api.json()["client"], "spa");

        let admin = t.get("/api/admin", Some(&cookie)).await;
        assert_eq!(admin.status, StatusCode::FORBIDDEN);
        assert!(
            admin.headers[http::header::WWW_AUTHENTICATE]
                .to_str()
                .unwrap()
                .contains("insufficient_scope")
        );

        assert_eq!(
            t.get("/api/write", Some(&cookie)).await.status,
            StatusCode::OK
        );

        let logout = t.post_empty("/auth/logout", Some(&cookie)).await;
        assert_eq!(logout.status, StatusCode::SEE_OTHER);
        assert_eq!(
            t.get("/auth/session", Some(&cookie)).await.json()["isAuthenticated"],
            false
        );

        let idp_logout = t
            .post_empty("/logout", Some(&format!("idp_session={idp_session}")))
            .await;
        assert_eq!(idp_logout.status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn post_logout_honors_return_to_else_204() {
        let t = Harness::new().await;
        let idp_session = t.sign_in("user", "/").await.cookie("idp_session").unwrap();

        let switch = t
            .post(
                "/logout",
                Some(&format!("idp_session={idp_session}")),
                &[("return_to", "/oauth2/authorize?client_id=spa")],
            )
            .await;
        assert_eq!(switch.status, StatusCode::FOUND);
        assert_eq!(switch.location(), "/oauth2/authorize?client_id=spa");

        assert_eq!(
            t.post_empty("/logout", None).await.status,
            StatusCode::NO_CONTENT
        );
        let evil = t
            .post("/logout", None, &[("return_to", "https://evil.example/")])
            .await;
        assert_eq!(evil.status, StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn end_to_end_admin_user_gets_the_admin_scope() {
        let t = Harness::new().await;
        let (session, _) = t.sign_in_through_login_form("admin").await;
        let res = t
            .get("/api/admin", Some(&format!("oauth2_session={session}")))
            .await;
        assert_eq!(res.status, StatusCode::OK);
        assert_eq!(res.json()["sub"], "user-admin");
        assert!(res.json()["scope"].as_str().unwrap().contains("admin"));
    }

    /// Signs `user` in for a fresh `/auth/login` and answers the consent
    /// page and the IDP session.
    async fn consent_page(t: &Harness) -> (Res, String) {
        let login = t.post_empty("/auth/login?return_to=/welcome", None).await;
        let redirect = t.get(&to_path(&login.location()), None).await;
        let return_to = query_param(&redirect.location(), "return_to").unwrap();
        let submit = t.sign_in("user", &return_to).await;
        let idp_session = submit.cookie("idp_session").unwrap();
        let page = t
            .get(
                &to_path(&submit.location()),
                Some(&format!("idp_session={idp_session}")),
            )
            .await;
        (page, idp_session)
    }

    #[tokio::test]
    async fn consent_page_narrows_the_displayed_scope_to_what_the_user_can_grant() {
        let t = Harness::new().await;
        let (page, _) = consent_page(&t).await;
        assert!(page.body.contains("<code>read</code>"));
        assert!(page.body.contains("<code>write</code>"));
        assert!(!page.body.contains("<code>admin</code>"));
    }

    #[tokio::test]
    async fn denying_consent_redirects_the_client_with_access_denied() {
        let t = Harness::new().await;
        let (page, idp_session) = consent_page(&t).await;
        let idp_cookie = format!("idp_session={idp_session}");
        let deny = t
            .post(
                "/consent",
                Some(&idp_cookie),
                &[
                    ("decision", "deny"),
                    ("authorize_query", &authorize_query(&page.body)),
                ],
            )
            .await;
        assert_eq!(deny.status, StatusCode::FOUND);
        let back = deny.location();
        assert!(!back.contains("consent="));
        let consent_id = deny.cookie("consent_id").unwrap();
        let follow = t
            .get(
                &to_path(&back),
                Some(&format!("{idp_cookie}; consent_id={consent_id}")),
            )
            .await;
        assert_eq!(follow.status, StatusCode::FOUND);
        assert!(follow.location().contains("error=access_denied"));
    }

    #[tokio::test]
    async fn a_forged_consent_approve_on_the_authorize_url_cannot_skip_the_prompt() {
        let t = Harness::new().await;
        let idp_session = t.sign_in("user", "/").await.cookie("idp_session").unwrap();
        let login = t.post_empty("/auth/login?return_to=/welcome", None).await;
        let mut forged = Url::parse(&login.location()).unwrap();
        forged.query_pairs_mut().append_pair("consent", "approve");
        let res = t
            .get(
                &to_path(forged.as_str()),
                Some(&format!("idp_session={idp_session}")),
            )
            .await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.body.contains("action=\"/consent\""));
    }

    #[tokio::test]
    async fn post_consent_without_an_idp_session_is_rejected() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/consent",
                None,
                &[
                    ("decision", "approve"),
                    ("authorize_query", "?client_id=spa"),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn get_device_redirects_to_login_when_no_idp_session_is_set() {
        let t = Harness::new().await;
        let res = t.get("/device?user_code=ABCD-EFGH", None).await;
        assert_eq!(res.status, StatusCode::FOUND);
        let location = res.location();
        assert!(location.starts_with("/login?return_to="));
        assert!(location.contains(&encode("/device?user_code=")));
    }

    #[tokio::test]
    async fn get_device_renders_the_code_entry_form_when_signed_in() {
        let t = Harness::new().await;
        let idp_session = t.sign_in("admin", "/").await.cookie("idp_session").unwrap();
        let res = t
            .get("/device", Some(&format!("idp_session={idp_session}")))
            .await;
        assert_eq!(res.status, StatusCode::OK);
        assert!(res.body.contains("Authorize a device"));
        assert!(res.body.contains("name=\"user_code\""));
    }

    #[tokio::test]
    async fn device_flow_request_enter_code_approve_issues_a_token() {
        let t = Harness::new().await;
        let device = t
            .post(
                "/oauth2/device_authorization",
                None,
                &[
                    ("client_id", "spa"),
                    ("client_secret", "spa-secret"),
                    ("scope", "read write"),
                ],
            )
            .await;
        assert_eq!(device.status, StatusCode::OK, "{}", device.body);
        let codes = device.json();
        let device_code = codes["device_code"].as_str().unwrap();
        let user_code = codes["user_code"].as_str().unwrap();

        let idp_cookie = format!(
            "idp_session={}",
            t.sign_in("admin", "/").await.cookie("idp_session").unwrap()
        );
        let page = t
            .post("/device", Some(&idp_cookie), &[("user_code", user_code)])
            .await;
        assert_eq!(page.status, StatusCode::OK);
        assert!(
            page.body.contains("Authorize <em>spa</em>"),
            "{}",
            page.body
        );

        let approve = t
            .post(
                "/device",
                Some(&idp_cookie),
                &[("user_code", user_code), ("decision", "approve")],
            )
            .await;
        assert_eq!(approve.status, StatusCode::OK);
        assert!(approve.body.contains("Device approved"));

        let token = t
            .post(
                "/oauth2/token",
                None,
                &[
                    ("grant_type", "urn:ietf:params:oauth:grant-type:device_code"),
                    ("device_code", device_code),
                    ("client_id", "spa"),
                    ("client_secret", "spa-secret"),
                ],
            )
            .await;
        assert_eq!(token.status, StatusCode::OK, "{}", token.body);
        assert!(token.json()["access_token"].is_string());
        assert_eq!(token.json()["scope"], "read write");
    }

    #[tokio::test]
    async fn device_approval_narrows_the_scope_to_what_the_user_can_grant() {
        let t = Harness::new().await;
        let (device_code, user_code) = t.device_codes("read write admin").await;
        let idp_session = t.sign_in("user", "/").await.cookie("idp_session").unwrap();
        let approve = t
            .post(
                "/device",
                Some(&format!("idp_session={idp_session}")),
                &[("user_code", &user_code), ("decision", "approve")],
            )
            .await;
        assert!(approve.body.contains("Device approved"), "{}", approve.body);
        let token = t.poll_device(&device_code).await;
        assert_eq!(token.status, StatusCode::OK, "{}", token.body);
        assert_eq!(token.json()["scope"], "read write");
    }

    #[tokio::test]
    async fn post_device_without_an_idp_session_redirects_to_login_and_approves_nothing() {
        let t = Harness::new().await;
        let (device_code, user_code) = t.device_codes("read").await;
        let res = t
            .post(
                "/device",
                None,
                &[("user_code", &user_code), ("decision", "approve")],
            )
            .await;
        assert_eq!(res.status, StatusCode::FOUND);
        assert!(res.location().starts_with("/login?return_to="));
        let poll = t.poll_device(&device_code).await;
        assert_eq!(
            poll.json()["error"],
            "authorization_pending",
            "{}",
            poll.body
        );
    }

    #[tokio::test]
    async fn the_login_form_escapes_the_return_to_it_echoes() {
        let t = Harness::new().await;
        let res = t
            .post(
                "/login",
                None,
                &[
                    ("username", "user"),
                    ("password", "wrong"),
                    ("return_to", "/\"><script>alert(1)</script>"),
                ],
            )
            .await;
        assert_eq!(res.status, StatusCode::UNAUTHORIZED);
        assert!(!res.body.contains("<script>"), "{}", res.body);
        assert!(res.body.contains("&lt;script&gt;"), "{}", res.body);
    }

    /// Records `user`'s approval on a fresh consent page and answers the
    /// authorize URL it returns to, the IDP session and the consent id.
    async fn recorded_consent(t: &Harness) -> (String, String, String) {
        let (page, idp_session) = consent_page(t).await;
        let consent = t
            .post(
                "/consent",
                Some(&format!("idp_session={idp_session}")),
                &[
                    ("decision", "approve"),
                    ("authorize_query", &authorize_query(&page.body)),
                ],
            )
            .await;
        assert_eq!(consent.status, StatusCode::FOUND);
        (
            to_path(&consent.location()),
            idp_session,
            consent.cookie("consent_id").unwrap(),
        )
    }

    fn shows_the_consent_page(res: &Res) {
        assert_eq!(res.status, StatusCode::OK, "{}", res.body);
        assert!(res.body.contains("action=\"/consent\""), "{}", res.body);
    }

    #[tokio::test]
    async fn a_consent_decision_is_taken_once() {
        let t = Harness::new().await;
        let (authorize, idp_session, consent_id) = recorded_consent(&t).await;
        let cookie = format!("idp_session={idp_session}; consent_id={consent_id}");
        let first = t.get(&authorize, Some(&cookie)).await;
        assert_eq!(first.status, StatusCode::FOUND);
        assert!(first.location().contains("code="));
        shows_the_consent_page(&t.get(&authorize, Some(&cookie)).await);
    }

    #[tokio::test]
    async fn a_consent_decision_does_not_apply_to_another_user() {
        let t = Harness::new().await;
        let (authorize, _, consent_id) = recorded_consent(&t).await;
        let admin = t.sign_in("admin", "/").await.cookie("idp_session").unwrap();
        shows_the_consent_page(
            &t.get(
                &authorize,
                Some(&format!("idp_session={admin}; consent_id={consent_id}")),
            )
            .await,
        );
    }

    #[tokio::test]
    async fn a_consent_decision_does_not_apply_to_another_scope() {
        let t = Harness::new().await;
        let (authorize, idp_session, consent_id) = recorded_consent(&t).await;
        let mut url = Url::parse(ORIGIN).unwrap().join(&authorize).unwrap();
        let pairs: Vec<(String, String)> = url
            .query_pairs()
            .map(|(key, value)| {
                let value = if key == "scope" { "read".into() } else { value };
                (key.into_owned(), value.into_owned())
            })
            .collect();
        url.query_pairs_mut().clear().extend_pairs(pairs);
        shows_the_consent_page(
            &t.get(
                &to_path(url.as_str()),
                Some(&format!(
                    "idp_session={idp_session}; consent_id={consent_id}"
                )),
            )
            .await,
        );
    }
}

mod prompt_and_max_age_on_the_embedded_authorization_server {
    use super::*;

    async fn start_login_with(t: &Harness, params: &[(&str, &str)]) -> (String, String) {
        let login = t.post_empty("/auth/login", None).await;
        assert_eq!(login.status, StatusCode::FOUND);
        let mut url = Url::parse(&login.location()).unwrap();
        let mut pairs: Vec<(String, String)> = url
            .query_pairs()
            .filter(|(key, _)| !params.iter().any(|(name, _)| name == key))
            .map(|(key, value)| (key.into_owned(), value.into_owned()))
            .collect();
        pairs.extend(
            params
                .iter()
                .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
        );
        url.query_pairs_mut().clear().extend_pairs(pairs);
        (
            to_path(url.as_str()),
            login.cookie(&t.login_state_cookie()).unwrap(),
        )
    }

    async fn sign_in_again_for(t: &Harness, authorize_path: &str) -> String {
        let submit = t.sign_in("user", authorize_path).await;
        assert_eq!(submit.status, StatusCode::FOUND);
        assert_eq!(to_path(&submit.location()), authorize_path);
        submit.cookie("idp_session").unwrap()
    }

    fn expect_login_redirect_for(res: &Res, authorize_path: &str) {
        assert_eq!(res.status, StatusCode::FOUND, "{}", res.body);
        let location = res.location();
        assert!(location.starts_with("/login?"), "{location}");
        assert_eq!(
            query_param(&location, "return_to").as_deref(),
            Some(authorize_path)
        );
    }

    #[tokio::test]
    async fn prompt_login_sends_a_signed_in_user_to_sign_in_again_then_issues_a_code() {
        let t = Harness::new().await;
        let (_, idp_session) = t.sign_in_through_login_form("user").await;
        let (authorize_path, login_state) = start_login_with(&t, &[("prompt", "login")]).await;
        expect_login_redirect_for(
            &t.get(&authorize_path, Some(&format!("idp_session={idp_session}")))
                .await,
            &authorize_path,
        );
        let fresh = sign_in_again_for(&t, &authorize_path).await;
        let session = t
            .approve_consent_to_session(&authorize_path, &fresh, Some(&login_state))
            .await;
        assert_eq!(t.api_me_status(&session).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn prompt_login_does_not_count_a_sign_in_older_than_ten_minutes() {
        let t = Harness::new().await;
        let (authorize_path, _) = start_login_with(&t, &[("prompt", "login")]).await;
        let fresh = sign_in_again_for(&t, &authorize_path).await;
        t.app.idp.set_auth_time(&fresh, now_seconds() - 11 * 60);
        expect_login_redirect_for(
            &t.get(&authorize_path, Some(&format!("idp_session={fresh}")))
                .await,
            &authorize_path,
        );
    }

    #[tokio::test]
    async fn prompt_login_does_not_count_a_sign_in_made_for_another_authorize_request() {
        let t = Harness::new().await;
        let (first, _) = start_login_with(&t, &[("prompt", "login")]).await;
        let fresh = sign_in_again_for(&t, &first).await;
        let (second, _) = start_login_with(&t, &[("prompt", "login")]).await;
        expect_login_redirect_for(
            &t.get(&second, Some(&format!("idp_session={fresh}"))).await,
            &second,
        );
    }

    #[tokio::test]
    async fn max_age_sends_an_older_sign_in_to_sign_in_again() {
        let t = Harness::new().await;
        let (_, idp_session) = t.sign_in_through_login_form("user").await;
        t.app.idp.set_auth_time(&idp_session, now_seconds() - 600);
        let (authorize_path, _) = start_login_with(&t, &[("max_age", "300")]).await;
        expect_login_redirect_for(
            &t.get(&authorize_path, Some(&format!("idp_session={idp_session}")))
                .await,
            &authorize_path,
        );
    }

    #[tokio::test]
    async fn max_age_issues_a_code_for_a_recent_sign_in() {
        let t = Harness::new().await;
        let (_, idp_session) = t.sign_in_through_login_form("user").await;
        let (authorize_path, login_state) = start_login_with(&t, &[("max_age", "300")]).await;
        let session = t
            .approve_consent_to_session(&authorize_path, &idp_session, Some(&login_state))
            .await;
        assert!(!session.is_empty());
    }
}

mod password_reset_flow {
    use super::*;

    #[tokio::test]
    async fn resets_a_password_end_to_end_with_a_single_use_emailed_link() {
        let t = Harness::new().await;
        let username = unique("reset");
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "original-password-1")
            .await;

        let token = t.reset_token_for(&email).await.unwrap();
        let form_res = t
            .get(&format!("/reset-password?token={}", encode(&token)), None)
            .await;
        assert_eq!(form_res.status, StatusCode::OK);

        let reset = t
            .post(
                "/reset-password",
                None,
                &[("token", &token), ("password", "new-password-12")],
            )
            .await;
        assert_eq!(reset.status, StatusCode::OK);
        assert!(reset.body.contains("Password reset"));

        let old = t
            .post(
                "/login",
                None,
                &[
                    ("username", &username),
                    ("password", "original-password-1"),
                    ("return_to", "/"),
                ],
            )
            .await;
        assert_eq!(old.status, StatusCode::UNAUTHORIZED);
        let new = t
            .post(
                "/login",
                None,
                &[
                    ("username", &username),
                    ("password", "new-password-12"),
                    ("return_to", "/"),
                ],
            )
            .await;
        assert_eq!(new.status, StatusCode::FOUND);

        let reuse = t
            .post(
                "/reset-password",
                None,
                &[("token", &token), ("password", "again-password-1")],
            )
            .await;
        assert_eq!(reuse.status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn ends_every_app_session_and_token_the_account_held_before_the_reset() {
        let t = Harness::new().await;
        let username = unique("ends");
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "password").await;
        let first = t.app_session(&username).await;
        let second = t.app_session(&username).await;
        assert_eq!(t.api_me_status(&second.session).await, StatusCode::OK);

        t.reset_password_for(&email, "new-password-12").await;

        for session in [&first, &second] {
            t.expect_signed_out(session).await;
            assert!(!t.idp_session_is_live(&session.idp_session).await);
        }
    }

    #[tokio::test]
    async fn leaves_another_accounts_app_session_and_tokens_alone() {
        let t = Harness::new().await;
        let username = unique("owner");
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "original-password-1")
            .await;
        let bystander_name = unique("bystander");
        t.create_account(
            &bystander_name,
            &format!("{bystander_name}@example.com"),
            "password",
        )
        .await;
        let bystander = t.app_session(&bystander_name).await;

        t.reset_password_for(&email, "new-password-12").await;

        assert!(t.reports_signed_in(&bystander.session).await);
        assert_eq!(t.api_me_status(&bystander.session).await, StatusCode::OK);
        assert!(t.is_active(&bystander.access_token).await);
        assert!(t.idp_session_is_live(&bystander.idp_session).await);
        assert_eq!(
            t.refresh_status(&bystander.refresh_token).await,
            StatusCode::OK
        );
    }

    #[tokio::test]
    async fn signs_out_whoever_registered_the_address_once_its_owner_resets_the_password() {
        let t = Harness::new().await;
        let username = unique("squatter");
        let email = format!("{}@example.com", unique("owner"));
        t.create_account(&username, &email, "password").await;
        let squatter = t.app_session(&username).await;

        t.reset_password_for(&email, "owners-own-secret").await;

        t.expect_signed_out(&squatter).await;
    }

    #[tokio::test]
    async fn refuses_an_authorization_code_minted_before_the_reset() {
        let t = Harness::new().await;
        let username = unique("pending");
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "password").await;
        let pending = t.authorize_through_login_form(&username, "approve").await;

        t.reset_password_for(&email, "new-password-12").await;

        let replayed = t.follow_callback(&pending).await;
        assert_eq!(replayed.cookie("oauth2_session"), None);
    }

    #[tokio::test]
    async fn refuses_a_device_approved_before_the_reset() {
        let t = Harness::new().await;
        let username = unique("device");
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "password").await;
        let device_code = t.approved_device_code(&username).await;

        t.reset_password_for(&email, "new-password-12").await;

        let poll = t.poll_device(&device_code).await;
        assert_eq!(poll.status, StatusCode::BAD_REQUEST);
        assert!(poll.json().get("access_token").is_none());
    }

    #[tokio::test]
    async fn revoke_others_keeps_the_named_idp_session_and_ends_every_other_session_and_token() {
        use udibo_oauth2_identity::session::RevocableSessionService as _;
        let t = Harness::new().await;
        let username = unique("others");
        t.create_account(&username, "", "password").await;
        let current = t.app_session(&username).await;
        let other = t.app_session(&username).await;
        let user = t.app.users.find_by_username(&username).unwrap();

        t.app
            .app_sessions
            .revoke_others(&user.id, &current.idp_session)
            .await
            .unwrap();

        assert!(t.idp_session_is_live(&current.idp_session).await);
        assert!(!t.idp_session_is_live(&other.idp_session).await);
        t.expect_signed_out(&current).await;
        t.expect_signed_out(&other).await;

        let resumed = t
            .approve_consent_to_session("/auth/login?return_to=/", &current.idp_session, None)
            .await;
        assert_eq!(t.api_me_status(&resumed).await, StatusCode::OK);
    }

    #[tokio::test]
    async fn revoke_others_refuses_a_device_another_session_approved() {
        use udibo_oauth2_identity::session::RevocableSessionService as _;
        let t = Harness::new().await;
        let username = unique("others-device");
        t.create_account(&username, "", "password").await;
        let device_code = t.approved_device_code(&username).await;
        let current = t
            .sign_in(&username, "/")
            .await
            .cookie("idp_session")
            .unwrap();
        let user = t.app.users.find_by_username(&username).unwrap();

        t.app
            .app_sessions
            .revoke_others(&user.id, &current)
            .await
            .unwrap();

        let poll = t.poll_device(&device_code).await;
        assert_eq!(poll.status, StatusCode::BAD_REQUEST);
        assert!(poll.json().get("access_token").is_none());
    }

    #[tokio::test]
    async fn rejects_a_too_short_new_password_without_burning_the_token() {
        let t = Harness::new().await;
        let username = unique("weak");
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "original-password-1")
            .await;
        let token = t.reset_token_for(&email).await.unwrap();

        let weak = t
            .post(
                "/reset-password",
                None,
                &[("token", &token), ("password", "short")],
            )
            .await;
        assert_eq!(weak.status, StatusCode::UNPROCESSABLE_ENTITY);
        assert!(weak.body.contains("at least 8 characters"));

        let retry = t
            .post(
                "/reset-password",
                None,
                &[("token", &token), ("password", "long-enough-12")],
            )
            .await;
        assert_eq!(retry.status, StatusCode::OK);
    }

    #[tokio::test]
    async fn matches_reset_emails_case_insensitively() {
        let t = Harness::new().await;
        assert!(t.reset_token_for("ADMIN@Example.com").await.is_some());
    }

    #[tokio::test]
    async fn responds_identically_for_unknown_and_known_emails() {
        let t = Harness::new().await;
        let known = t
            .post("/forgot-password", None, &[("email", "admin@example.com")])
            .await;
        let unknown = t
            .post("/forgot-password", None, &[("email", "nobody@example.com")])
            .await;
        assert_eq!(known.status, unknown.status);
        assert_eq!(known.body, unknown.body);
    }

    #[tokio::test]
    async fn rejects_an_invalid_reset_link() {
        let t = Harness::new().await;
        assert_eq!(
            t.get("/reset-password?token=garbage", None).await.status,
            StatusCode::BAD_REQUEST
        );
    }
}

mod email_verification_flow {
    use super::*;

    #[tokio::test]
    async fn verifies_a_new_accounts_email_with_a_single_use_link() {
        let t = Harness::new().await;
        let username = unique("verify");
        let email = format!("{username}@example.com");
        let created = t
            .post(
                "/create-account",
                None,
                &[
                    ("username", &username),
                    ("name", &username),
                    ("email", &email),
                    ("password", "signup-password-1"),
                    ("return_to", "/"),
                ],
            )
            .await;
        assert_eq!(created.status, StatusCode::FOUND);
        let link = t
            .app
            .mailbox
            .sent()
            .into_iter()
            .find(|link| link.kind == "email-verification")
            .unwrap();
        assert!(link.url.contains("/verify-email?token="), "{}", link.url);
        let cookie = format!("idp_session={}", created.cookie("idp_session").unwrap());
        let user = t.app.users.find_by_username(&username).unwrap();
        assert!(!t.app.users.is_email_verified(&user.id));

        let token = query_param(&link.url, "token").unwrap();
        let path = format!("/verify-email?token={}", encode(&token));
        let signed_out = t.get(&path, None).await;
        assert_eq!(signed_out.status, StatusCode::UNAUTHORIZED);
        assert!(signed_out.body.contains("Sign in to verify your email"));
        assert!(!t.app.users.is_email_verified(&user.id));

        let verify = t.get(&path, Some(&cookie)).await;
        assert_eq!(verify.status, StatusCode::OK, "{}", verify.body);
        assert!(verify.body.contains("Email verified"));
        assert!(t.app.users.is_email_verified(&user.id));

        assert_eq!(
            t.get(&path, Some(&cookie)).await.status,
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn rejects_a_missing_or_garbage_token() {
        let t = Harness::new().await;
        assert_eq!(
            t.get("/verify-email", None).await.status,
            StatusCode::BAD_REQUEST
        );
        assert_eq!(
            t.get("/verify-email?token=garbage", None).await.status,
            StatusCode::BAD_REQUEST
        );
    }
}

mod password_reset_races {
    use std::future::Future;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};

    use example_app_with_own_auth::seams::{Hook, Point};
    use tokio::sync::{Notify, oneshot};
    use udibo_oauth2::services::DeviceAuthorizationService as _;

    use super::*;

    fn hook<F, Fut>(run: F) -> Hook
    where
        F: Fn(Point) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        Arc::new(move |point| Box::pin(run(point)))
    }

    /// Runs the reset the first time a request reaches a point `matches`
    /// accepts.
    fn reset_once_at(
        t: &Harness,
        email: &str,
        matches: impl Fn(&Point) -> bool + Send + Sync + 'static,
    ) -> Arc<AtomicBool> {
        let ran = Arc::new(AtomicBool::new(false));
        let (t2, email, flag) = (t.clone(), email.to_owned(), ran.clone());
        t.app.seams.set(hook(move |point| {
            let (t, email, flag) = (t2.clone(), email.clone(), flag.clone());
            let fire = matches(&point) && !flag.swap(true, Ordering::SeqCst);
            async move {
                if fire {
                    t.reset_password_for(&email, "new-password-12").await;
                }
            }
        }));
        ran
    }

    async fn account(t: &Harness, prefix: &str) -> (String, String) {
        let username = unique(prefix);
        let email = format!("{username}@example.com");
        t.create_account(&username, &email, "password").await;
        (username, email)
    }

    #[tokio::test]
    async fn issues_no_live_session_from_a_code_exchange_the_reset_interrupts() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "inflight").await;
        let pending = t.authorize_through_login_form(&username, "approve").await;
        let ran = reset_once_at(&t, &email, |point| {
            matches!(point, Point::MintedAccessToken(_))
        });

        let callback = t.follow_callback(&pending).await;
        assert!(ran.load(Ordering::SeqCst));
        assert_eq!(callback.cookie("oauth2_session"), None);
    }

    #[tokio::test]
    async fn leaves_no_live_token_from_a_device_exchange_the_reset_interrupts() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "device-inflight").await;
        let device_code = t.approved_device_code(&username).await;
        let ran = reset_once_at(&t, &email, |point| *point == Point::ExchangedDeviceCode);

        let poll = t.poll_device(&device_code).await;
        assert_eq!(poll.status, StatusCode::OK, "{}", poll.body);
        assert!(ran.load(Ordering::SeqCst));
        let access_token = poll.json()["access_token"].as_str().unwrap().to_owned();
        assert!(!t.is_active(&access_token).await);
    }

    /// Holds an exchange after it mints its access token and before it
    /// claims its code or device approval, until the reset reaches `point`;
    /// the exchange then claims and finishes before the reset goes on.
    async fn exchange_mid_reset(
        t: &Harness,
        point: Point,
        exchange: impl Future<Output = Res> + Send + 'static,
        email: &str,
    ) -> (Res, String) {
        let claim = Arc::new(Notify::new());
        let done = Arc::new(Notify::new());
        let (minted_tx, minted_rx) = oneshot::channel::<String>();
        let minted_tx = Arc::new(Mutex::new(Some(minted_tx)));
        let claimed_during_reset = Arc::new(AtomicBool::new(false));
        {
            let (claim, done, claimed) =
                (claim.clone(), done.clone(), claimed_during_reset.clone());
            t.app.seams.set(hook(move |reached| {
                let (claim, done, claimed) = (claim.clone(), done.clone(), claimed.clone());
                let minted = match &reached {
                    Point::MintedAccessToken(token) => minted_tx
                        .lock()
                        .unwrap()
                        .take()
                        .map(|tx| (tx, token.clone())),
                    _ => None,
                };
                let at_reset = reached == point && !claimed.swap(true, Ordering::SeqCst);
                async move {
                    if let Some((tx, token)) = minted {
                        tx.send(token).unwrap();
                        claim.notified().await;
                    }
                    if at_reset {
                        claim.notify_one();
                        done.notified().await;
                    }
                }
            }));
        }
        let exchanged = {
            let done = done.clone();
            tokio::spawn(async move {
                let response = exchange.await;
                done.notify_one();
                response
            })
        };
        let access_token = tokio::time::timeout(std::time::Duration::from_secs(30), minted_rx)
            .await
            .expect("the exchange never minted a token")
            .unwrap();
        tokio::time::timeout(
            std::time::Duration::from_secs(30),
            t.reset_password_for(email, "new-password-12"),
        )
        .await
        .expect("the reset never finished");
        assert!(claimed_during_reset.load(Ordering::SeqCst));
        let response = tokio::time::timeout(std::time::Duration::from_secs(30), exchanged)
            .await
            .expect("the exchange never finished")
            .unwrap();
        (response, access_token)
    }

    #[tokio::test]
    async fn refuses_a_code_an_authorize_request_saves_after_the_reset_ended_its_idp_session() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "straddle").await;
        let ran = reset_once_at(&t, &email, |point| *point == Point::SavingCode);

        let pending = t.authorize_through_login_form(&username, "approve").await;
        assert!(ran.load(Ordering::SeqCst));
        let callback = t.follow_callback(&pending).await;
        assert_eq!(callback.cookie("oauth2_session"), None);
    }

    #[tokio::test]
    async fn refuses_a_device_approval_stored_after_the_reset_ended_its_idp_session() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "device-straddle").await;
        let ran = reset_once_at(&t, &email, |point| {
            matches!(point, Point::ApprovingDevice(_))
        });

        let device_code = t.approved_device_code(&username).await;
        assert!(ran.load(Ordering::SeqCst));
        let poll = t.poll_device(&device_code).await;
        assert_eq!(poll.status, StatusCode::BAD_REQUEST);
        assert!(poll.json().get("access_token").is_none());
    }

    #[tokio::test]
    async fn keeps_a_device_approval_bound_to_the_session_that_approved_it_when_later_approvals_of_the_same_code_fail()
     {
        let t = Harness::new().await;
        let (username, _) = account(&t, "device-rebind").await;
        let (device_code, user_code) = t.device_codes("read").await;
        let approver = t
            .sign_in(&username, "/")
            .await
            .cookie("idp_session")
            .unwrap();
        let other = t
            .sign_in(&username, "/")
            .await
            .cookie("idp_session")
            .unwrap();

        type Entered = Vec<(Option<String>, oneshot::Sender<()>)>;
        let entered: Arc<Mutex<Entered>> = Arc::default();
        let all_entered = Arc::new(Notify::new());
        {
            let (entered, all_entered) = (entered.clone(), all_entered.clone());
            t.app.seams.set(hook(move |point| {
                let turn = match point {
                    Point::ApprovingDevice(session) => {
                        let (tx, rx) = oneshot::channel();
                        let mut calls = entered.lock().unwrap();
                        calls.push((session, tx));
                        if calls.len() == 3 {
                            all_entered.notify_one();
                        }
                        Some(rx)
                    }
                    _ => None,
                };
                async move {
                    if let Some(turn) = turn {
                        turn.await.unwrap();
                    }
                }
            }));
        }
        let approve_as = |idp_session: &str| {
            let (t, cookie, user_code) = (
                t.clone(),
                format!("idp_session={idp_session}"),
                user_code.clone(),
            );
            tokio::spawn(async move {
                t.post(
                    "/device",
                    Some(&cookie),
                    &[("user_code", &user_code), ("decision", "approve")],
                )
                .await
                .body
            })
        };
        let first = approve_as(&approver);
        let rest = [approve_as(&other), approve_as(&other)];
        all_entered.notified().await;

        let calls = std::mem::take(&mut *entered.lock().unwrap());
        let (approver_turn, other_turns): (Vec<_>, Vec<_>) = calls
            .into_iter()
            .partition(|(session, _)| session.as_deref() == Some(approver.as_str()));
        assert_eq!(approver_turn.len(), 1);
        let mut texts = Vec::new();
        for (_, turn) in approver_turn {
            turn.send(()).unwrap();
        }
        texts.push(first.await.unwrap());
        for (_, turn) in other_turns {
            turn.send(()).unwrap();
        }
        for handle in rest {
            texts.push(handle.await.unwrap());
        }
        assert_eq!(
            texts
                .iter()
                .filter(|text| text.contains("Device approved"))
                .count(),
            1,
            "{texts:?}"
        );

        t.post_empty("/logout", Some(&format!("idp_session={other}")))
            .await;
        let poll = t.poll_device(&device_code).await;
        assert_eq!(poll.status, StatusCode::OK, "{}", poll.body);
        assert!(poll.json()["access_token"].is_string());
    }

    #[tokio::test]
    async fn tells_a_device_polling_between_its_approval_and_the_approvals_session_binding_to_keep_waiting()
     {
        let t = Harness::new().await;
        let (username, _) = account(&t, "device-gap").await;
        let (device_code, user_code) = t.device_codes("read").await;
        let idp_session = t
            .sign_in(&username, "/")
            .await
            .cookie("idp_session")
            .unwrap();
        let gap_poll: Arc<Mutex<Option<Value>>> = Arc::default();
        {
            let (t2, gap_poll, device_code) = (t.clone(), gap_poll.clone(), device_code.clone());
            t.app.seams.set(hook(move |point| {
                let (t, gap_poll, device_code) =
                    (t2.clone(), gap_poll.clone(), device_code.clone());
                async move {
                    if point == Point::ApprovedDevice {
                        let poll = t.poll_device(&device_code).await.json();
                        *gap_poll.lock().unwrap() = Some(poll);
                    }
                }
            }));
        }

        let approve = t
            .post(
                "/device",
                Some(&format!("idp_session={idp_session}")),
                &[("user_code", &user_code), ("decision", "approve")],
            )
            .await;
        assert!(approve.body.contains("Device approved"), "{}", approve.body);

        let poll = gap_poll.lock().unwrap().take().unwrap();
        let object = poll.as_object().unwrap();
        assert_eq!(object.len(), 2, "{poll}");
        assert_eq!(poll["error"], "authorization_pending");
        assert!(poll["error_description"].is_string());
        let bound = t
            .app
            .context
            .devices
            .get_by_device_code(&device_code)
            .await
            .unwrap()
            .unwrap();
        assert!(bound.authorized);
        assert_eq!(bound.user.unwrap().username, username);
    }

    #[tokio::test]
    async fn leaves_no_live_session_from_a_code_claimed_while_the_reset_runs() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "claim").await;
        let pending = t.authorize_through_login_form(&username, "approve").await;

        let exchange = {
            let t = t.clone();
            async move { t.follow_callback(&pending).await }
        };
        let (response, access_token) =
            exchange_mid_reset(&t, Point::RevokingCodes, exchange, &email).await;

        let session = response.cookie("oauth2_session").expect("a session cookie");
        assert!(!t.reports_signed_in(&session).await);
        assert!(!t.is_active(&access_token).await);
    }

    #[tokio::test]
    async fn leaves_no_live_token_from_a_device_approval_claimed_while_the_reset_runs() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "device-claim").await;
        let device_code = t.approved_device_code(&username).await;

        let exchange = {
            let t = t.clone();
            async move { t.poll_device(&device_code).await }
        };
        let (response, access_token) =
            exchange_mid_reset(&t, Point::RevokingDevices, exchange, &email).await;

        assert_eq!(response.status, StatusCode::OK, "{}", response.body);
        assert!(!t.is_active(&access_token).await);
    }

    #[tokio::test]
    async fn leaves_no_live_token_from_a_refresh_the_reset_interrupts() {
        let t = Harness::new().await;
        let (username, email) = account(&t, "refresh").await;
        let session = t.app_session(&username).await;
        let refresh_token = session.refresh_token.clone();
        let ran = reset_once_at(&t, &email, move |point| {
            *point == Point::ReadRefreshToken(refresh_token.clone())
        });

        assert_eq!(
            t.refresh_status(&session.refresh_token).await,
            StatusCode::BAD_REQUEST
        );
        assert!(ran.load(Ordering::SeqCst));
    }
}
