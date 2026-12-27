//! `describe("Back-Channel Logout")` and `describe("deriveRedirectUri")`.
//! The body goes through the axum adapter, which reads at most one byte
//! past the limit and none of a body whose `Content-Length` declares more.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::SystemTime;

use bytes::Bytes;
use futures_util::StreamExt as _;
use http::StatusCode;
use http::header::{CACHE_CONTROL, LOCATION};
use serde_json::{Map, Value};
use udibo_oauth2::bff::{
    BackchannelLogout, BackchannelLogoutSubject, BffConfigError, EncryptedCookieSessionStore,
    LogoutTokenVerifier, MemorySessionStore, SessionData, SessionStore,
};
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle,
};
use udibo_oauth2::dpop::MemoryDpopReplayStore;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::services::async_trait;

use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, CLIENT_SECRET, ISSUER, REVOKE_URL, Req, SESSION, Setup,
    TOKEN_URL, cookie_value, fixture, header, jar, json, query_param, run,
};

const DEFAULT_LIMIT: usize = 64 * 1024;

enum Verdict {
    Subject(Option<&'static str>, Option<&'static str>),
    Refuse,
    Fail,
}

struct Verifier(Verdict, Mutex<Vec<String>>);

#[async_trait]
impl LogoutTokenVerifier for Verifier {
    async fn verify_logout_token(
        &self,
        logout_token: &str,
    ) -> Result<Option<BackchannelLogoutSubject>, ServiceError> {
        self.1
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(logout_token.to_owned());
        match self.0 {
            Verdict::Subject(sub, sid) => Ok(Some(BackchannelLogoutSubject {
                sub: sub.map(str::to_owned),
                sid: sid.map(Into::into),
            })),
            Verdict::Refuse => Ok(None),
            Verdict::Fail => {
                Err(OAuth2Error::new(ErrorCode::InvalidRequest, "bad signature").into())
            }
        }
    }
}

struct Backchannel {
    app: App,
    store: Arc<MemorySessionStore>,
    verifier: Arc<Verifier>,
}

fn backchannel_with(
    verdict: Verdict,
    configure: impl FnOnce(&mut BackchannelLogout),
) -> Backchannel {
    let fixture = fixture();
    let store = Arc::new(MemorySessionStore::new());
    let verifier = Arc::new(Verifier(verdict, Mutex::new(Vec::new())));
    let mut options = BackchannelLogout::default().with_verifier(Some(verifier.clone()));
    configure(&mut options);
    let bff = fixture
        .bff_with_store(store.clone())
        .default_return_to("/")
        .backchannel_logout(options)
        .build()
        .unwrap();
    Backchannel {
        app: App::new(bff),
        store,
        verifier,
    }
}

fn backchannel(verdict: Verdict) -> Backchannel {
    backchannel_with(verdict, |_| {})
}

fn seed(store: &MemorySessionStore, sub: &str, sid: Option<&str>) -> String {
    let mut data = SessionData::new(TokenBundle::new("at"), SystemTime::now());
    let mut user = Map::new();
    user.insert("sub".to_owned(), Value::from(sub));
    data.user = Some(user);
    data.sid = sid.map(Into::into);
    run(store.create(data)).unwrap()
}

fn live(store: &MemorySessionStore, value: &str) -> bool {
    run(store.read(value)).unwrap().is_some()
}

fn post(app: &App, body: &str) -> udibo_oauth2::Response {
    app.send(Req::post("/auth/backchannel").form(body))
}

#[test]
fn is_not_mounted_unless_backchannel_logout_is_configured() {
    let app = App::new(fixture().bff().build().unwrap());
    assert!(!app.bff.has_backchannel_logout());
    let response = app.send(Req::post("/auth/backchannel"));
    assert_eq!(response.status(), StatusCode::NOT_FOUND);
}

#[test]
fn refuses_an_invalid_session_id_from_the_custom_verifier() {
    for sid in ["", udibo_oauth2::secret::SECRET_PLACEHOLDER] {
        let it = backchannel(Verdict::Subject(Some("user-1"), Some(sid)));
        let value = seed(&it.store, "user-1", None);
        let response = post(&it.app, "logout_token=tok");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(live(&it.store, &value));
    }
}

#[test]
fn destroys_all_of_a_subjects_sessions_for_a_sub_only_logout_token() {
    let it = backchannel(Verdict::Subject(Some("user-1"), None));
    let a = seed(&it.store, "user-1", None);
    let b = seed(&it.store, "user-1", None);
    let other = seed(&it.store, "user-2", None);

    let response = post(&it.app, "logout_token=tok");
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(&response, CACHE_CONTROL).as_deref(),
        Some("no-store")
    );
    assert!(!live(&it.store, &a));
    assert!(!live(&it.store, &b));
    assert!(live(&it.store, &other));
}

#[test]
fn destroys_only_the_matching_session_for_a_sid_logout_token() {
    let it = backchannel(Verdict::Subject(Some("user-1"), Some("S1")));
    let target = seed(&it.store, "user-1", Some("S1"));
    let kept = seed(&it.store, "user-1", Some("S2"));

    let response = post(&it.app, "logout_token=tok");
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!live(&it.store, &target));
    assert!(live(&it.store, &kept));
}

#[test]
fn rejects_a_missing_logout_token() {
    let it = backchannel(Verdict::Subject(Some("x"), None));
    assert_eq!(post(&it.app, "").status(), StatusCode::BAD_REQUEST);
}

#[test]
fn rejects_when_the_verifier_fails_or_refuses() {
    let failing = backchannel(Verdict::Fail);
    assert_eq!(
        post(&failing.app, "logout_token=tok").status(),
        StatusCode::BAD_REQUEST
    );
    let refusing = backchannel(Verdict::Refuse);
    assert_eq!(
        post(&refusing.app, "logout_token=tok").status(),
        StatusCode::BAD_REQUEST
    );
}

fn padded_logout(bytes: usize) -> String {
    let prefix = "logout_token=tok&pad=";
    format!("{prefix}{}", "a".repeat(bytes - prefix.len()))
}

fn assert_refused(response: &udibo_oauth2::Response) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(header(response, CACHE_CONTROL).as_deref(), Some("no-store"));
    let body = json(response);
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "request body is too large");
}

fn verified(it: &Backchannel) -> Vec<String> {
    it.verifier
        .1
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

#[test]
fn accepts_a_body_of_exactly_the_default_64_kib_limit() {
    let it = backchannel(Verdict::Subject(Some("user-1"), None));
    let response = post(&it.app, &padded_logout(DEFAULT_LIMIT));
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(verified(&it), vec!["tok"]);
}

#[test]
fn refuses_a_body_one_byte_over_the_limit_before_verifying_the_logout_token() {
    let it = backchannel(Verdict::Subject(Some("user-1"), None));
    assert_refused(&post(&it.app, &padded_logout(DEFAULT_LIMIT + 1)));
    assert!(verified(&it).is_empty());
}

#[test]
fn refuses_a_body_whose_content_length_declares_more_than_the_limit() {
    let it = backchannel(Verdict::Subject(Some("user-1"), None));
    let response = it.app.send(
        Req::post("/auth/backchannel")
            .form("logout_token=tok")
            .header("content-length", &(1024 * 1024).to_string()),
    );
    assert_refused(&response);
    assert!(verified(&it).is_empty());
}

#[test]
fn applies_a_configured_max_body_bytes() {
    let it = backchannel_with(Verdict::Subject(Some("user-1"), None), |options| {
        options.max_body_bytes = 512;
    });
    assert_eq!(post(&it.app, &padded_logout(512)).status(), StatusCode::OK);
    assert_refused(&post(&it.app, &padded_logout(513)));
    assert_eq!(verified(&it), vec!["tok"]);
}

#[test]
fn rejects_a_zero_max_body_bytes() {
    let fixture = fixture();
    let options =
        BackchannelLogout::new(Arc::new(Verifier(Verdict::Refuse, Mutex::new(Vec::new()))))
            .with_max_body_bytes(0);
    let error = fixture
        .bff()
        .backchannel_logout(options)
        .build()
        .unwrap_err();
    assert!(error.to_string().contains("max_body_bytes"), "{error}");
}

#[test]
fn refuses_backchannel_logout_with_a_stateless_store() {
    let fixture = fixture();
    let mut secret = vec![0u8; 32];
    udibo_oauth2::crypto::fill_random(&mut secret);
    let error = fixture
        .bff_with_store(Arc::new(
            EncryptedCookieSessionStore::builder(secret)
                .build()
                .unwrap(),
        ))
        .backchannel_logout(BackchannelLogout::new(Arc::new(Verifier(
            Verdict::Subject(Some("x"), None),
            Mutex::new(Vec::new()),
        ))))
        .build()
        .unwrap_err();
    assert!(
        matches!(error, BffConfigError::BackchannelNeedsStatefulStore),
        "{error:?}"
    );
}

#[test]
fn derives_redirect_uri_from_the_callback_path_at_authorize_and_matches_it_at_exchange() {
    let fixture = fixture();
    let client = Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, fixture.http.clone())
                .with_client_secret(CLIENT_SECRET)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL)
                        .with_revocation(REVOKE_URL),
                ),
        )
        .unwrap(),
    );
    let app = App::new(
        fixture
            .setup(Setup {
                client: Some(client),
                ..Setup::default()
            })
            .default_return_to("/")
            .derive_redirect_uri(true)
            .build()
            .unwrap(),
    );
    let login = app.get("http://localhost/auth/login");
    let authorize_url = header(&login, LOCATION).unwrap();
    assert_eq!(
        query_param(&authorize_url, "redirect_uri").as_deref(),
        Some("http://localhost/auth/callback")
    );
    let callback = fixture.authorize(&authorize_url);
    let response = app.send(Req::get(callback.strip_prefix(ISSUER).unwrap()).cookies(&jar(&login)));
    assert_eq!(response.status(), StatusCode::FOUND, "{response:?}");
    assert!(cookie_value(&response, SESSION).is_some());
}

/// A 1 MiB form body, counting the bytes the receiver pulls.
fn long_form(pulled: &Arc<AtomicUsize>) -> axum::body::Body {
    let pulled = pulled.clone();
    let mut first = true;
    let chunks = futures_util::stream::repeat_with(move || {
        let chunk = if std::mem::take(&mut first) {
            Bytes::from_static(b"logout_token=tok&pad=")
        } else {
            Bytes::from(vec![b'a'; 1024])
        };
        pulled.fetch_add(chunk.len(), Ordering::SeqCst);
        Ok::<_, std::convert::Infallible>(chunk)
    })
    .take(1024);
    axum::body::Body::from_stream(chunks)
}

fn backchannel_post(
    body: axum::body::Body,
    content_length: Option<usize>,
) -> http::Request<axum::body::Body> {
    let mut request = http::Request::post("http://localhost/auth/backchannel")
        .header("host", "localhost")
        .header("content-type", "application/x-www-form-urlencoded");
    if let Some(length) = content_length {
        request = request.header("content-length", length.to_string());
    }
    request.body(body).unwrap()
}

#[test]
fn stops_reading_a_long_body_one_chunk_past_the_limit() {
    let it = backchannel_with(Verdict::Subject(Some("user-1"), None), |options| {
        options.max_body_bytes = 4096;
    });
    let pulled = Arc::new(AtomicUsize::new(0));
    let response = run(it
        .app
        .handle_body(backchannel_post(long_form(&pulled), None)));
    assert_refused(&response);
    assert!(verified(&it).is_empty());
    assert!(pulled.load(Ordering::SeqCst) <= 4096 + 1024, "{pulled:?}");
}

#[test]
fn reads_none_of_a_body_whose_content_length_declares_more_than_the_limit() {
    let it = backchannel_with(Verdict::Subject(Some("user-1"), None), |options| {
        options.max_body_bytes = 4096;
    });
    let pulled = Arc::new(AtomicUsize::new(0));
    let response = run(it
        .app
        .handle_body(backchannel_post(long_form(&pulled), Some(1024 * 1024))));
    assert_refused(&response);
    assert_eq!(pulled.load(Ordering::SeqCst), 0);
}

fn client_verified() -> (App, Arc<MemorySessionStore>) {
    let fixture = fixture();
    let store = Arc::new(MemorySessionStore::new());
    let client = Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, crate::Embedded::over(fixture.server.clone()))
                .with_client_secret(CLIENT_SECRET)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(ISSUER)
                .with_id_token_keys(crate::test_id_token_keys())
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL),
                ),
        )
        .unwrap(),
    );
    let bff = fixture
        .setup(crate::Setup {
            client: Some(client),
            store: Some(store.clone()),
            ..crate::Setup::default()
        })
        .backchannel_logout(BackchannelLogout::default())
        .build()
        .unwrap();
    (App::new(bff), store)
}

fn logout_token(sub: &str) -> String {
    let now = crate::now_seconds();
    crate::sign_id_token(&serde_json::json!({
        "iss": ISSUER,
        "aud": CLIENT_ID,
        "sub": sub,
        "iat": now,
        "exp": now + 120,
        "jti": "logout-1",
        "events": { "http://schemas.openid.net/event/backchannel-logout": {} },
    }))
}

#[test]
fn verifies_with_the_clients_keys_when_no_verifier_is_supplied() {
    let (app, store) = client_verified();
    let session = seed(&store, "user-1", None);
    let other = seed(&store, "user-2", None);
    let response = post(&app, &format!("logout_token={}", logout_token("user-1")));
    assert_eq!(response.status(), StatusCode::OK);
    assert!(!live(&store, &session));
    assert!(live(&store, &other));
}

#[test]
fn the_default_verifier_refuses_a_logout_token_the_clients_keys_do_not_verify() {
    let (app, store) = client_verified();
    let session = seed(&store, "user-1", None);
    let token = logout_token("user-1");
    let (signed, _) = token.rsplit_once('.').unwrap();
    let response = post(&app, &format!("logout_token={signed}.AAAA"));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert!(live(&store, &session));
}

fn unsigned_logout_token(claims: &Value) -> String {
    let encode =
        |value: &Value| udibo_oauth2::crypto::base64url_encode(value.to_string().as_bytes());
    format!(
        "{}.{}.sig",
        encode(&serde_json::json!({ "alg": "RS256" })),
        encode(claims)
    )
}

#[test]
fn refuses_a_spent_jti_with_a_replay_store() {
    let it = backchannel_with(Verdict::Subject(Some("user-1"), None), |options| {
        *options = options
            .clone()
            .with_replay_store(Some(Arc::new(MemoryDpopReplayStore::new())));
    });
    let exp = crate::now_seconds() + 120;
    let token = unsigned_logout_token(&serde_json::json!({ "jti": "j-1", "exp": exp }));
    let first = seed(&it.store, "user-1", None);
    assert_eq!(
        post(&it.app, &format!("logout_token={token}")).status(),
        StatusCode::OK
    );
    assert!(!live(&it.store, &first));

    let second = seed(&it.store, "user-1", None);
    let response = post(&it.app, &format!("logout_token={token}"));
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = json(&response);
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(body["error_description"], "logout_token already used");
    assert!(live(&it.store, &second));

    let other = unsigned_logout_token(&serde_json::json!({ "jti": "j-2", "exp": exp }));
    assert_eq!(
        post(&it.app, &format!("logout_token={other}")).status(),
        StatusCode::OK
    );
    assert!(!live(&it.store, &second));
}

#[test]
fn refuses_a_token_without_jti_or_exp_with_a_replay_store() {
    let it = backchannel_with(Verdict::Subject(Some("user-1"), None), |options| {
        options.replay_store = Some(Arc::new(MemoryDpopReplayStore::new()));
    });
    let kept = seed(&it.store, "user-1", None);
    for claims in [
        serde_json::json!({ "exp": 4_000_000_000_u64 }),
        serde_json::json!({ "jti": "", "exp": 4_000_000_000_u64 }),
        serde_json::json!({ "jti": "j-1" }),
        serde_json::json!({ "jti": "j-1", "exp": "soon" }),
    ] {
        let token = unsigned_logout_token(&claims);
        let response = post(&it.app, &format!("logout_token={token}"));
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{claims}");
    }
    assert!(live(&it.store, &kept));
}

#[test]
fn accepts_a_replayed_token_without_a_replay_store() {
    let it = backchannel(Verdict::Subject(Some("user-1"), None));
    let token =
        unsigned_logout_token(&serde_json::json!({ "jti": "j-1", "exp": 4_000_000_000_u64 }));
    for _ in 0..2 {
        assert_eq!(
            post(&it.app, &format!("logout_token={token}")).status(),
            StatusCode::OK
        );
    }
}
