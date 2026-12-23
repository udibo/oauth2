//! `describe("store configuration")`. The four cases about a missing store
//! or a bare storage where a factory goes are type errors in Rust.

use std::sync::Arc;

use http::StatusCode;
use http::header::LOCATION;
use serde_json::{Map, Value, json};
use udibo_oauth2::bff::{
    Bff, BffConfigError, CookieOptions, CsrfOptions, EncryptedCookieAuthRequestStorage,
    EncryptedCookieSessionStore, MemoryAuthRequestStorageFactory, MemorySessionStore, ResolveUser,
};
use udibo_oauth2::client::dpop::DpopKey;
use udibo_oauth2::client::{
    AuthorizationServerEndpoints, DirectClient, DirectClientOptions, TokenBundle, UserInfoClaims,
};
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::services::async_trait;

use crate::{
    AUTHORIZE_URL, App, CLIENT_ID, CLIENT_SECRET, Fixture, ISSUER, REDIRECT_URI, Req, SESSION,
    TOKEN_URL, cookie_value, fixture, header, insecure_cookie, jar, json, thread_spawn,
};

const SHARED_SECRET: &str = "a-secret-every-instance-shares-32-bytes!";

struct UserId;

#[async_trait]
impl ResolveUser for UserId {
    async fn resolve_user(
        &self,
        _tokens: &TokenBundle,
        _claims: Option<UserInfoClaims>,
    ) -> Result<Option<UserInfoClaims>, ServiceError> {
        let mut user = Map::new();
        user.insert("id".to_owned(), Value::from("user-1"));
        Ok(Some(user))
    }
}

/// One instance as a separate process would build it: its own client and
/// stores, sharing only configuration with its peers.
fn instance(fixture: &Fixture) -> App {
    let client = Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, fixture.http.clone())
                .with_client_secret(CLIENT_SECRET)
                .with_redirect_uri(REDIRECT_URI)
                .with_allow_insecure_endpoints(true)
                .with_expected_issuer(crate::ISSUER)
                .with_endpoints(
                    AuthorizationServerEndpoints::new()
                        .with_jwks(crate::JWKS_URL)
                        .with_authorization(AUTHORIZE_URL)
                        .with_token(TOKEN_URL),
                ),
        )
        .unwrap(),
    );
    let cookie = CookieOptions {
        secure: Some(false),
        ..CookieOptions::default()
    };
    let storage = EncryptedCookieAuthRequestStorage::builder(SHARED_SECRET)
        .cookie(cookie)
        .build()
        .unwrap();
    let bff = Bff::builder(
        client,
        Arc::new(
            EncryptedCookieSessionStore::builder(SHARED_SECRET)
                .build()
                .unwrap(),
        ),
        Arc::new(storage),
    )
    .spawn(thread_spawn())
    .default_return_to("/home")
    .cookie(insecure_cookie())
    .csrf(CsrfOptions::disabled())
    .resolve_user(Arc::new(UserId))
    .build()
    .unwrap();
    App::new(bff)
}

#[test]
fn completes_a_sign_in_started_on_one_instance_on_another_that_shares_the_configured_stores() {
    let fixture = fixture();
    let first = instance(&fixture);
    let second = instance(&fixture);
    let third = instance(&fixture);

    let login = first.get("/auth/login?return_to=/dashboard");
    assert_eq!(login.status(), StatusCode::FOUND);
    let callback = fixture.authorize(&header(&login, LOCATION).unwrap());

    let callback =
        second.send(Req::get(callback.strip_prefix(ISSUER).unwrap()).cookies(&jar(&login)));
    assert_eq!(callback.status(), StatusCode::FOUND, "{callback:?}");
    assert_eq!(header(&callback, LOCATION).as_deref(), Some("/dashboard"));
    let session = cookie_value(&callback, SESSION).expect("the callback opened no session");

    let probe = third.send(Req::get("/auth/session").cookie(&format!("{SESSION}={session}")));
    let body = json(&probe);
    assert_eq!(body["isAuthenticated"], true);
    assert_eq!(body["user"], json!({ "id": "user-1" }));
}

#[test]
fn refuses_a_client_built_with_the_dpop_option() {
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
                        .with_token(TOKEN_URL),
                )
                .with_dpop(Some(DpopKey::generate().unwrap())),
        )
        .unwrap(),
    );
    let error = Bff::builder(
        client,
        Arc::new(MemorySessionStore::new()),
        Arc::new(MemoryAuthRequestStorageFactory::new()),
    )
    .spawn(thread_spawn())
    .build()
    .unwrap_err();
    assert!(matches!(error, BffConfigError::DpopClient), "{error:?}");
    assert!(
        error.to_string().contains("needs a client without DPoP"),
        "{error}"
    );
}

#[test]
fn refuses_a_client_that_cannot_verify_id_tokens() {
    let fixture = fixture();
    let client = Arc::new(
        DirectClient::new(
            DirectClientOptions::new(CLIENT_ID, fixture.http.clone())
                .with_client_secret(CLIENT_SECRET)
                .with_allow_insecure_endpoints(true)
                .with_endpoints(AuthorizationServerEndpoints::new().with_token(TOKEN_URL)),
        )
        .unwrap(),
    );
    let error = Bff::builder(
        client,
        Arc::new(MemorySessionStore::new()),
        Arc::new(MemoryAuthRequestStorageFactory::new()),
    )
    .spawn(thread_spawn())
    .build()
    .unwrap_err();
    assert_eq!(error, BffConfigError::UnverifiedIdTokens);
    assert!(error.to_string().contains("must be verified"));
}
