//! An actor the sign-in hook reports rides from the code to the access
//! token, and no refresh token is issued for it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::AUTHORIZATION;
use serde_json::Value;
use udibo_oauth2::Request;
use udibo_oauth2::authorization::signing_keys::{SigningKey, StaticSigningKeyProvider};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizeAuthentication, Consent,
    HandleConsent,
};
use udibo_oauth2::crypto::base64url_decode;
use udibo_oauth2::error::ServiceError;
use udibo_oauth2::models::{ActorClaim, SigningAlgorithm};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_testing::server::{
    DEFAULT_ISSUER, MemoryAuthorizationServer, MemoryServerContext,
};

#[path = "common/memory_server.rs"]
mod memory_server;

use memory_server::{
    App, Pkce, TestUser, authorize_url, exchange, json, location_param, pkce, post, send, web,
};

fn authorize_scope_url(pkce: &Pkce, scope: &str) -> String {
    format!(
        "{}&scope={}",
        authorize_url(pkce),
        url::form_urlencoded::byte_serialize(scope.as_bytes()).collect::<String>()
    )
}

fn payload(jwt: &str) -> Value {
    let part = jwt.split('.').nth(1).unwrap();
    serde_json::from_slice(&base64url_decode(part).unwrap()).unwrap()
}

struct ConsentingAs {
    actor: Option<ActorClaim>,
}

#[async_trait]
impl AuthenticateUser<App, MemoryServerContext<App>> for ConsentingAs {
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &MemoryServerContext<App>,
        authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, ServiceError> {
        assert!(authentication.actor.is_none());
        let mut authenticated = Authenticated::new(TestUser("alice"));
        authenticated.actor.clone_from(&self.actor);
        Ok(Authentication::Authenticated(authenticated))
    }
}

#[derive(Default)]
struct RecordingConsent(Mutex<Vec<Option<ActorClaim>>>);

#[async_trait]
impl HandleConsent<App, MemoryServerContext<App>> for RecordingConsent {
    async fn consent(
        &self,
        _request: &Request,
        _context: &MemoryServerContext<App>,
        _scope: Option<&Scope>,
        _user: &TestUser,
        authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Consent, ServiceError> {
        self.0.lock().unwrap().push(authentication.actor.cloned());
        Ok(Consent::Approved { scope: None })
    }
}

fn actor(sub: &str, client_id: &str, act: Option<ActorClaim>) -> ActorClaim {
    ActorClaim {
        sub: sub.to_owned(),
        client_id: client_id.to_owned(),
        act: act.map(Box::new),
    }
}

fn server() -> MemoryAuthorizationServer<App> {
    MemoryAuthorizationServer::<App>::builder()
        .user(TestUser("alice"), "pw")
        .client(web(), Some("web-secret"), None)
        .build()
        .unwrap()
}

fn oidc_server() -> MemoryAuthorizationServer<App> {
    MemoryAuthorizationServer::<App>::builder()
        .user(TestUser("alice"), "pw")
        .client(web(), Some("web-secret"), None)
        .scopes_supported(vec![
            "openid".to_owned(),
            "read".to_owned(),
            "write".to_owned(),
            "offline_access".to_owned(),
        ])
        .configure(|builder| {
            builder.signing_keys(Arc::new(
                StaticSigningKeyProvider::new([
                    SigningKey::generate(SigningAlgorithm::Es256).unwrap()
                ])
                .unwrap(),
            ))
        })
        .build()
        .unwrap()
}

fn code_for(
    oauth: &MemoryAuthorizationServer<App>,
    pkce: &Pkce,
    scope: &str,
    actor: ActorClaim,
) -> String {
    let redirect = block_on(oauth.authorize_with(
        &authorize_scope_url(pkce, scope),
        &ConsentingAs { actor: Some(actor) },
        None,
    ))
    .unwrap();
    location_param(&redirect, "code").expect("a code")
}

#[test]
fn names_the_actor_in_the_access_token_and_issues_no_refresh_token() {
    let oauth = server();
    let support = actor(
        "support-7",
        "support-console",
        Some(actor("agent", "agent-app", None)),
    );
    let pkce = pkce();
    let redirect = block_on(oauth.authorize_with(
        &authorize_url(&pkce),
        &ConsentingAs {
            actor: Some(support.clone()),
        },
        None,
    ))
    .unwrap();
    let code = location_param(&redirect, "code").expect("a code");
    let tokens = exchange(&oauth, &code, &pkce);
    assert_eq!(tokens.status(), StatusCode::OK);
    let tokens = json(&tokens);
    assert!(tokens.get("refresh_token").is_none(), "{tokens}");
    let introspection = json(&send(
        &oauth,
        post(
            "/introspect",
            ("web", "web-secret"),
            &format!("token={}", tokens["access_token"].as_str().unwrap()),
        ),
    ));
    assert_eq!(introspection["active"], true);
    assert_eq!(introspection["sub"], "alice");
    assert_eq!(
        introspection["act"],
        serde_json::to_value(&support).unwrap()
    );
}

#[test]
fn refuses_a_malformed_actor_before_issuing_a_code() {
    let oauth = server();
    let deep = (0..8).fold(actor("a", "c", None), |inner, _| {
        actor("a", "c", Some(inner))
    });
    for malformed in [
        actor("", "support-console", None),
        actor("support-7", "", None),
        actor("support-7", "support-console", Some(actor("x", "", None))),
        deep,
    ] {
        let pkce = pkce();
        let redirect = block_on(oauth.authorize_with(
            &authorize_url(&pkce),
            &ConsentingAs {
                actor: Some(malformed),
            },
            None,
        ))
        .unwrap();
        assert_eq!(redirect.status(), StatusCode::FOUND);
        assert_eq!(
            location_param(&redirect, "error").as_deref(),
            Some("server_error")
        );
        assert_eq!(location_param(&redirect, "code"), None);
    }
}

#[test]
fn names_the_actor_in_the_id_token_and_at_userinfo() {
    let oauth = oidc_server();
    let support = actor(
        "support-7",
        "support-console",
        Some(actor("agent", "agent-app", None)),
    );
    let pkce = pkce();
    let code = code_for(&oauth, &pkce, "openid read", support.clone());
    let tokens = json(&exchange(&oauth, &code, &pkce));
    let expected = serde_json::to_value(&support).unwrap();
    let id_token = payload(tokens["id_token"].as_str().unwrap());
    assert_eq!(id_token["sub"], "alice");
    assert_eq!(id_token["act"], expected);
    let userinfo = send(
        &oauth,
        http::Request::get(format!("{DEFAULT_ISSUER}/userinfo"))
            .header(
                AUTHORIZATION,
                format!("Bearer {}", tokens["access_token"].as_str().unwrap()),
            )
            .body(Bytes::new())
            .unwrap(),
    );
    assert_eq!(userinfo.status(), StatusCode::OK);
    let userinfo = json(&userinfo);
    assert_eq!(userinfo["sub"], "alice");
    assert_eq!(userinfo["act"], expected);
}

#[test]
fn drops_offline_access_from_a_code_with_an_actor() {
    let oauth = oidc_server();
    let pkce = pkce();
    let code = code_for(
        &oauth,
        &pkce,
        "read offline_access",
        actor("support-7", "support-console", None),
    );
    let tokens = json(&exchange(&oauth, &code, &pkce));
    assert_eq!(tokens["scope"], "read", "{tokens}");
    assert!(tokens.get("refresh_token").is_none(), "{tokens}");
}

#[test]
fn tells_the_consent_hook_about_the_actor() {
    let oauth = oidc_server();
    let consent = RecordingConsent::default();
    let support = actor("support-7", "support-console", None);
    for acting in [Some(support.clone()), None] {
        let pkce = pkce();
        let redirect = block_on(oauth.authorize_with(
            &authorize_scope_url(&pkce, "read write"),
            &ConsentingAs { actor: acting },
            Some(&consent),
        ))
        .unwrap();
        assert!(location_param(&redirect, "code").is_some());
    }
    assert_eq!(*consent.0.lock().unwrap(), vec![Some(support), None]);
}

#[test]
fn refuses_a_malformed_actor_before_the_consent_hook_runs() {
    let oauth = oidc_server();
    let consent = RecordingConsent::default();
    let pkce = pkce();
    let redirect = block_on(oauth.authorize_with(
        &authorize_scope_url(&pkce, "read write"),
        &ConsentingAs {
            actor: Some(actor("support-7", "", None)),
        },
        Some(&consent),
    ))
    .unwrap();
    assert_eq!(
        location_param(&redirect, "error").as_deref(),
        Some("server_error")
    );
    assert!(consent.0.lock().unwrap().is_empty());
}
