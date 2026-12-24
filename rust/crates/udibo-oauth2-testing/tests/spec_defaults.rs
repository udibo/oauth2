//! The crates match `spec/defaults.yaml`, the default values every
//! implementation shares.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use futures_executor::block_on;
use http::header::CACHE_CONTROL;
use udibo_oauth2::authorization::signing_keys::{
    DEFAULT_MAX_ACCESS_TOKEN_BYTES, DEFAULT_MAX_ID_TOKEN_BYTES, SigningKey,
    StaticSigningKeyProvider,
};
use udibo_oauth2::authorization::{AuthorizationServer, DEFAULT_MAX_BODY_BYTES};
use udibo_oauth2::models::{Client, SigningAlgorithm, User};
use udibo_oauth2::resource::{
    DEFAULT_CLOCK_SKEW, DEFAULT_JWKS_TIMEOUT, DEFAULT_JWT_CLOCK_SKEW,
    DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES, DEFAULT_MAX_KEY_SET_BYTES,
    DEFAULT_MAX_TOKEN_BODY_BYTES, DEFAULT_REALM,
};
use udibo_oauth2::services::{
    DEFAULT_ACCESS_TOKEN_LIFETIME, DEFAULT_AUTHORIZATION_CODE_LIFETIME,
    DEFAULT_REFRESH_TOKEN_LIFETIME, StaticResolver,
};
use udibo_oauth2::{OAuth2Types, Request};
use udibo_oauth2_testing::{DEFAULT_DEVICE_INTERVAL, DEFAULT_DEVICE_LIFETIME, MemoryContext};

const ISSUER: &str = "https://auth.example.com";

/// Each default of `spec/defaults.yaml` by name, its value as written. The
/// file is flat YAML written by hand, so a line reader is enough.
fn spec_defaults() -> BTreeMap<String, String> {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/defaults.yaml");
    let text = std::fs::read_to_string(path).unwrap();
    let mut defaults = BTreeMap::new();
    let mut name = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("  - name: ") {
            name = Some(value.trim().to_owned());
        } else if let Some(value) = line.strip_prefix("    value: ") {
            defaults.insert(name.take().unwrap(), value.trim().to_owned());
        }
    }
    defaults
}

fn seconds(duration: Duration) -> String {
    assert_eq!(duration.subsec_nanos(), 0);
    duration.as_secs().to_string()
}

#[derive(Clone, Debug)]
struct TestClient;

impl Client for TestClient {
    fn id(&self) -> &str {
        "app"
    }
}

#[derive(Clone, Debug)]
struct TestUser;

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed("user-1")
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

fn get(path: &str) -> Request {
    http::Request::builder()
        .uri(format!("{ISSUER}{path}"))
        .body(Bytes::new())
        .unwrap()
}

/// The defaults these crates hold, by their name in the spec.
fn rust_defaults() -> BTreeMap<String, String> {
    let keys = Arc::new(
        StaticSigningKeyProvider::new([SigningKey::generate(SigningAlgorithm::Es256).unwrap()])
            .unwrap(),
    );
    let server = AuthorizationServer::<App, _>::builder(StaticResolver::new(MemoryContext::new(
        Some(ISSUER),
    )))
    .signing_keys(keys)
    .build()
    .unwrap();
    let cache_control = |response: udibo_oauth2::Response| {
        response.headers()[CACHE_CONTROL]
            .to_str()
            .unwrap()
            .to_owned()
    };
    let metadata = cache_control(block_on(
        server.handle_metadata_request(&get("/.well-known/oauth-authorization-server")),
    ));
    let oidc_metadata = cache_control(block_on(
        server.handle_oidc_metadata_request(&get("/.well-known/openid-configuration")),
    ));
    assert_eq!(metadata, oidc_metadata);
    let jwks = cache_control(block_on(server.handle_jwks_request(&get("/jwks"))));

    [
        (
            "authorization_code_lifetime",
            seconds(DEFAULT_AUTHORIZATION_CODE_LIFETIME),
        ),
        (
            "access_token_lifetime",
            seconds(DEFAULT_ACCESS_TOKEN_LIFETIME),
        ),
        (
            "refresh_token_lifetime",
            seconds(DEFAULT_REFRESH_TOKEN_LIFETIME),
        ),
        ("device_code_lifetime", seconds(DEFAULT_DEVICE_LIFETIME)),
        ("device_code_interval", seconds(DEFAULT_DEVICE_INTERVAL)),
        ("max_request_body_bytes", DEFAULT_MAX_BODY_BYTES.to_string()),
        (
            "max_token_body_bytes",
            DEFAULT_MAX_TOKEN_BODY_BYTES.to_string(),
        ),
        (
            "max_response_bytes",
            DEFAULT_MAX_INTROSPECTION_RESPONSE_BYTES.to_string(),
        ),
        ("max_key_set_bytes", DEFAULT_MAX_KEY_SET_BYTES.to_string()),
        ("max_id_token_bytes", DEFAULT_MAX_ID_TOKEN_BYTES.to_string()),
        (
            "max_access_token_bytes",
            DEFAULT_MAX_ACCESS_TOKEN_BYTES.to_string(),
        ),
        ("resource_server_clock_skew", seconds(DEFAULT_CLOCK_SKEW)),
        (
            "jwks_token_reader_clock_skew",
            seconds(DEFAULT_JWT_CLOCK_SKEW),
        ),
        ("jwks_fetch_timeout", seconds(DEFAULT_JWKS_TIMEOUT)),
        ("realm", DEFAULT_REALM.to_owned()),
        ("discovery_cache_control", metadata),
        ("jwks_cache_control", jwks),
    ]
    .into_iter()
    .map(|(name, value)| (name.to_owned(), value))
    .chain(identity_defaults())
    .collect()
}

/// The password defaults of `udibo-oauth2-identity`, when the feature
/// brings it in.
fn identity_defaults() -> Vec<(String, String)> {
    #[cfg(feature = "identity")]
    {
        use udibo_oauth2_identity::external::DEFAULT_ID_TOKEN_CLOCK_TOLERANCE;
        use udibo_oauth2_identity::password::{
            DEFAULT_PBKDF2_ITERATIONS, LEGACY_PBKDF2_ITERATIONS,
        };
        vec![
            (
                "id_token_clock_tolerance".to_owned(),
                DEFAULT_ID_TOKEN_CLOCK_TOLERANCE.as_secs().to_string(),
            ),
            (
                "pbkdf2_iterations".to_owned(),
                DEFAULT_PBKDF2_ITERATIONS.to_string(),
            ),
            (
                "pbkdf2_legacy_iterations".to_owned(),
                LEGACY_PBKDF2_ITERATIONS.to_string(),
            ),
        ]
    }
    #[cfg(not(feature = "identity"))]
    Vec::new()
}

#[test]
fn every_default_matches_the_spec() {
    let mut spec = spec_defaults();
    assert_eq!(
        spec.len(),
        21,
        "a default was added to or removed from the spec"
    );
    // Crate-private: `client/http/tests.rs` checks it.
    spec.remove("request_timeout");
    if cfg!(not(feature = "identity")) {
        spec.remove("pbkdf2_iterations");
        spec.remove("pbkdf2_legacy_iterations");
        spec.remove("id_token_clock_tolerance");
    }
    assert_eq!(rust_defaults(), spec);
}
