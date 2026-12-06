#![allow(clippy::unwrap_used, clippy::panic, reason = "tests fail by panicking")]

use serde_json::json;

use super::*;

fn parse(value: Value) -> DevIdpConfig {
    parse_config(&value).unwrap()
}

#[track_caller]
fn refused(value: Value, message: &str) {
    match parse_config(&value) {
        Ok(_) => panic!("{value} was accepted; expected: {message}"),
        Err(error) => assert!(error.contains(message), "{error:?} lacks {message:?}"),
    }
}

#[test]
fn fills_every_default_so_the_server_has_nothing_left_to_resolve() {
    let config = parse(json!({}));
    assert_eq!(config.port, 9000);
    assert_eq!(config.hostname, "127.0.0.1");
    assert_eq!(config.consent, ConsentMode::Auto);
    assert!(config.require_pkce);
    assert!(config.grants.authorization_code);
    assert!(!config.grants.password);
    assert_eq!(config.users, default_config().users);
}

#[test]
fn defaults_a_users_id_to_its_username_and_its_claims_to_none() {
    let config = parse(json!({
        "users": [{ "username": "dev@example.com", "password": "pw" }],
        "clients": [],
    }));
    assert_eq!(config.users[0].id, "dev@example.com");
    assert!(config.users[0].claims.is_empty());
}

#[test]
fn keeps_declared_users_clients_and_scopes() {
    let config = parse(json!({
        "issuer": "https://idp.test",
        "port": 4444,
        "consent": "prompt",
        "scopesSupported": ["openid", "orders:read"],
        "users": [{ "username": "dev", "password": "pw", "claims": { "name": "Dev" } }],
        "clients": [{
            "id": "web",
            "secret": "s3cret",
            "redirectUris": ["https://rp.test/cb"],
            "grants": ["authorization_code"],
        }],
    }));
    assert_eq!(config.issuer.as_deref(), Some("https://idp.test"));
    assert_eq!(config.port, 4444);
    assert_eq!(config.consent, ConsentMode::Prompt);
    assert_eq!(config.scopes_supported, ["openid", "orders:read"]);
    assert_eq!(
        Value::Object(config.users[0].claims.clone()),
        json!({ "name": "Dev" })
    );
    assert_eq!(config.clients[0].secret.as_deref(), Some("s3cret"));
}

#[test]
fn rejects_an_unknown_field_instead_of_ignoring_the_typo() {
    refused(json!({ "user": [] }), "config.user is not a known option");
}

#[test]
fn names_the_path_of_a_missing_or_mistyped_field() {
    refused(
        json!({ "users": [{ "username": "dev" }], "clients": [] }),
        "users[0].password must be a non-empty string",
    );
    refused(
        json!({ "port": "9000" }),
        "config.port must be an integer >= 0",
    );
    refused(
        json!({ "consent": "maybe" }),
        "config.consent must be \"auto\" or \"prompt\"",
    );
    refused(
        json!({ "requirePKCE": "no" }),
        "config.requirePKCE must be true or false",
    );
}

#[test]
fn keeps_require_pkce_false_when_the_config_sets_it() {
    assert!(!parse(json!({ "requirePKCE": false })).require_pkce);
}

#[test]
fn names_the_path_of_a_grant_flag_or_collection_of_the_wrong_type() {
    refused(
        json!({ "grants": { "password": "yes" } }),
        "config.grants.password must be true or false",
    );
    refused(json!({ "grants": [] }), "config.grants must be an object");
    refused(json!({ "users": {} }), "config.users must be an array");
    refused(
        json!({ "accessTokenLifetime": 0 }),
        "config.accessTokenLifetime must be an integer >= 1",
    );
}

#[test]
fn requires_a_redirect_uri_for_an_authorization_code_client() {
    refused(
        json!({ "users": [], "clients": [{ "id": "web", "grants": ["authorization_code"] }] }),
        "clients[0].redirectUris must list at least one URI",
    );
}

#[test]
fn rejects_duplicate_user_and_client_ids() {
    refused(
        json!({
            "users": [
                { "username": "dev", "password": "pw" },
                { "username": "dev", "password": "pw" },
            ],
            "clients": [],
        }),
        "more than one user with id \"dev\"",
    );
    refused(
        json!({
            "users": [],
            "clients": [
                { "id": "web", "grants": ["client_credentials"] },
                { "id": "web", "grants": ["client_credentials"] },
            ],
        }),
        "more than one client with id \"web\"",
    );
}

#[test]
fn defaults_a_client_to_opaque_access_tokens_and_a_jwt_audience_to_its_id() {
    let config = parse(json!({
        "users": [],
        "clients": [
            { "id": "machine", "grants": ["client_credentials"], "accessTokenFormat": "jwt" },
            {
                "id": "api-client",
                "grants": ["client_credentials"],
                "accessTokenFormat": "jwt",
                "audience": "https://api.example.com",
            },
            { "id": "plain", "grants": ["client_credentials"] },
        ],
    }));
    assert_eq!(config.clients[0].jwt_audience(), Some("machine"));
    assert_eq!(
        config.clients[1].jwt_audience(),
        Some("https://api.example.com")
    );
    assert_eq!(
        config.clients[2].access_token_format,
        AccessTokenFormat::Opaque
    );
    assert_eq!(config.clients[2].jwt_audience(), None);
}

#[test]
fn refuses_an_empty_or_misplaced_audience() {
    for audience in [json!(""), json!(["https://api.example.com"]), json!(7)] {
        refused(
            json!({
                "users": [],
                "clients": [{
                    "id": "m",
                    "grants": ["client_credentials"],
                    "accessTokenFormat": "jwt",
                    "audience": audience,
                }],
            }),
            "clients[0].audience must be a non-empty string",
        );
    }
    refused(
        json!({
            "users": [],
            "clients": [{
                "id": "m",
                "grants": ["client_credentials"],
                "audience": "https://api.example.com",
            }],
        }),
        "clients[0].audience",
    );
}

#[test]
fn refuses_an_unknown_repeated_or_empty_signing_algorithm_list() {
    refused(
        json!({ "signingAlgorithms": ["ES256", "HS256"] }),
        "config.signingAlgorithms[1] must be one of ES256, RS256",
    );
    refused(
        json!({ "signingAlgorithms": ["ES256", "ES256"] }),
        "config.signingAlgorithms must not repeat an algorithm",
    );
    refused(
        json!({ "signingAlgorithms": [] }),
        "config.signingAlgorithms must be a non-empty array",
    );
    refused(
        json!({ "signingKey": [] }),
        "config.signingKey must list at least one key",
    );
}

#[test]
fn requires_a_private_jwk_when_a_signing_key_is_pinned() {
    refused(
        json!({ "signingKey": { "kty": "EC", "crv": "P-256", "x": "a", "y": "b" } }),
        "config.signingKey.d must be a non-empty string",
    );
}

#[test]
fn refuses_a_cors_origin_that_is_not_a_bare_http_origin() {
    for entry in [
        "*",
        "null",
        "localhost:3000",
        "http://localhost:3000/",
        "http://localhost:3000/app",
        "http://*.example.com",
        "http://LOCALHOST:3000",
        "http://localhost:80",
        "com.example.app://callback",
        "file:///tmp/app.html",
    ] {
        refused(
            json!({ "corsOrigins": ["http://ok.test", entry] }),
            "config.corsOrigins[1] must be an http(s) origin with no path",
        );
    }
    refused(
        json!({ "corsOrigins": "http://localhost:3000" }),
        "config.corsOrigins must be an array of strings",
    );
}

#[test]
fn derives_the_allowed_origins_from_redirect_uris_post_logout_uris_and_cors_origins() {
    let config = parse(json!({
        "users": [],
        "clients": [
            {
                "id": "spa",
                "redirectUris": [
                    "http://localhost:3000/callback",
                    "http://localhost:3000/silent",
                    "https://app.test/cb?x=1",
                ],
                "postLogoutRedirectUris": ["http://localhost:3001/signed-out"],
                "grants": ["authorization_code"],
            },
            {
                "id": "native",
                "redirectUris": ["com.example.app:/callback"],
                "grants": ["authorization_code"],
            },
        ],
        "corsOrigins": ["http://localhost:4200"],
    }));
    let origins: Vec<String> = cors_origins_of(&config).into_iter().collect();
    assert_eq!(
        origins,
        [
            "http://localhost:3000",
            "http://localhost:3001",
            "http://localhost:4200",
            "https://app.test",
        ]
    );
}

#[test]
fn ignores_a_cors_origin_that_is_not_an_origin_when_a_caller_skips_the_parser() {
    let mut config = default_config();
    config.clients.clear();
    config.cors_origins = ["*", "null", "http://localhost:3000/app", "http://*.a.test"]
        .map(str::to_owned)
        .to_vec();
    assert!(cors_origins_of(&config).is_empty());
}

#[test]
fn reads_names_and_reports_a_config_file_by_its_path() {
    let directory = std::env::temp_dir().join(format!("idp-config-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let good = directory.join("good.json");
    std::fs::write(&good, r#"{ "port": 4444 }"#).unwrap();
    assert_eq!(load_config(good.to_str().unwrap()).unwrap().port, 4444);

    let malformed = directory.join("malformed.json");
    std::fs::write(&malformed, "{").unwrap();
    let path = malformed.to_str().unwrap();
    assert!(
        load_config(path)
            .unwrap_err()
            .starts_with(&format!("{path} is not valid JSON"))
    );

    let invalid = directory.join("invalid.json");
    std::fs::write(&invalid, r#"{ "port": "x" }"#).unwrap();
    let path = invalid.to_str().unwrap();
    assert_eq!(
        load_config(path).unwrap_err(),
        format!("{path}: config.port must be an integer >= 0")
    );

    let missing = directory.join("missing.json");
    let path = missing.to_str().unwrap();
    assert!(
        load_config(path)
            .unwrap_err()
            .starts_with(&format!("cannot read config {path}"))
    );
    std::fs::remove_dir_all(&directory).unwrap();
}
