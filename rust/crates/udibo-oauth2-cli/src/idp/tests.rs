#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use serde_json::json;
use udibo_oauth2::models::SigningAlgorithm;

use super::*;

fn args(list: &[&str]) -> Vec<String> {
    list.iter().map(|arg| (*arg).to_owned()).collect()
}

#[test]
fn parses_every_flag_in_both_spellings() {
    let parsed = parse_args(&args(&[
        "--config",
        "idp.json",
        "--port=0",
        "--hostname",
        "localhost",
        "--issuer=https://idp.test",
        "--admin-token",
        "t",
        "--unsafe-remote-access",
    ]))
    .unwrap();
    assert_eq!(
        parsed,
        Args {
            config: Some("idp.json".to_owned()),
            port: Some(0),
            hostname: Some("localhost".to_owned()),
            issuer: Some("https://idp.test".to_owned()),
            admin_token: Some("t".to_owned()),
            allow_remote_access: true,
        }
    );
}

#[test]
fn refuses_unknown_flags_missing_values_and_bad_ports() {
    let refused = |list: &[&str]| parse_args(&args(list)).unwrap_err().0;
    assert_eq!(
        refused(&["--verbose"]),
        "unknown option \"--verbose\" (expected one of: --config, --port, --hostname, --issuer, \
         --admin-token, --unsafe-remote-access)"
    );
    assert!(
        refused(&["{\"kty\":\"EC\",\"d\":\"secret\"}"])
            .starts_with("unknown option \"(not shown)\"")
    );
    assert_eq!(refused(&["--config"]), "--config requires a value");
    assert_eq!(refused(&["--issuer="]), "--issuer requires a value");
    for port in ["70000", "-1", "x", "1.5"] {
        assert_eq!(
            refused(&["--port", port]),
            "--port must be an integer between 0 and 65535"
        );
    }
    assert!(refused(&["--unsafe-remote-access=yes"]).starts_with("unknown option"));
}

#[test]
fn takes_signing_keys_from_the_environment_then_the_config_then_generates() {
    let key = SigningKey::generate(SigningAlgorithm::Rs256).unwrap();
    let jwk = Value::Object(key.to_jwk().unwrap());
    let mut config = config::default_config();
    let (keys, source) = resolve_signing_keys(&config, Some(jwk.to_string())).unwrap();
    assert_eq!((keys[0].kid(), source), (key.kid(), SIGNING_KEY_VARIABLE));
    let (keys, _) = resolve_signing_keys(&config, Some(json!([jwk]).to_string())).unwrap();
    assert_eq!(keys.len(), 1);

    config.signing_key = Some(vec![key.to_jwk().unwrap()]);
    let (keys, source) = resolve_signing_keys(&config, None).unwrap();
    assert_eq!((keys[0].kid(), source), (key.kid(), "the config file"));

    config.signing_key = None;
    config.signing_algorithms = Some(vec![SigningAlgorithm::Es256, SigningAlgorithm::Rs256]);
    let (keys, source) = resolve_signing_keys(&config, None).unwrap();
    let algorithms: Vec<SigningAlgorithm> = keys.iter().map(SigningKey::alg).collect();
    assert_eq!(
        algorithms,
        [SigningAlgorithm::Es256, SigningAlgorithm::Rs256]
    );
    assert_eq!(source, "");

    let error = resolve_signing_keys(&config, Some("{".to_owned()))
        .err()
        .unwrap();
    assert_eq!(error.0, "OIDC_SIGNING_KEY is not valid JSON");
}

#[test]
fn describes_each_seeded_user_and_client() {
    let mut config = config::default_config();
    config.clients[1].access_token_format = config::AccessTokenFormat::Jwt;
    config.clients[1].audience = Some("https://api.test".to_owned());
    let lines = describe_seed(&config);
    assert_eq!(
        lines[1],
        "  alice@example.com  password: password  sub: user-alice"
    );
    assert!(lines.contains(&"  dev-client  secret: dev-secret".to_owned()));
    assert!(lines.contains(&"  dev-public-client  public client".to_owned()));
    assert!(lines.contains(&"    access tokens: jwt, audience https://api.test".to_owned()));

    config.users.clear();
    config.clients.clear();
    assert_eq!(
        describe_seed(&config),
        ["Users:", "  (none)", "", "Clients:", "  (none)"]
    );
}

#[test]
fn lists_its_options_in_help() {
    for flag in VALUE_FLAGS.iter().chain(BOOLEAN_FLAGS) {
        assert!(help().contains(flag), "{flag}");
    }
}
