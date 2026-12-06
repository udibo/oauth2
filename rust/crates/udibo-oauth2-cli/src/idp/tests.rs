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
        "unknown option --verbose (expected one of: --config, --port, --hostname, --issuer, \
         --admin-token, --unsafe-remote-access)"
    );
    assert!(
        refused(&["{\"kty\":\"EC\",\"d\":\"secret\"}"]).starts_with("unknown option (not shown)")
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
    assert_eq!(error.0, "IDP_SIGNING_KEY is not valid JSON");
}

#[test]
fn describes_each_seeded_user_and_client() {
    let mut config = config::default_config();
    config.clients[1].access_token_format = config::AccessTokenFormat::Jwt;
    config.clients[1].audience = Some("https://api.test".to_owned());
    let lines = describe_seed(&config, true);
    assert_eq!(
        lines[1],
        "  alice@example.com  password: password  sub: user-alice"
    );
    assert!(lines.contains(&"  dev-client  secret: dev-secret".to_owned()));
    let hidden = describe_seed(&config, false);
    assert_eq!(
        hidden[1],
        "  alice@example.com  password: (in the config file, not printed)  sub: user-alice"
    );
    assert!(hidden.contains(&"  dev-client  secret: (in the config file, not printed)".to_owned()));
    assert!(hidden.contains(&"  dev-public-client  public client".to_owned()));
    assert!(lines.contains(&"  dev-public-client  public client".to_owned()));
    assert!(lines.contains(&"    access tokens: jwt, audience https://api.test".to_owned()));

    config.users.clear();
    config.clients.clear();
    assert_eq!(
        describe_seed(&config, true),
        ["Users:", "  (none)", "", "Clients:", "  (none)"]
    );
}

#[test]
fn lists_its_options_in_help() {
    for flag in VALUE_FLAGS.iter().chain(BOOLEAN_FLAGS) {
        assert!(help().contains(flag), "{flag}");
    }
}

#[test]
fn refuses_an_option_where_a_value_belongs() {
    let error = parse_args(&args(&["--admin-token", "--unsafe-remote-access"]))
        .unwrap_err()
        .0;
    assert_eq!(
        error,
        "--admin-token requires a value, got the option --unsafe-remote-access"
    );
    let parsed = parse_args(&args(&["--admin-token=--looks-like-a-flag"])).unwrap();
    assert_eq!(parsed.admin_token.as_deref(), Some("--looks-like-a-flag"));
    assert!(
        parse_args(&args(&["--admin-tokn=SECRET"]))
            .unwrap_err()
            .0
            .starts_with("unknown option (not shown)")
    );
}

#[test]
fn takes_the_admin_token_from_the_flag_then_the_variable() {
    let flag = Some("from-the-flag-0123".to_owned());
    let variable = Some("from-the-variable-0123".to_owned());
    assert_eq!(
        admin_token_from(flag.clone(), variable.clone()),
        (flag, Some("--admin-token"))
    );
    assert_eq!(
        admin_token_from(None, variable.clone()),
        (variable, Some(ADMIN_TOKEN_VARIABLE))
    );
    assert_eq!(admin_token_from(None, None), (None, None));
}

async fn listening(
    admin_token: Option<&str>,
) -> (Listening, config::DevIdpConfig, Vec<SigningKey>) {
    let config = config::DevIdpConfig {
        port: 0,
        ..config::default_config()
    };
    let keys = vec![SigningKey::generate(SigningAlgorithm::Es256).unwrap()];
    let listening = server::start(StartOptions {
        config: config.clone(),
        signing_keys: keys.clone(),
        admin_token: admin_token.map(str::to_owned),
        allow_remote_access: false,
    })
    .await
    .unwrap();
    (listening, config, keys)
}

#[tokio::test]
async fn prints_only_a_generated_admin_token_and_no_key_material() {
    let (generated, config, keys) = listening(None).await;
    let text = banner(&generated, &config, &keys, "", None, true);
    assert!(text.contains(&format!("Admin token: {}", generated.admin_token())));
    assert!(text.contains("Set IDP_ADMIN_TOKEN to choose it yourself."));
    let private = keys[0].to_jwk().unwrap();
    let d = private.get("d").and_then(Value::as_str).unwrap();
    assert!(!text.contains(d));

    let token = "chosen-admin-token-0123";
    let (chosen, config, keys) = listening(Some(token)).await;
    let text = banner(
        &chosen,
        &config,
        &keys,
        "",
        Some(ADMIN_TOKEN_VARIABLE),
        true,
    );
    assert!(text.contains("Admin token: from IDP_ADMIN_TOKEN (not printed)"));
    assert!(!text.contains(token));
}

#[tokio::test]
async fn stops_draining_at_the_deadline_or_on_a_second_signal() {
    for (deadline, force_after) in [
        (std::time::Duration::from_millis(200), None),
        (
            std::time::Duration::from_secs(60),
            Some(std::time::Duration::from_millis(200)),
        ),
    ] {
        let (listening, _, _) = listening(None).await;
        let address = listening.address;
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let served = tokio::spawn(listening.serve(
            async move {
                let _ = stopped.await;
            },
            deadline,
            move || async move {
                match force_after {
                    Some(after) => tokio::time::sleep(after).await,
                    None => std::future::pending().await,
                }
            },
        ));
        let mut stalled = std::net::TcpStream::connect(address).unwrap();
        std::io::Write::write_all(&mut stalled, b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let began = std::time::Instant::now();
        stop.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), served)
            .await
            .expect("serve returned")
            .unwrap()
            .unwrap();
        assert!(began.elapsed() < std::time::Duration::from_secs(5));
        drop(stalled);
    }
}
