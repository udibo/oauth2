//! The `idp dev` command: runs the development identity provider from a
//! config file (or the built-in demo config) and prints what it seeded.

mod claims;
mod config;
mod pages;
mod server;

use serde_json::{Map, Value};
use udibo_oauth2::authorization::signing_keys::SigningKey;

use crate::arguments::shown_argument;
use crate::cli::{CommandError, Output};
use config::{ConsentMode, DevIdpConfig};
use server::{ADMIN_TOKEN_HEADER, Listening, MIN_ADMIN_TOKEN_LENGTH, StartOptions, message_of};

const SIGNING_KEY_VARIABLE: &str = "IDP_SIGNING_KEY";
const ADMIN_TOKEN_VARIABLE: &str = "IDP_ADMIN_TOKEN";
/// How long a stopping server waits for in-flight requests.
const DRAIN_DEADLINE: std::time::Duration = std::time::Duration::from_secs(5);
const VALUE_FLAGS: &[&str] = &[
    "--config",
    "--port",
    "--hostname",
    "--issuer",
    "--admin-token",
];
const BOOLEAN_FLAGS: &[&str] = &["--unsafe-remote-access"];

/// `idp dev --help`.
pub(crate) fn help() -> String {
    format!(
        "Usage: udibo-oauth2 idp dev [--config <file>] [--port <number>]
                            [--hostname <host>] [--issuer <url>]
                            [--admin-token <token>] [--unsafe-remote-access]

Runs a local OpenID provider for development and CI, with seeded users and
clients and /__admin/ endpoints that mint tokens. State is in memory.

Options:
  --config <file>         Config file. Default: a built-in demo config.
  --port <number>         Port to listen on. 0 picks a free port.
  --hostname <host>       Address to bind. Default: loopback.
  --issuer <url>          Issuer URL. Default: derived from the bind address.
  --admin-token <token>   Token for /__admin/ requests, at least {MIN_ADMIN_TOKEN_LENGTH}
                          characters. Default: {ADMIN_TOKEN_VARIABLE}, else a
                          random one. Prefer the variable: other local users
                          can read a command line.
  --unsafe-remote-access  Allow binding an address that is not loopback.

{SIGNING_KEY_VARIABLE} holds the signing key; without it or a \"signingKey\"
in the config, a key is generated for this process."
    )
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Args {
    config: Option<String>,
    port: Option<u16>,
    hostname: Option<String>,
    issuer: Option<String>,
    admin_token: Option<String>,
    allow_remote_access: bool,
}

fn parse_args(args: &[String]) -> Result<Args, CommandError> {
    let mut parsed = Args::default();
    let mut args = args.iter();
    while let Some(argument) = args.next() {
        let (flag, inline) = match argument.split_once('=') {
            Some((flag, value)) => (flag, Some(value.to_owned())),
            None => (argument.as_str(), None),
        };
        if BOOLEAN_FLAGS.contains(&flag) && inline.is_none() {
            parsed.allow_remote_access = true;
            continue;
        }
        if !VALUE_FLAGS.contains(&flag) {
            let expected: Vec<&str> = VALUE_FLAGS.iter().chain(BOOLEAN_FLAGS).copied().collect();
            return Err(CommandError::new(format!(
                "unknown option {} (expected one of: {})",
                shown_argument(argument),
                expected.join(", ")
            )));
        }
        let separate = inline.is_none();
        let value = inline
            .or_else(|| args.next().cloned())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| CommandError::new(format!("{flag} requires a value")))?;
        if separate && value.starts_with("--") {
            return Err(CommandError::new(format!(
                "{flag} requires a value, got the option {}",
                shown_argument(&value)
            )));
        }
        match flag {
            "--config" => parsed.config = Some(value),
            "--hostname" => parsed.hostname = Some(value),
            "--issuer" => parsed.issuer = Some(value),
            "--admin-token" => parsed.admin_token = Some(value),
            _ => {
                parsed.port = Some(value.parse().map_err(|_| {
                    CommandError::new("--port must be an integer between 0 and 65535")
                })?);
            }
        }
    }
    Ok(parsed)
}

fn read_variable(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn import_signing_keys(value: &Value) -> Result<Vec<SigningKey>, CommandError> {
    let jwks: Vec<&Value> = match value {
        Value::Array(list) => list.iter().collect(),
        other => vec![other],
    };
    jwks.into_iter()
        .map(|jwk| {
            let jwk: &Map<String, Value> = jwk
                .as_object()
                .ok_or_else(|| CommandError::new("a signing key must be a JWK object"))?;
            SigningKey::from_jwk(jwk).map_err(|error| CommandError::new(message_of(&error)))
        })
        .collect()
}

/// The keys to sign with and where they came from: the environment, the
/// config file, or generated for this process (an empty source).
fn resolve_signing_keys(
    config: &DevIdpConfig,
    from_environment: Option<String>,
) -> Result<(Vec<SigningKey>, &'static str), CommandError> {
    if let Some(text) = from_environment {
        let value: Value = serde_json::from_str(&text)
            .map_err(|_| CommandError::new(format!("{SIGNING_KEY_VARIABLE} is not valid JSON")))?;
        return Ok((import_signing_keys(&value)?, SIGNING_KEY_VARIABLE));
    }
    if let Some(keys) = &config.signing_key {
        let value = Value::Array(keys.iter().cloned().map(Value::Object).collect());
        return Ok((import_signing_keys(&value)?, "the config file"));
    }
    let algorithms = config.signing_algorithms.clone().unwrap_or_else(|| {
        use udibo_oauth2::models::SigningAlgorithm;
        vec![SigningAlgorithm::Es256, SigningAlgorithm::Rs256]
    });
    let keys = algorithms
        .into_iter()
        .map(|alg| SigningKey::generate(alg).map_err(|error| CommandError::new(error.to_string())))
        .collect::<Result<_, _>>()?;
    Ok((keys, ""))
}

const NOT_PRINTED: &str = "(in the config file, not printed)";

fn describe_seed(config: &DevIdpConfig, print_secrets: bool) -> Vec<String> {
    let mut lines = vec!["Users:".to_owned()];
    if config.users.is_empty() {
        lines.push("  (none)".to_owned());
    }
    for user in &config.users {
        let password = if print_secrets {
            user.password.as_str()
        } else {
            NOT_PRINTED
        };
        lines.push(format!(
            "  {}  password: {password}  sub: {}",
            user.username, user.id
        ));
    }
    lines.push(String::new());
    lines.push("Clients:".to_owned());
    if config.clients.is_empty() {
        lines.push("  (none)".to_owned());
    }
    for client in &config.clients {
        lines.push(format!(
            "  {}  {}",
            client.id,
            client.secret.as_ref().map_or_else(
                || "public client".to_owned(),
                |secret| {
                    if print_secrets {
                        format!("secret: {secret}")
                    } else {
                        format!("secret: {NOT_PRINTED}")
                    }
                }
            )
        ));
        lines.push(format!("    grants: {}", client.grants.join(", ")));
        let uris = if client.redirect_uris.is_empty() {
            "(none)".to_owned()
        } else {
            client.redirect_uris.join(", ")
        };
        lines.push(format!("    redirect URIs: {uris}"));
        lines.push(match client.jwt_audience() {
            None => "    access tokens: opaque".to_owned(),
            Some(audience) => format!("    access tokens: jwt, audience {audience}"),
        });
    }
    lines
}

fn banner(
    listening: &Listening,
    config: &DevIdpConfig,
    keys: &[SigningKey],
    source: &str,
    admin_token_source: Option<&str>,
    print_secrets: bool,
) -> String {
    let address = listening.address;
    let loopback = address.ip().is_loopback();
    let reachable = if loopback {
        "this machine only (loopback)".to_owned()
    } else {
        format!(
            "ANY HOST THAT CAN REACH {}:{} — remote access was enabled explicitly",
            address.ip(),
            address.port()
        )
    };
    let pinned = if config.issuer.is_some() {
        ""
    } else {
        " (derived from the bind address; pin it with --issuer)"
    };
    let key_list = match keys {
        [key] => format!("kid {}", key.kid()),
        _ => keys
            .iter()
            .map(|key| format!("{} kid {}", key.alg(), key.kid()))
            .collect::<Vec<_>>()
            .join(", "),
    };
    let mut lines = vec![
        "udibo-oauth2 development identity provider".to_owned(),
        String::new(),
        "  DEVELOPMENT AND CI ONLY. State is in memory and the /__admin/".to_owned(),
        "  endpoints mint tokens for any seeded user without their password.".to_owned(),
        "  Never expose this server to a network you do not control.".to_owned(),
        String::new(),
        format!("Listening on {}", listening.url),
        format!("Reachable from: {reachable}"),
        format!("Issuer: {}{pinned}", listening.issuer()),
        format!(
            "Discovery: {}/.well-known/openid-configuration",
            listening.url
        ),
        format!("JWKS: {}/jwks", listening.url),
        format!(
            "ID token algorithms: {} (default {}, client option idTokenSignedResponseAlg)",
            keys.iter()
                .map(|key| key.alg().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            keys.first()
                .map_or_else(|| "none".to_owned(), |key| key.alg().to_string())
        ),
        format!(
            "Signing {}: {} ({key_list})",
            if keys.len() == 1 { "key" } else { "keys" },
            if source.is_empty() {
                "generated".to_owned()
            } else {
                format!("loaded from {source}")
            }
        ),
        format!(
            "Consent: {}",
            match config.consent {
                ConsentMode::Prompt => "prompted",
                ConsentMode::Auto => "granted automatically",
            }
        ),
        format!(
            "PKCE: {}",
            if config.require_pkce {
                "required"
            } else {
                "optional only for confidential OpenID Connect clients using a nonce"
            }
        ),
        String::new(),
        match admin_token_source {
            Some(source) => format!("Admin token: from {source} (not printed)"),
            None => format!("Admin token: {}", listening.admin_token()),
        },
        format!("  Send it as the {ADMIN_TOKEN_HEADER} header on every /__admin/ request."),
    ];
    if admin_token_source.is_none() {
        lines.push(format!(
            "  Set {ADMIN_TOKEN_VARIABLE} to choose it yourself."
        ));
    }
    lines.push(String::new());
    lines.extend(describe_seed(config, print_secrets));
    lines.join("\n")
}

/// Resolves when the process is asked to stop: Ctrl-C, or `SIGTERM` on Unix.
async fn stop_signal() {
    let interrupt = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    {
        let terminate = async {
            match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
                Ok(mut signal) => {
                    signal.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        tokio::select! {
            () = interrupt => {}
            () = terminate => {}
        }
    }
    #[cfg(not(unix))]
    interrupt.await;
}

/// The admin token and where it came from: the flag wins over the variable,
/// and neither means one is generated.
fn admin_token_from(
    flag: Option<String>,
    variable: Option<String>,
) -> (Option<String>, Option<&'static str>) {
    match (flag, variable) {
        (Some(token), _) => (Some(token), Some("--admin-token")),
        (None, Some(token)) => (Some(token), Some(ADMIN_TOKEN_VARIABLE)),
        (None, None) => (None, None),
    }
}

/// A bound provider and what the banner reports about it.
struct Prepared {
    listening: Listening,
    config: DevIdpConfig,
    keys: Vec<SigningKey>,
    /// Where the signing key came from; empty when generated.
    source: &'static str,
    /// Where the admin token came from; `None` when generated.
    admin_token_source: Option<&'static str>,
    /// Whether the seed is the built-in demo config, whose secrets are public.
    demo_config: bool,
}

/// Prepares the provider: reads the config and keys and binds the socket.
async fn prepare(args: &[String]) -> Result<Prepared, CommandError> {
    let args = parse_args(args)?;
    let mut config = match &args.config {
        Some(path) => config::load_config(path).map_err(CommandError::new)?,
        None => config::default_config(),
    };
    if let Some(port) = args.port {
        config.port = port;
    }
    if let Some(hostname) = args.hostname {
        config.hostname = hostname;
    }
    if let Some(issuer) = args.issuer {
        config.issuer = Some(issuer);
    }
    let (keys, source) = resolve_signing_keys(&config, read_variable(SIGNING_KEY_VARIABLE))?;
    let (admin_token, admin_token_source) =
        admin_token_from(args.admin_token, read_variable(ADMIN_TOKEN_VARIABLE));
    let listening = server::start(StartOptions {
        config: config.clone(),
        signing_keys: keys.clone(),
        admin_token,
        allow_remote_access: args.allow_remote_access,
    })
    .await
    .map_err(CommandError::new)?;
    Ok(Prepared {
        listening,
        config,
        keys,
        source,
        admin_token_source,
        demo_config: args.config.is_none(),
    })
}

/// Runs the development identity provider until the process is stopped.
pub(crate) fn run(args: &[String], output: &mut Output<'_>) -> Result<(), CommandError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|error| CommandError::new(format!("could not start the runtime ({error})")))?;
    let Prepared {
        listening,
        config,
        keys,
        source,
        admin_token_source,
        demo_config,
    } = runtime.block_on(prepare(args))?;
    writeln!(
        output.stdout,
        "{}",
        banner(
            &listening,
            &config,
            &keys,
            source,
            admin_token_source,
            demo_config
        )
    )?;
    output.stdout.flush()?;
    if !listening.address.ip().is_loopback() {
        let _ = writeln!(
            output.stderr,
            "\nWARNING: bound to {}, which is not loopback. Anyone who can reach this port can \
             sign in with a seeded user's password and use a client's secret (the demo config's \
             are public), and anyone who also holds the admin token can mint tokens for any \
             seeded user. One-click sign-in is off. Only do this on a network you control, such \
             as a CI job's private network.",
            config.hostname
        );
    }
    if source.is_empty() {
        let _ = writeln!(
            output.stderr,
            "\nNo {SIGNING_KEY_VARIABLE} and no \"signingKey\" in the config: this key exists \
             only for this process, so tokens and JWKS change on every restart. Pin one with \
             \"udibo-oauth2 oidc keygen\"."
        );
    }
    runtime
        .block_on(listening.serve(stop_signal(), DRAIN_DEADLINE, stop_signal))
        .map_err(|error| CommandError::new(format!("the server stopped ({error})")))
}

#[cfg(test)]
mod tests;
