//! The development identity provider's configuration: the shape of the JSON
//! file `idp dev` reads, the built-in demo defaults, and the validation that
//! turns untrusted JSON into a [`DevIdpConfig`]. Unknown fields are refused
//! rather than ignored: a typo in a dev config is otherwise a silent no-op.

use std::collections::BTreeSet;

use serde_json::{Map, Value};
use udibo_oauth2::models::SigningAlgorithm;

use crate::keygen::{algorithm_names, parse_algorithm};

/// The grant types the provider serves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DevIdpGrants {
    pub(crate) authorization_code: bool,
    pub(crate) client_credentials: bool,
    pub(crate) refresh_token: bool,
    pub(crate) password: bool,
}

const DEFAULT_GRANTS: DevIdpGrants = DevIdpGrants {
    authorization_code: true,
    client_credentials: true,
    refresh_token: true,
    password: false,
};

/// A user seeded at startup.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DevIdpUser {
    /// The `sub` claim and the id the admin API takes.
    pub(crate) id: String,
    pub(crate) username: String,
    /// Plaintext, because this is a development tool.
    pub(crate) password: String,
    /// Extra claims for ID tokens and UserInfo, released by scope.
    pub(crate) claims: Map<String, Value>,
}

/// How a client's access tokens are minted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AccessTokenFormat {
    Opaque,
    Jwt,
}

/// A client registered at startup.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DevIdpClient {
    pub(crate) id: String,
    pub(crate) secret: Option<String>,
    pub(crate) redirect_uris: Vec<String>,
    pub(crate) post_logout_redirect_uris: Option<Vec<String>>,
    pub(crate) grants: Vec<String>,
    pub(crate) owner_user_id: Option<String>,
    pub(crate) access_token_format: AccessTokenFormat,
    /// Set exactly when the format is JWT: the `aud` its access tokens carry.
    pub(crate) audience: Option<String>,
    pub(crate) id_token_signed_response_alg: Option<SigningAlgorithm>,
    pub(crate) access_token_signed_response_alg: Option<SigningAlgorithm>,
}

impl DevIdpClient {
    /// The `aud` of this client's JWT access tokens, `None` when they are
    /// opaque.
    pub(crate) fn jwt_audience(&self) -> Option<&str> {
        match self.access_token_format {
            AccessTokenFormat::Jwt => Some(self.audience.as_deref().unwrap_or(&self.id)),
            AccessTokenFormat::Opaque => None,
        }
    }

    /// Every URI the end-session endpoint accepts as this client's
    /// `post_logout_redirect_uri`: its own list, then its redirect URIs.
    pub(crate) fn post_logout_redirect_uris(&self) -> Vec<String> {
        let mut uris: Vec<String> = Vec::new();
        for uri in self
            .post_logout_redirect_uris
            .iter()
            .flatten()
            .chain(&self.redirect_uris)
        {
            if !uris.contains(uri) {
                uris.push(uri.clone());
            }
        }
        uris
    }
}

/// Whether consent is prompted or granted automatically.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ConsentMode {
    Auto,
    Prompt,
}

/// A fully resolved configuration: parsing fills every default.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct DevIdpConfig {
    /// Pinned at startup to the bound address when `None`.
    pub(crate) issuer: Option<String>,
    pub(crate) hostname: String,
    /// `0` asks the operating system for a free port.
    pub(crate) port: u16,
    pub(crate) consent: ConsentMode,
    pub(crate) require_pkce: bool,
    pub(crate) scopes_supported: Vec<String>,
    /// Seconds.
    pub(crate) access_token_lifetime: u64,
    pub(crate) grants: DevIdpGrants,
    /// Private JWKs, default first; `OIDC_SIGNING_KEY` overrides them.
    pub(crate) signing_key: Option<Vec<Map<String, Value>>>,
    /// Algorithms to generate per-process keys for when none is pinned.
    pub(crate) signing_algorithms: Option<Vec<SigningAlgorithm>>,
    pub(crate) users: Vec<DevIdpUser>,
    pub(crate) clients: Vec<DevIdpClient>,
    pub(crate) cors_origins: Vec<String>,
}

const DEFAULT_PORT: u16 = 9000;
const DEFAULT_HOSTNAME: &str = "127.0.0.1";
const DEFAULT_ACCESS_TOKEN_LIFETIME: u64 = 3600;
const DEFAULT_SCOPES: &[&str] = &["openid", "profile", "email", "offline_access"];
const DEFAULT_REDIRECT_URIS: &[&str] = &[
    "http://localhost:3000/callback",
    "http://localhost:5173/callback",
    "http://localhost:8000/callback",
];
const DEFAULT_CLIENT_GRANTS: &[&str] = &["authorization_code", "refresh_token"];

const CONFIG_FIELDS: &[&str] = &[
    "issuer",
    "hostname",
    "port",
    "consent",
    "requirePKCE",
    "scopesSupported",
    "accessTokenLifetime",
    "grants",
    "signingKey",
    "signingAlgorithms",
    "users",
    "clients",
    "corsOrigins",
];
const USER_FIELDS: &[&str] = &["id", "username", "password", "claims"];
const CLIENT_FIELDS: &[&str] = &[
    "id",
    "secret",
    "redirectUris",
    "postLogoutRedirectUris",
    "grants",
    "ownerUserId",
    "accessTokenFormat",
    "audience",
    "idTokenSignedResponseAlg",
    "accessTokenSignedResponseAlg",
];
const GRANT_FIELDS: &[&str] = &[
    "authorization_code",
    "client_credentials",
    "refresh_token",
    "password",
];

fn owned(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

/// The configuration `idp dev` runs without `--config`: one confidential
/// client, one public client and one user, on well-known localhost ports.
pub(crate) fn default_config() -> DevIdpConfig {
    let mut claims = Map::new();
    claims.insert("name".into(), "Alice Example".into());
    claims.insert("email".into(), "alice@example.com".into());
    claims.insert("email_verified".into(), true.into());
    DevIdpConfig {
        issuer: None,
        hostname: DEFAULT_HOSTNAME.to_owned(),
        port: DEFAULT_PORT,
        consent: ConsentMode::Auto,
        require_pkce: true,
        scopes_supported: owned(DEFAULT_SCOPES),
        access_token_lifetime: DEFAULT_ACCESS_TOKEN_LIFETIME,
        grants: DEFAULT_GRANTS,
        signing_key: None,
        signing_algorithms: None,
        users: vec![DevIdpUser {
            id: "user-alice".to_owned(),
            username: "alice@example.com".to_owned(),
            password: "password".to_owned(),
            claims,
        }],
        clients: vec![
            DevIdpClient {
                id: "dev-client".to_owned(),
                secret: Some("dev-secret".to_owned()),
                redirect_uris: owned(DEFAULT_REDIRECT_URIS),
                post_logout_redirect_uris: None,
                grants: owned(&["authorization_code", "refresh_token", "client_credentials"]),
                owner_user_id: Some("user-alice".to_owned()),
                access_token_format: AccessTokenFormat::Opaque,
                audience: None,
                id_token_signed_response_alg: None,
                access_token_signed_response_alg: None,
            },
            DevIdpClient {
                id: "dev-public-client".to_owned(),
                secret: None,
                redirect_uris: owned(DEFAULT_REDIRECT_URIS),
                post_logout_redirect_uris: None,
                grants: owned(DEFAULT_CLIENT_GRANTS),
                owner_user_id: None,
                access_token_format: AccessTokenFormat::Opaque,
                audience: None,
                id_token_signed_response_alg: None,
                access_token_signed_response_alg: None,
            },
        ],
        cors_origins: Vec::new(),
    }
}

/// The `http(s)` origin of `uri`, such as `http://localhost:3000`.
pub(crate) fn web_origin_of(uri: &str) -> Option<String> {
    let url = url::Url::parse(uri).ok()?;
    matches!(url.scheme(), "http" | "https").then(|| url.origin().ascii_serialization())
}

fn is_exact_web_origin(entry: &str) -> bool {
    !entry.contains('*') && web_origin_of(entry).as_deref() == Some(entry)
}

/// The browser origins the provider answers CORS for: the `http(s)` origin
/// of every client redirect and post-logout redirect URI, plus each
/// `corsOrigins` entry.
pub(crate) fn cors_origins_of(config: &DevIdpConfig) -> BTreeSet<String> {
    let mut origins = BTreeSet::new();
    for client in &config.clients {
        for uri in client.post_logout_redirect_uris() {
            if let Some(origin) = web_origin_of(&uri) {
                origins.insert(origin);
            }
        }
    }
    for entry in &config.cors_origins {
        if is_exact_web_origin(entry) {
            origins.insert(entry.clone());
        }
    }
    origins
}

type Parsed<T> = Result<T, String>;

fn fail<T>(path: &str, expectation: &str) -> Parsed<T> {
    Err(format!("{path} {expectation}"))
}

fn record<'a>(value: &'a Value, path: &str) -> Parsed<&'a Map<String, Value>> {
    match value {
        Value::Object(map) => Ok(map),
        _ => fail(path, "must be an object"),
    }
}

fn reject_unknown(value: &Map<String, Value>, path: &str, allowed: &[&str]) -> Parsed<()> {
    for key in value.keys() {
        if !allowed.contains(&key.as_str()) {
            return fail(
                &format!("{path}.{key}"),
                &format!(
                    "is not a known option (expected one of: {})",
                    allowed.join(", ")
                ),
            );
        }
    }
    Ok(())
}

fn string(value: Option<&Value>, path: &str) -> Parsed<String> {
    match value {
        Some(Value::String(text)) if !text.is_empty() => Ok(text.clone()),
        _ => fail(path, "must be a non-empty string"),
    }
}

fn optional_string(value: Option<&Value>, path: &str) -> Parsed<Option<String>> {
    value.map(|value| string(Some(value), path)).transpose()
}

fn string_array(value: &Value, path: &str) -> Parsed<Vec<String>> {
    let Value::Array(entries) = value else {
        return fail(path, "must be an array of strings");
    };
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| string(Some(entry), &format!("{path}[{index}]")))
        .collect()
}

fn integer(value: &Value, path: &str, min: u64) -> Parsed<u64> {
    let whole = value.as_u64().or_else(|| {
        value
            .as_f64()
            .filter(|number| number.fract() == 0.0 && *number >= 0.0 && *number <= 2f64.powi(53))
            .map(|number| number as u64)
    });
    match whole {
        Some(number) if number >= min => Ok(number),
        _ => fail(path, &format!("must be an integer >= {min}")),
    }
}

fn boolean(value: &Value, path: &str) -> Parsed<bool> {
    value
        .as_bool()
        .map_or_else(|| fail(path, "must be true or false"), Ok)
}

fn array<'a>(value: &'a Value, path: &str) -> Parsed<&'a Vec<Value>> {
    match value {
        Value::Array(entries) => Ok(entries),
        _ => fail(path, "must be an array"),
    }
}

fn parse_grants(value: &Value, path: &str) -> Parsed<DevIdpGrants> {
    let source = record(value, path)?;
    reject_unknown(source, path, GRANT_FIELDS)?;
    let mut grants = DEFAULT_GRANTS;
    for (key, slot) in [
        ("authorization_code", &mut grants.authorization_code),
        ("client_credentials", &mut grants.client_credentials),
        ("refresh_token", &mut grants.refresh_token),
        ("password", &mut grants.password),
    ] {
        if let Some(value) = source.get(key) {
            *slot = boolean(value, &format!("{path}.{key}"))?;
        }
    }
    Ok(grants)
}

fn parse_user(value: &Value, path: &str) -> Parsed<DevIdpUser> {
    let source = record(value, path)?;
    reject_unknown(source, path, USER_FIELDS)?;
    let username = string(source.get("username"), &format!("{path}.username"))?;
    Ok(DevIdpUser {
        id: optional_string(source.get("id"), &format!("{path}.id"))?
            .unwrap_or_else(|| username.clone()),
        password: string(source.get("password"), &format!("{path}.password"))?,
        claims: match source.get("claims") {
            None => Map::new(),
            Some(claims) => record(claims, &format!("{path}.claims"))?.clone(),
        },
        username,
    })
}

fn parse_signing_algorithm(value: &Value, path: &str) -> Parsed<SigningAlgorithm> {
    value.as_str().and_then(parse_algorithm).map_or_else(
        || fail(path, &format!("must be one of {}", algorithm_names(", "))),
        Ok,
    )
}

fn parse_client(value: &Value, path: &str) -> Parsed<DevIdpClient> {
    let source = record(value, path)?;
    reject_unknown(source, path, CLIENT_FIELDS)?;
    let field = |name: &str| format!("{path}.{name}");
    let grants = match source.get("grants") {
        None => owned(DEFAULT_CLIENT_GRANTS),
        Some(grants) => string_array(grants, &field("grants"))?,
    };
    let redirect_uris = match source.get("redirectUris") {
        None => Vec::new(),
        Some(uris) => string_array(uris, &field("redirectUris"))?,
    };
    if grants.iter().any(|grant| grant == "authorization_code") && redirect_uris.is_empty() {
        return fail(
            &field("redirectUris"),
            "must list at least one URI for a client using the authorization_code grant",
        );
    }
    let id = string(source.get("id"), &field("id"))?;
    let access_token_format = match source.get("accessTokenFormat") {
        None => AccessTokenFormat::Opaque,
        Some(Value::String(format)) if format == "opaque" => AccessTokenFormat::Opaque,
        Some(Value::String(format)) if format == "jwt" => AccessTokenFormat::Jwt,
        Some(_) => return fail(&field("accessTokenFormat"), "must be \"opaque\" or \"jwt\""),
    };
    let audience = optional_string(source.get("audience"), &field("audience"))?;
    let jwt = access_token_format == AccessTokenFormat::Jwt;
    if audience.is_some() && !jwt {
        return fail(
            &field("audience"),
            "only applies with \"accessTokenFormat\": \"jwt\" (opaque tokens carry no audience)",
        );
    }
    if source.contains_key("accessTokenSignedResponseAlg") && !jwt {
        return fail(
            &field("accessTokenSignedResponseAlg"),
            "only applies with \"accessTokenFormat\": \"jwt\" (opaque tokens are not signed)",
        );
    }
    let algorithm = |name: &str| {
        source
            .get(name)
            .map(|value| parse_signing_algorithm(value, &field(name)))
            .transpose()
    };
    Ok(DevIdpClient {
        secret: optional_string(source.get("secret"), &field("secret"))?,
        post_logout_redirect_uris: source
            .get("postLogoutRedirectUris")
            .map(|uris| string_array(uris, &field("postLogoutRedirectUris")))
            .transpose()?,
        owner_user_id: optional_string(source.get("ownerUserId"), &field("ownerUserId"))?,
        audience: jwt.then(|| audience.unwrap_or_else(|| id.clone())),
        id_token_signed_response_alg: algorithm("idTokenSignedResponseAlg")?,
        access_token_signed_response_alg: algorithm("accessTokenSignedResponseAlg")?,
        id,
        redirect_uris,
        grants,
        access_token_format,
    })
}

fn parse_signing_algorithms(value: &Value, path: &str) -> Parsed<Vec<SigningAlgorithm>> {
    let entries = match value {
        Value::Array(entries) if !entries.is_empty() => entries,
        _ => return fail(path, "must be a non-empty array"),
    };
    let mut algorithms = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        let alg = parse_signing_algorithm(entry, &format!("{path}[{index}]"))?;
        if algorithms.contains(&alg) {
            return fail(path, "must not repeat an algorithm");
        }
        algorithms.push(alg);
    }
    Ok(algorithms)
}

fn parse_signing_jwk(value: &Value, path: &str) -> Parsed<Map<String, Value>> {
    let jwk = record(value, path)?;
    string(jwk.get("kty"), &format!("{path}.kty"))?;
    string(
        jwk.get("d").or_else(|| jwk.get("priv")),
        &format!("{path}.d"),
    )?;
    Ok(jwk.clone())
}

fn parse_signing_key(value: &Value, path: &str) -> Parsed<Vec<Map<String, Value>>> {
    let Value::Array(entries) = value else {
        return Ok(vec![parse_signing_jwk(value, path)?]);
    };
    if entries.is_empty() {
        return fail(path, "must list at least one key");
    }
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| parse_signing_jwk(entry, &format!("{path}[{index}]")))
        .collect()
}

fn parse_cors_origins(value: &Value, path: &str) -> Parsed<Vec<String>> {
    let origins = string_array(value, path)?;
    for (index, entry) in origins.iter().enumerate() {
        if !is_exact_web_origin(entry) {
            return fail(
                &format!("{path}[{index}]"),
                "must be an http(s) origin with no path or wildcard, such as \"http://localhost:3000\"",
            );
        }
    }
    Ok(origins)
}

/// Validates parsed JSON and fills in the defaults.
///
/// Errors name the offending path, such as `users[0].password`.
pub(crate) fn parse_config(value: &Value) -> Parsed<DevIdpConfig> {
    let source = record(value, "config")?;
    reject_unknown(source, "config", CONFIG_FIELDS)?;
    let defaults = default_config();

    let users = match source.get("users") {
        None => defaults.users,
        Some(users) => array(users, "config.users")?
            .iter()
            .enumerate()
            .map(|(index, entry)| parse_user(entry, &format!("users[{index}]")))
            .collect::<Parsed<_>>()?,
    };
    let clients = match source.get("clients") {
        None => defaults.clients,
        Some(clients) => array(clients, "config.clients")?
            .iter()
            .enumerate()
            .map(|(index, entry)| parse_client(entry, &format!("clients[{index}]")))
            .collect::<Parsed<_>>()?,
    };
    let mut seen = BTreeSet::new();
    for user in &users {
        if !seen.insert(user.id.as_str()) {
            return fail(
                "users",
                &format!("contains more than one user with id \"{}\"", user.id),
            );
        }
    }
    if source.contains_key("signingKey") && source.contains_key("signingAlgorithms") {
        return fail(
            "config.signingAlgorithms",
            "cannot be combined with \"signingKey\": pinned keys choose the algorithms",
        );
    }
    let mut seen = BTreeSet::new();
    for client in &clients {
        if !seen.insert(client.id.as_str()) {
            return fail(
                "clients",
                &format!("contains more than one client with id \"{}\"", client.id),
            );
        }
    }

    let port = match source.get("port") {
        None => defaults.port,
        Some(port) => {
            let port = integer(port, "config.port", 0)?;
            u16::try_from(port).map_or_else(
                |_| fail("config.port", "must be an integer between 0 and 65535"),
                Ok,
            )?
        }
    };
    Ok(DevIdpConfig {
        issuer: optional_string(source.get("issuer"), "config.issuer")?,
        hostname: optional_string(source.get("hostname"), "config.hostname")?
            .unwrap_or(defaults.hostname),
        port,
        consent: match source.get("consent") {
            None => defaults.consent,
            Some(consent) => match string(Some(consent), "config.consent")?.as_str() {
                "auto" => ConsentMode::Auto,
                "prompt" => ConsentMode::Prompt,
                _ => return fail("config.consent", "must be \"auto\" or \"prompt\""),
            },
        },
        require_pkce: source
            .get("requirePKCE")
            .map(|value| boolean(value, "config.requirePKCE"))
            .transpose()?
            .unwrap_or(defaults.require_pkce),
        scopes_supported: source
            .get("scopesSupported")
            .map(|value| string_array(value, "config.scopesSupported"))
            .transpose()?
            .unwrap_or(defaults.scopes_supported),
        access_token_lifetime: source
            .get("accessTokenLifetime")
            .map(|value| integer(value, "config.accessTokenLifetime", 1))
            .transpose()?
            .unwrap_or(defaults.access_token_lifetime),
        grants: source
            .get("grants")
            .map(|value| parse_grants(value, "config.grants"))
            .transpose()?
            .unwrap_or(defaults.grants),
        signing_key: source
            .get("signingKey")
            .map(|value| parse_signing_key(value, "config.signingKey"))
            .transpose()?,
        signing_algorithms: source
            .get("signingAlgorithms")
            .map(|value| parse_signing_algorithms(value, "config.signingAlgorithms"))
            .transpose()?,
        users,
        clients,
        cors_origins: source
            .get("corsOrigins")
            .map(|value| parse_cors_origins(value, "config.corsOrigins"))
            .transpose()?
            .unwrap_or_default(),
    })
}

/// Reads and validates a config file; every message names the file.
pub(crate) fn load_config(path: &str) -> Parsed<DevIdpConfig> {
    let text = std::fs::read_to_string(path)
        .map_err(|error| format!("cannot read config {path}: {error}"))?;
    let value: Value = serde_json::from_str(&text)
        .map_err(|error| format!("{path} is not valid JSON: {error}"))?;
    parse_config(&value).map_err(|error| format!("{path}: {error}"))
}

#[cfg(test)]
mod tests;
