//! The `external` setting and ops: one provider and client whose every
//! request goes to a fake upstream through [`Rewriting`].
//!
//! Exports these ops call: `ExternalAuthFlow::start`,
//! `ExternalAuthFlow::finish`, `OidcProvider::new`, `OAuth2Provider::new`, `AppleProvider::new`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use udibo_oauth2::client::TokenEndpointAuthMethod;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits, ReqwestHttpClient};
use udibo_oauth2_identity::external::{
    AppleClientSecretOptions, AppleProvider, AzpPolicy, ExternalAuthError, ExternalAuthErrorCode,
    ExternalAuthFlow, ExternalAuthStart, ExternalAuthTransient, ExternalProvider, GithubProvider,
    MicrosoftProvider, MicrosoftProviderOptions, OAuth2Endpoints, OAuth2ProfileMapper,
    OAuth2ProfileMapping, OAuth2Provider, OidcProvider, OidcProviderOptions, discord_provider,
    google_provider,
};

/// The `external` setting.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExternalConfig {
    provider: String,
    issuer: Option<String>,
    client_id: String,
    client_secret: Option<String>,
    token_endpoint_auth_method: Option<String>,
    scopes: Option<Vec<String>>,
    max_transient_age_ms: Option<u64>,
    authorization_endpoint: Option<String>,
    token_endpoint: Option<String>,
    userinfo_endpoint: Option<String>,
    require_iss: Option<bool>,
    uses_pkce: Option<bool>,
    scope_separator: Option<String>,
    authorization_params: Option<HashMap<String, String>>,
    audience: Option<String>,
    azp: Option<String>,
    team_id: Option<String>,
    key_id: Option<String>,
    private_key: Option<String>,
    #[serde(default)]
    upstream: HashMap<String, String>,
}

/// Sends each `https://<host>` request to the fake upstream mapped for that
/// host, with the original host in `x-forwarded-host`, through the library's
/// own reqwest client within the library's own limits. It rewrites scheme
/// and authority only; any other URL is recorded and refused, and the runner
/// fails the scenario.
struct Rewriting {
    upstream: HashMap<String, String>,
    unmapped: Arc<Mutex<Vec<String>>>,
    inner: ReqwestHttpClient,
}

#[async_trait]
impl HttpClient for Rewriting {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let uri = request.uri().clone();
        let host = uri
            .authority()
            .map(|authority| authority.as_str().to_owned());
        let target = (uri.scheme_str() == Some("https"))
            .then_some(host.as_deref())
            .flatten()
            .and_then(|host| self.upstream.get(host));
        let (Some(target), Some(host)) = (target, host.clone()) else {
            super::lock(&self.unmapped).push(uri.to_string());
            return Err(HttpError::Refused {
                reason: format!("no fake upstream stands in for {uri}"),
            });
        };
        let path = uri.path_and_query().map_or("/", |path| path.as_str());
        let rewritten: http::Uri = format!("{}{path}", target.trim_end_matches('/'))
            .parse()
            .map_err(HttpError::transport)?;
        let (mut parts, body) = request.into_parts();
        parts.uri = rewritten;
        parts.headers.insert(
            "x-forwarded-host",
            http::HeaderValue::from_str(&host).map_err(HttpError::transport)?,
        );
        self.inner
            .send(http::Request::from_parts(parts, body), limits)
            .await
    }
}

/// The configured flow, or what the library refused while building it, and
/// the stored transients by handle.
pub(super) struct ExternalState {
    flow: Result<ExternalAuthFlow, (String, ExternalAuthErrorCode, String)>,
    transients: Mutex<HashMap<String, String>>,
}

pub(super) fn build(
    config: ExternalConfig,
    clock: Arc<dyn Clock>,
    unmapped: Arc<Mutex<Vec<String>>>,
) -> Result<ExternalState, String> {
    let inner = ReqwestHttpClient::builder()
        .allow_private_network(true)
        .build()
        .map_err(|error| error.to_string())?;
    let auth_method = match config.token_endpoint_auth_method.as_deref() {
        None => None,
        Some("client_secret_basic") => Some(TokenEndpointAuthMethod::ClientSecretBasic),
        Some("client_secret_post") => Some(TokenEndpointAuthMethod::ClientSecretPost),
        Some(other) => return Err(format!("unknown token_endpoint_auth_method {other}")),
    };
    if auth_method.is_some() && !matches!(config.provider.as_str(), "oidc" | "oauth2") {
        return Err("token_endpoint_auth_method goes with provider: oidc or oauth2".into());
    }
    let http: Arc<dyn HttpClient> = Arc::new(Rewriting {
        upstream: config.upstream,
        unmapped,
        inner,
    });
    let provider: Result<Arc<dyn ExternalProvider>, ExternalAuthError> =
        match config.provider.as_str() {
            "oidc" => {
                let issuer = config
                    .issuer
                    .ok_or("external.issuer goes with provider: oidc")?;
                let mut options = OidcProviderOptions::new().with_clock(Arc::clone(&clock));
                if let Some(secret) = config.client_secret {
                    options = options.with_client_secret(secret);
                }
                if let Some(method) = auth_method {
                    options = options.with_token_endpoint_auth_method(method);
                }
                if let Some(scopes) = config.scopes {
                    options = options.with_scopes(scopes);
                }
                OidcProvider::new(issuer, config.client_id, http, options)
                    .map(|provider| Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            "oauth2" => {
                let (Some(authorization), Some(token)) =
                    (config.authorization_endpoint, config.token_endpoint)
                else {
                    return Err(
                        "provider: oauth2 needs authorization_endpoint and token_endpoint".into(),
                    );
                };
                let mut endpoints = OAuth2Endpoints::new(authorization, token);
                if let Some(user_info) = config.userinfo_endpoint {
                    endpoints = endpoints.with_user_info(user_info);
                }
                let mapper: OAuth2ProfileMapper = Arc::new(|profile, _| harness_profile(profile));
                let mut provider = OAuth2Provider::new(
                    "oauth2",
                    "Example",
                    endpoints,
                    config.client_id,
                    config.client_secret.unwrap_or_default(),
                    mapper,
                    http,
                )
                .with_scopes(
                    config
                        .scopes
                        .unwrap_or_else(|| vec!["profile".into(), "email".into()]),
                );
                if let Some(issuer) = config.issuer {
                    provider = provider.with_issuer(issuer, config.require_iss.unwrap_or(false));
                } else if config.require_iss == Some(true) {
                    return Err("require_iss goes with issuer".into());
                }
                if let Some(method) = auth_method {
                    provider = provider.with_token_endpoint_auth_method(method);
                }
                if let Some(pkce) = config.uses_pkce {
                    provider = provider.with_pkce(pkce);
                }
                if let Some(separator) = config.scope_separator {
                    provider = provider.with_scope_separator(separator);
                }
                let mut params: Vec<_> = config
                    .authorization_params
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                params.sort();
                for (name, value) in params {
                    provider = provider.with_authorization_param(name, value);
                }
                Ok(Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            "microsoft" => {
                let mut options = MicrosoftProviderOptions::new().with_clock(Arc::clone(&clock));
                if let Some(scopes) = config.scopes {
                    options = options.with_scopes(scopes);
                }
                MicrosoftProvider::new(
                    config
                        .audience
                        .ok_or("provider: microsoft needs audience")?,
                    config.client_id,
                    config.client_secret.unwrap_or_default(),
                    http,
                    options,
                )
                .map(|provider| Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            "google" => {
                let mut options = OidcProviderOptions::new().with_clock(Arc::clone(&clock));
                if let Some(scopes) = config.scopes {
                    options = options.with_scopes(scopes);
                }
                match config.azp.as_deref() {
                    None | Some("conditional") => {}
                    Some("ignore") => options = options.with_azp(AzpPolicy::Ignore),
                    Some(other) => return Err(format!("external.azp {other} is not served")),
                }
                google_provider(
                    config.client_id,
                    config.client_secret.unwrap_or_default(),
                    http,
                    options,
                )
                .map(|provider| Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            "apple" => {
                let (Some(team_id), Some(key_id), Some(private_key)) =
                    (config.team_id, config.key_id, config.private_key)
                else {
                    return Err("provider: apple needs team_id, key_id and private_key".to_owned());
                };
                let key =
                    AppleClientSecretOptions::new(team_id, key_id, config.client_id, private_key)
                        .with_clock(Arc::clone(&clock));
                let mut provider = AppleProvider::new(key, http);
                if let Some(scopes) = config.scopes {
                    provider = provider.with_scopes(scopes);
                }
                Ok(Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            "github" => {
                let mut provider = GithubProvider::new(
                    config.client_id,
                    config.client_secret.unwrap_or_default(),
                    http,
                );
                if let Some(scopes) = config.scopes {
                    provider = provider.with_scopes(scopes);
                }
                Ok(Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            "discord" => {
                let mut provider = discord_provider(
                    config.client_id,
                    config.client_secret.unwrap_or_default(),
                    http,
                );
                if let Some(scopes) = config.scopes {
                    provider = provider.with_scopes(scopes);
                }
                Ok(Arc::new(provider) as Arc<dyn ExternalProvider>)
            }
            other => return Err(format!("external.provider {other} is not served")),
        };
    let flow = provider
        .map(|provider| {
            let mut flow = ExternalAuthFlow::new(provider).with_clock(clock);
            if let Some(ms) = config.max_transient_age_ms {
                flow = flow.with_max_transient_age(Duration::from_millis(ms));
            }
            flow
        })
        .map_err(|error| {
            (
                error.provider().to_owned(),
                error.code(),
                error.message().to_owned(),
            )
        });
    Ok(ExternalState {
        flow,
        transients: Mutex::new(HashMap::new()),
    })
}

impl ExternalState {
    fn flow(&self) -> Result<&ExternalAuthFlow, super::OpError> {
        self.flow.as_ref().map_err(|(provider, code, message)| {
            super::OpError::External(ExternalAuthError::new(provider, *code, message.clone()))
        })
    }

    fn keep(&self, stored: String) -> String {
        let mut transients = super::lock(&self.transients);
        let handle = format!("transient-{}", transients.len() + 1);
        transients.insert(handle.clone(), stored);
        handle
    }

    fn stored(&self, handle: &str) -> Result<String, super::OpError> {
        super::lock(&self.transients)
            .get(handle)
            .cloned()
            .ok_or_else(|| super::OpError::BadArgs(format!("no transient {handle}")))
    }
}

/// An authorization URL as scenarios read it: origin, path, and the query
/// with repeated names as lists.
fn split_url(raw: &str) -> Result<Value, super::OpError> {
    let url = url::Url::parse(raw).map_err(|error| super::OpError::Harness(error.to_string()))?;
    let mut query = Map::new();
    for (key, value) in url.query_pairs() {
        let value = Value::String(value.into_owned());
        match query.get_mut(key.as_ref()) {
            None => {
                query.insert(key.into_owned(), value);
            }
            Some(Value::Array(values)) => values.push(value),
            Some(first) => *first = Value::Array(vec![first.take(), value]),
        }
    }
    Ok(json!({
        "origin": url.origin().ascii_serialization(),
        "path": url.path(),
        "query": query,
    }))
}

/// Callback parameters as a query string, a list value repeating the name.
fn callback_query(params: &Map<String, Value>) -> Result<String, super::OpError> {
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    for (key, value) in params {
        let values = match value {
            Value::Array(values) => values.iter().collect(),
            single => vec![single],
        };
        for value in values {
            let Value::String(value) = value else {
                return Err(super::OpError::BadArgs(
                    "params must map names to strings or lists of strings".into(),
                ));
            };
            query.append_pair(key, value);
        }
    }
    Ok(query.finish())
}

/// Runs an `external.*` op, or `None` for any other op.
pub(super) async fn run(
    external: Option<&ExternalState>,
    op: &str,
    raw: Value,
) -> Option<Result<Value, super::OpError>> {
    if !op.starts_with("external.") {
        return None;
    }
    let Some(external) = external else {
        return Some(Err(super::OpError::BadArgs(
            "configure external first".into(),
        )));
    };
    Some(run_external(external, op, raw).await)
}

async fn run_external(
    external: &ExternalState,
    op: &str,
    raw: Value,
) -> Result<Value, super::OpError> {
    match op {
        "external.start" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                redirect_uri: String,
                scopes: Option<Vec<String>>,
                prompt: Option<String>,
            }
            let a: A = super::args(raw)?;
            let mut options = ExternalAuthStart::default();
            if let Some(scopes) = a.scopes {
                options = options.with_scopes(scopes);
            }
            if let Some(prompt) = a.prompt {
                options = options.with_prompt(prompt);
            }
            let started = external
                .flow()?
                .start(&a.redirect_uri, options)
                .await
                .map_err(super::OpError::External)?;
            let stored = serde_json::to_string(&started.transient)
                .map_err(|error| super::OpError::Harness(error.to_string()))?;
            Ok(json!({
                "url": split_url(&started.url)?,
                "transient": external.keep(stored),
            }))
        }
        "external.finish" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                params: Map<String, Value>,
                transient: String,
            }
            let a: A = super::args(raw)?;
            let flow = external.flow()?;
            let transient: ExternalAuthTransient =
                serde_json::from_str(&external.stored(&a.transient)?)
                    .map_err(|error| super::OpError::Harness(error.to_string()))?;
            let profile = flow
                .finish(&callback_query(&a.params)?, &transient)
                .await
                .map_err(super::OpError::External)?;
            Ok(json!({
                "provider": profile.provider,
                "subject": profile.subject,
                "email": profile.email,
                "email_verified": profile.email_verified,
                "name": profile.name,
                "given_name": profile.given_name,
                "family_name": profile.family_name,
                "picture": profile.picture,
                "raw": profile.raw,
            }))
        }
        "external.alter_transient" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct A {
                transient: String,
                set: Map<String, Value>,
            }
            let a: A = super::args(raw)?;
            let mut fields: Map<String, Value> =
                serde_json::from_str(&external.stored(&a.transient)?)
                    .map_err(|error| super::OpError::Harness(error.to_string()))?;
            fields.extend(a.set);
            Ok(json!({ "transient": external.keep(Value::Object(fields).to_string()) }))
        }
        other => Err(super::OpError::BadArgs(format!("unknown op {other}"))),
    }
}

/// The fixed profile mapping `conformance/HARNESS.md` gives provider: oauth2:
/// `id` (a string, or an integer as its decimal text) is the subject, and the
/// string members and a boolean `email_verified` pass through by name.
fn harness_profile(profile: &Map<String, Value>) -> OAuth2ProfileMapping {
    let text = |name: &str| profile.get(name).and_then(Value::as_str).map(str::to_owned);
    let subject = match profile.get("id") {
        Some(Value::String(id)) => id.clone(),
        Some(Value::Number(id)) if id.is_i64() || id.is_u64() => id.to_string(),
        _ => String::new(),
    };
    OAuth2ProfileMapping {
        subject,
        email: text("email"),
        email_verified: profile
            .get("email_verified")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        name: text("name"),
        given_name: text("given_name"),
        family_name: text("family_name"),
        picture: text("picture"),
    }
}
