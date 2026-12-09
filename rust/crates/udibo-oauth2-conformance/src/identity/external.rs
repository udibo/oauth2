//! The `external` setting and ops: one provider and client whose every
//! request goes to a fake upstream through [`Rewriting`].
//!
//! Exports these ops call: `ExternalAuthFlow::start`,
//! `ExternalAuthFlow::finish`, `OidcProvider::new`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::transport::{HttpClient, HttpError, HttpLimits, ReqwestHttpClient};
use udibo_oauth2_identity::external::{
    ExternalAuthError, ExternalAuthErrorCode, ExternalAuthFlow, ExternalAuthStart,
    ExternalAuthTransient, ExternalProvider, OidcProvider, OidcProviderOptions,
};

/// The `external` setting.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExternalConfig {
    provider: String,
    issuer: Option<String>,
    client_id: String,
    client_secret: Option<String>,
    scopes: Option<Vec<String>>,
    max_transient_age_ms: Option<u64>,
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
                if let Some(scopes) = config.scopes {
                    options = options.with_scopes(scopes);
                }
                OidcProvider::new(issuer, config.client_id, http, options)
                    .map(|provider| Arc::new(provider) as Arc<dyn ExternalProvider>)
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
