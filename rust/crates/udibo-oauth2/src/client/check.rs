//! Client for a permission check endpoint: the asynchronous escape hatch for
//! what a credential's own claims cannot answer, such as an organization the
//! credential was not issued in, a question about one of your own resources,
//! or a decision newer than a signed token.
//!
//! The endpoint contract is the one Udibo's identity service exposes at
//! `POST /api/check` on the tenant's host, and any authorization server can
//! host the same shape: a bearer-authenticated `POST` that answers only for
//! the caller, takes `{ "permissions": [...], "resource"?: { "type", "id" } }`
//! and returns each asked permission mapped to whether the caller holds it in
//! the named scope.

use std::collections::BTreeMap;

use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE};
use http::{Method, Request};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use super::direct::secret_header_value;
use super::http::{client_error, send_guarded};
use crate::error::{ErrorCode, OAuth2Error};
use crate::secret::SecretString;
use crate::transport::HttpClient;

const WHAT: &str = "check endpoint";

/// A resource a permission check is scoped to.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CheckResource {
    /// The resource kind, sent as `type`: `organization`, or any type the
    /// endpoint's authorization model knows. An unknown type is a `400` from
    /// the endpoint, never a guess.
    #[serde(rename = "type")]
    pub kind: String,
    /// The resource's id, in the application's own scheme.
    pub id: String,
}

impl CheckResource {
    /// A resource of `kind` with `id`.
    pub fn new(kind: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            id: id.into(),
        }
    }

    /// The organization `id`, the scope an organization's `permissions`
    /// claim covers.
    pub fn organization(id: impl Into<String>) -> Self {
        Self::new("organization", id)
    }
}

/// What [`check_permissions`] asks.
#[derive(Clone, Debug)]
pub struct CheckPermissionsOptions {
    endpoint: String,
    access_token: SecretString,
    permissions: Vec<String>,
    resource: Option<CheckResource>,
    allow_insecure_endpoint: bool,
}

impl CheckPermissionsOptions {
    /// Asks `endpoint` (for example `https://<tenant>.example.com/api/check`)
    /// whether the subject of `access_token` holds `permissions`.
    pub fn new(
        endpoint: impl Into<String>,
        access_token: impl Into<SecretString>,
        permissions: impl IntoIterator<Item = impl Into<String>>,
    ) -> Self {
        Self {
            endpoint: endpoint.into(),
            access_token: access_token.into(),
            permissions: permissions.into_iter().map(Into::into).collect(),
            resource: None,
            allow_insecure_endpoint: false,
        }
    }

    /// Scopes the answer to `resource`. **The answer covers only the scope
    /// named here**, so it matches a `permissions` claim only when it names
    /// the claim's scope: for a claim resolved in an organization, pass
    /// [`CheckResource::organization`] with its `org_id`. Without a resource
    /// the endpoint answers for its default scope, which may be narrower
    /// than the claim's.
    #[must_use]
    pub fn with_resource(mut self, resource: CheckResource) -> Self {
        self.resource = Some(resource);
        self
    }

    /// Accepts a plain `http` endpoint that is not loopback, for a private
    /// development or CI network. The bearer token then crosses the network
    /// unencrypted.
    #[must_use]
    pub fn with_allow_insecure_endpoint(mut self, allow: bool) -> Self {
        self.allow_insecure_endpoint = allow;
        self
    }
}

/// The check endpoint's answer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct CheckPermissionsResult {
    /// The subject the answer is about: always the caller.
    pub subject: String,
    /// The resource the answer was scoped to; `None` for the default scope.
    pub resource: Option<CheckResource>,
    /// Each asked permission mapped to whether the caller holds it.
    pub results: BTreeMap<String, bool>,
}

impl CheckPermissionsResult {
    /// Whether the caller holds `permission`. `false` for a permission the
    /// check did not ask about, so a typo denies instead of allowing.
    #[must_use]
    pub fn allows(&self, permission: &str) -> bool {
        self.results.get(permission).copied().unwrap_or(false)
    }
}

#[derive(Serialize)]
struct CheckBody<'a> {
    permissions: &'a [String],
    #[serde(skip_serializing_if = "Option::is_none")]
    resource: Option<&'a CheckResource>,
}

/// Asks a check endpoint whether the caller holds `options`' permissions.
///
/// Prefer the token's own claims for the common case: they answer with no
/// network hop. Use this when the question names a scope the credential was
/// not issued in, one of your own resources, or must reflect state newer
/// than a signed token.
///
/// The request carries the bearer token, so it never follows a redirect, and
/// it runs under the client's deadline and response-size cap.
///
/// # Errors
///
/// - `invalid_request` when the options name no permission, an empty
///   permission or resource field, or an endpoint that is not `https` (plain
///   `http` is accepted for a loopback host, or with
///   [`with_allow_insecure_endpoint`](CheckPermissionsOptions::with_allow_insecure_endpoint)).
/// - `temporarily_unavailable` when the endpoint cannot be reached, times
///   out, or answers `5xx`: the service is down, the token is not
///   necessarily bad.
/// - `server_error` for any other non-`2xx` answer, a redirect, a body over
///   the cap, or an answer that is not the contract's shape: no `subject`, a
///   `resource` other than the one asked about, or an asked permission
///   without a `true`/`false` result. A `404` for an organization the tenant
///   no longer has lands here too, which is how echoing an `org_id` from a
///   signed claim meets a deleted organization.
///
/// Every error is marked [`is_upstream`](OAuth2Error::is_upstream).
///
/// # Example
///
/// ```no_run
/// # async fn example(
/// #     http: &dyn udibo_oauth2::transport::HttpClient,
/// #     access_token: String,
/// #     other_org_id: String,
/// # ) -> Result<(), udibo_oauth2::error::OAuth2Error> {
/// use udibo_oauth2::client::{CheckPermissionsOptions, CheckResource, check_permissions};
///
/// let answer = check_permissions(
///     http,
///     &CheckPermissionsOptions::new(
///         "https://tenant.example.com/api/check",
///         access_token,
///         ["posts:write"],
///     )
///     .with_resource(CheckResource::organization(other_org_id)),
/// )
/// .await?;
/// if answer.allows("posts:write") {
///     // allowed in that organization
/// }
/// # Ok(())
/// # }
/// ```
pub async fn check_permissions(
    http: &dyn HttpClient,
    options: &CheckPermissionsOptions,
) -> Result<CheckPermissionsResult, OAuth2Error> {
    check_options(options)?;
    let body = serde_json::to_vec(&CheckBody {
        permissions: &options.permissions,
        resource: options.resource.as_ref(),
    })
    .map_err(|error| {
        client_error(ErrorCode::Server, "could not encode the check request").with_source(error)
    })?;
    let request = Request::builder()
        .method(Method::POST)
        .uri(&options.endpoint)
        .header(
            AUTHORIZATION,
            secret_header_value(&format!("Bearer {}", options.access_token.expose_secret()))?,
        )
        .header(CONTENT_TYPE, "application/json")
        .header(ACCEPT, "application/json")
        .body(Bytes::from(body))
        .map_err(|error| {
            client_error(
                ErrorCode::InvalidRequest,
                "the check endpoint or access token cannot be put in a request",
            )
            .with_source(error)
        })?;
    let response = send_guarded(http, request, WHAT).await?;
    let status = response.status();
    if !status.is_success() {
        let mut error = if status.is_server_error() {
            client_error(
                ErrorCode::TemporarilyUnavailable,
                format!("the check endpoint answered {}", status.as_u16()),
            )
        } else {
            client_error(
                ErrorCode::Server,
                format!("the check request was refused: {}", status.as_u16()),
            )
        }
        .with_status(status);
        let mut refusal = crate::error::CheckRefusal::default();
        let mut delays = response.headers().get_all(http::header::RETRY_AFTER).iter();
        if let (Some(delay), None) = (delays.next(), delays.next()) {
            let bytes = delay.as_bytes();
            if bytes.len() <= 9 && bytes.iter().all(u8::is_ascii_digit) {
                refusal.retry_after_seconds = delay.to_str().ok().and_then(|s| s.parse().ok());
            }
        }
        if let Ok(body) = serde_json::from_slice::<Value>(response.body()) {
            refusal.upstream_code = body
                .get("error")
                .and_then(Value::as_str)
                .filter(|s| {
                    (1..=128).contains(&s.len())
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
                })
                .map(Box::from);
        }
        error.refusal = Some(Box::new(refusal));
        return Err(error);
    }
    let body: Value = serde_json::from_slice(response.body()).map_err(|error| {
        client_error(
            ErrorCode::Server,
            "the check endpoint returned a body that is not JSON",
        )
        .with_source(error)
    })?;
    read_answer(&body, options)
}

fn check_options(options: &CheckPermissionsOptions) -> Result<(), OAuth2Error> {
    let refuse = |message: &'static str| Err(client_error(ErrorCode::InvalidRequest, message));
    if options.permissions.is_empty() {
        return refuse("a permission check needs at least one permission");
    }
    if options.permissions.iter().any(String::is_empty) {
        return refuse("a permission check cannot ask about an empty permission");
    }
    if options
        .resource
        .as_ref()
        .is_some_and(|resource| resource.kind.is_empty() || resource.id.is_empty())
    {
        return refuse("a permission check resource needs a type and an id");
    }
    if options.access_token.expose_secret().is_empty() {
        return refuse("a permission check needs the caller's access token");
    }
    match super::direct::unsafe_endpoint_reason(&options.endpoint, options.allow_insecure_endpoint)
    {
        Some(reason) => Err(client_error(
            ErrorCode::InvalidRequest,
            format!("the check endpoint {reason}"),
        )),
        None => Ok(()),
    }
}

fn read_answer(
    body: &Value,
    options: &CheckPermissionsOptions,
) -> Result<CheckPermissionsResult, OAuth2Error> {
    let malformed = |message: &str| {
        client_error(
            ErrorCode::Server,
            format!("the check endpoint's answer {message}"),
        )
    };
    let object: &Map<String, Value> = body
        .as_object()
        .ok_or_else(|| malformed("is not a JSON object"))?;
    let subject = object
        .get("subject")
        .and_then(Value::as_str)
        .filter(|subject| !subject.is_empty())
        .ok_or_else(|| malformed("has no subject"))?;
    let resource = match object.get("resource") {
        None | Some(Value::Null) => None,
        Some(value) => Some(
            serde_json::from_value::<CheckResource>(value.clone())
                .map_err(|_| malformed("has a resource that is not { type, id }"))?,
        ),
    };
    if resource != options.resource {
        return Err(malformed(
            "covers a different resource than the one asked about",
        ));
    }
    let answered = object
        .get("results")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("has no results object"))?;
    let mut results = BTreeMap::new();
    for permission in &options.permissions {
        let held = answered
            .get(permission)
            .and_then(Value::as_bool)
            .ok_or_else(|| malformed("has no true or false result for an asked permission"))?;
        results.insert(permission.clone(), held);
    }
    Ok(CheckPermissionsResult {
        subject: subject.to_owned(),
        resource,
        results,
    })
}

#[cfg(test)]
mod tests;
