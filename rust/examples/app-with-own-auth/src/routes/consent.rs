//! The consent decision.
//!
//! `POST /consent` records the decision server-side, once, bound to the
//! signed-in user, the client and the requested scope, under a short-lived
//! `consent_id` cookie scoped to `/oauth2`, then sends the browser back to
//! the authorize URL. The decision never rides the authorize URL: the
//! client builds that URL and could forge `?consent=approve` on it.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::Request;
use axum::response::Response;
use axum::routing::post;
use http::StatusCode;
use udibo_oauth2::crypto::random_token;

use super::{field, form, redirect, with_cookie};
use crate::App;
use crate::html::escape_html;
use crate::server::{DemoClient, DemoUser};

/// The consent cookie's name.
pub(crate) const CONSENT_COOKIE_NAME: &str = "consent_id";
const CONSENT_TTL: Duration = Duration::from_secs(60);

/// A recorded decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Decision {
    Approve,
    Deny,
}

struct PendingConsent {
    user_id: String,
    client_id: String,
    scope: String,
    decision: Decision,
    expires_at: Instant,
}

/// The decisions not yet taken, by id.
#[derive(Default)]
pub(crate) struct Consents(Mutex<HashMap<String, PendingConsent>>);

impl Consents {
    fn record(&self, consent: PendingConsent) -> String {
        let id = random_token(16);
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), consent);
        id
    }

    /// Takes the decision `id`, once, if it is live and was made by
    /// `user_id` for `client_id` and the raw `scope` parameter.
    pub(crate) fn take(
        &self,
        id: &str,
        user_id: &str,
        client_id: &str,
        scope: &str,
    ) -> Option<Decision> {
        let record = self
            .0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(id)?;
        (record.expires_at >= Instant::now()
            && record.user_id == user_id
            && record.client_id == client_id
            && record.scope == scope)
            .then_some(record.decision)
    }
}

pub(crate) fn router(app: &Arc<App>) -> axum::Router {
    let app = app.clone();
    axum::Router::new().route(
        "/consent",
        post(move |request: Request| record(app.clone(), request)),
    )
}

async fn record(app: Arc<App>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Some(user_id) = app.idp.user_id(&parts.headers) else {
        return super::page(StatusCode::FORBIDDEN, "Sign in to continue".to_owned());
    };
    let bytes = match super::read_body(body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let form = form(&parts.headers, &bytes);
    let decision = if field(&form, "decision") == "approve" {
        Decision::Approve
    } else {
        Decision::Deny
    };
    let authorize_query = field(&form, "authorize_query").to_owned();
    let params: HashMap<String, String> =
        url::form_urlencoded::parse(authorize_query.trim_start_matches('?').as_bytes())
            .into_owned()
            .collect();
    let id = app.consents.record(PendingConsent {
        user_id,
        client_id: params.get("client_id").cloned().unwrap_or_default(),
        scope: params.get("scope").cloned().unwrap_or_default(),
        decision,
        expires_at: Instant::now() + CONSENT_TTL,
    });
    with_cookie(
        redirect(&format!("/oauth2/authorize{authorize_query}")),
        &format!(
            "{CONSENT_COOKIE_NAME}={id}; Path=/oauth2; HttpOnly; SameSite=Lax; Max-Age={}",
            CONSENT_TTL.as_secs()
        ),
    )
}

/// The consent page for `client`, showing `scope` (what the user can
/// grant of the request) and carrying `authorize_query` back.
pub(crate) fn consent_page(
    client: &DemoClient,
    scope: Option<&str>,
    user: &DemoUser,
    authorize_query: &str,
) -> String {
    let client_name = escape_html(&client.name);
    let username = escape_html(&user.username);
    let scope_list: String = scope
        .unwrap_or("(default)")
        .split_whitespace()
        .map(|scope| format!("<li><code>{}</code></li>", escape_html(scope)))
        .collect();
    let return_to = escape_html(&format!("/oauth2/authorize{authorize_query}"));
    let authorize_query = escape_html(authorize_query);
    format!(
        r#"<!doctype html>
<title>Authorize {client_name}</title>
<h1>Authorize <em>{client_name}</em></h1>
<p>
  Signed in as <strong>{username}</strong>.
  <form style="display:inline" method="post" action="/logout">
    <input type="hidden" name="return_to" value="{return_to}">
    <button type="submit">Sign out &amp; switch user</button>
  </form>
</p>
<p>{client_name} is requesting access to:</p>
<ul>{scope_list}</ul>
<form method="post" action="/consent">
  <input type="hidden" name="authorize_query" value="{authorize_query}">
  <button name="decision" value="approve" type="submit">Approve</button>
  <button name="decision" value="deny" type="submit">Deny</button>
</form>"#
    )
}
