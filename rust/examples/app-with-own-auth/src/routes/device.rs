//! The device verification page (RFC 8628): a signed-in user enters the
//! code a device shows, then approves or denies it.

use std::sync::Arc;

use axum::extract::Request;
use axum::response::Response;
use axum::routing::get;
use http::StatusCode;
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{DeviceAuthorizationKey, DeviceAuthorizationService as _};

use super::{field, form, page, query, redirect};
use crate::App;
use crate::html::{encode_component, escape_html};

pub(crate) fn router(app: &Arc<App>) -> axum::Router {
    let show_app = app.clone();
    let submit_app = app.clone();
    axum::Router::new().route(
        "/device",
        get(move |request: Request| show(show_app.clone(), request))
            .post(move |request: Request| submit(submit_app.clone(), request)),
    )
}

fn sign_in(user_code: &str) -> Response {
    let return_to = if user_code.is_empty() {
        "/device".to_owned()
    } else {
        format!("/device?user_code={}", encode_component(user_code))
    };
    redirect(&format!(
        "/login?return_to={}",
        encode_component(&return_to)
    ))
}

async fn show(app: Arc<App>, request: Request) -> Response {
    let user_code = query(request.uri(), "user_code");
    if app.idp.user_id(request.headers()).is_none() {
        return sign_in(user_code.as_deref().unwrap_or_default());
    }
    let error = query(request.uri(), "error");
    page(
        StatusCode::OK,
        entry_page(user_code.as_deref(), error.as_deref()),
    )
}

async fn submit(app: Arc<App>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match super::read_body(body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let form = form(&parts.headers, &bytes);
    let user_code = field(&form, "user_code").trim().to_owned();
    let decision = field(&form, "decision");
    let Some(user_id) = app.idp.user_id(&parts.headers) else {
        return sign_in(&user_code);
    };
    let Ok(Some(user)) = app.users.user(&user_id).await else {
        return sign_in(&user_code);
    };
    let devices = &app.context.devices;
    let Ok(Some(authorization)) = devices.get_by_user_code(&user_code).await else {
        return page(
            StatusCode::BAD_REQUEST,
            entry_page(Some(&user_code), Some("Unknown code.")),
        );
    };
    if decision.is_empty() {
        return page(
            StatusCode::OK,
            approval_page(&user_code, &authorization.client.id),
        );
    }
    let key = DeviceAuthorizationKey::of(&authorization);
    let approved = decision == "approve";
    let decided = if approved {
        let granted = match user.max_scope.parse::<BasicScope>() {
            Ok(max_scope) => authorization
                .scope
                .as_ref()
                .map(|requested| BasicScope::intersection(requested, &max_scope)),
            Err(_) => return page(StatusCode::INTERNAL_SERVER_ERROR, "Server error".to_owned()),
        };
        devices.approve(key, user, granted).await.map(drop)
    } else {
        devices.deny(key).await.map(drop)
    };
    if decided.is_err() {
        return page(
            StatusCode::BAD_REQUEST,
            entry_page(
                Some(&user_code),
                Some("This code was already used or expired."),
            ),
        );
    }
    let message = if approved {
        "Device approved. You can return to the device."
    } else {
        "Device denied."
    };
    page(
        StatusCode::OK,
        format!("<!doctype html>\n<title>Done</title>\n<h1>{message}</h1>"),
    )
}

fn entry_page(user_code: Option<&str>, error: Option<&str>) -> String {
    let code = escape_html(user_code.unwrap_or_default());
    let error = error
        .map(|error| format!(r#"<p style="color:red">{}</p>"#, escape_html(error)))
        .unwrap_or_default();
    format!(
        r#"<!doctype html>
<title>Authorize a device</title>
<h1>Authorize a device</h1>
{error}
<p>Enter the code shown on your device.</p>
<form method="post" action="/device">
  <input name="user_code" required autofocus value="{code}">
  <button type="submit">Continue</button>
</form>
<p style="font-size:smaller;color:#666">
  The <code>user_code</code> identifies the device asking for access; you
  already signed in, so any approval here will issue the token to your
  account.
</p>"#
    )
}

fn approval_page(user_code: &str, client_id: &str) -> String {
    let user_code = escape_html(user_code);
    let client_id = escape_html(client_id);
    format!(
        r#"<!doctype html>
<title>Authorize device</title>
<h1>Authorize <em>{client_id}</em>?</h1>
<p>Code: <code>{user_code}</code></p>
<form method="post" action="/device">
  <input type="hidden" name="user_code" value="{user_code}">
  <button name="decision" value="approve" type="submit">Approve</button>
  <button name="decision" value="deny" type="submit">Deny</button>
</form>"#
    )
}
