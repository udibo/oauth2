//! Password reset: `/forgot-password` mails a single-use, expiring link
//! (answering the same whether or not the address has an account), and
//! `/reset-password` checks the link without spending it, then sets the new
//! password and signs the user out everywhere.

use std::sync::Arc;

use axum::extract::Request;
use axum::response::Response;
use axum::routing::get;
use http::StatusCode;
use udibo_oauth2_identity::error::IdentityErrorCode;
use udibo_oauth2_identity::token_flow::TokenPurpose;

use super::{field, form, page, query};
use crate::App;
use crate::html::escape_html;

const SUCCESS_MESSAGE: &str =
    "If an account exists for that address, a password reset link has been sent.";

pub(crate) fn router(app: &Arc<App>) -> axum::Router {
    let (request_app, show_app, reset_app) = (app.clone(), app.clone(), app.clone());
    axum::Router::new()
        .route(
            "/forgot-password",
            get(|| async { page(StatusCode::OK, forgot_password_page(None)) })
                .post(move |request: Request| request_reset(request_app.clone(), request)),
        )
        .route(
            "/reset-password",
            get(move |request: Request| show(show_app.clone(), request))
                .post(move |request: Request| reset(reset_app.clone(), request)),
        )
}

async fn request_reset(app: Arc<App>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match super::read_body(body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let form = form(&parts.headers, &bytes);
    let email = field(&form, "email").trim();
    if !email.is_empty() {
        let _ = app.identity.request_password_reset(email).await;
    }
    page(StatusCode::OK, forgot_password_page(Some(SUCCESS_MESSAGE)))
}

async fn show(app: Arc<App>, request: Request) -> Response {
    let token = query(request.uri(), "token").unwrap_or_default();
    let valid = !token.is_empty()
        && matches!(
            app.flow_tokens
                .validate(TokenPurpose::PASSWORD_RESET, &token)
                .await,
            Ok(Some(_))
        );
    if valid {
        page(StatusCode::OK, reset_page(&token, None))
    } else {
        page(StatusCode::BAD_REQUEST, invalid_page())
    }
}

async fn reset(app: Arc<App>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let bytes = match super::read_body(body).await {
        Ok(bytes) => bytes,
        Err(response) => return *response,
    };
    let form = form(&parts.headers, &bytes);
    let token = field(&form, "token");
    match app
        .identity
        .reset_password(token, field(&form, "password"))
        .await
    {
        Ok(Some(_)) => page(StatusCode::OK, success_page()),
        Ok(None) => page(StatusCode::BAD_REQUEST, invalid_page()),
        Err(error) if error.code() == IdentityErrorCode::WeakPassword => page(
            StatusCode::UNPROCESSABLE_ENTITY,
            reset_page(token, Some("Password must be at least 8 characters.")),
        ),
        Err(_) => page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "<!doctype html>\n<title>Error</title>\n<h1>Password reset is unavailable</h1>"
                .to_owned(),
        ),
    }
}

fn forgot_password_page(message: Option<&str>) -> String {
    let body = match message {
        Some(message) => format!(r#"<p style="color:green">{message}</p>"#),
        None => r#"<form method="post" action="/forgot-password">
  <p>
    <label>Email <input name="email" type="email" autocomplete="email" required></label>
  </p>
  <button type="submit">Send reset link</button>
</form>"#
            .to_owned(),
    };
    format!(
        r#"<!doctype html>
<title>Reset your password</title>
<h1>Reset your password</h1>
<p>Enter your email and we'll send a link to reset your password.</p>
{body}
<p style="font-size:smaller;color:#666">
  <a href="/auth/login">Back to sign in</a>
</p>"#
    )
}

fn reset_page(token: &str, error: Option<&str>) -> String {
    let error = error
        .map(|error| format!(r#"<p style="color:red">{}</p>"#, escape_html(error)))
        .unwrap_or_default();
    let token = escape_html(token);
    format!(
        r#"<!doctype html>
<title>Choose a new password</title>
<h1>Choose a new password</h1>
{error}
<form method="post" action="/reset-password">
  <input type="hidden" name="token" value="{token}">
  <p>
    <label>New password <input name="password" type="password" autocomplete="new-password" required></label>
  </p>
  <button type="submit">Reset password</button>
</form>"#
    )
}

fn invalid_page() -> String {
    r#"<!doctype html>
<title>Link invalid</title>
<h1>This reset link is invalid or has expired</h1>
<p>Reset links are single-use and expire after an hour.</p>
<p><a href="/forgot-password">Request a new one</a></p>"#
        .to_owned()
}

fn success_page() -> String {
    r#"<!doctype html>
<title>Password reset</title>
<h1>Password reset</h1>
<p>Your password has been changed and any other sessions were signed out.</p>
<p><a href="/auth/login">Sign in</a></p>"#
        .to_owned()
}
