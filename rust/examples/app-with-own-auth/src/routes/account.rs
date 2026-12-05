//! Sign-in, sign-up and sign-out for the identity provider.
//!
//! `/login` checks the password with `IdentityService::sign_in`, which
//! throttles by identifier and holds every failure to the same floor, so an
//! unknown username answers no faster than a wrong password. It opens an
//! IDP session and returns to `return_to` (usually the authorize URL the
//! authorize hook left), allowing same-origin paths only.
//!
//! `/create-account` is reached two ways. From the home page there is no
//! authorize request in flight, so after sign-up it starts a fresh BFF
//! sign-in; from the sign-in form's link, `return_to` is the authorize URL
//! whose `state` is already minted, so it resumes that.
//! `Bff::login_continuation` makes that choice. A new account with an
//! email gets a verification link (`/verify-email`).
//!
//! Left out, as a real app would add them: CSRF protection on these forms
//! and a captcha.

use std::sync::Arc;

use axum::extract::Request;
use axum::response::Response;
use axum::routing::{get, post};
use http::StatusCode;
use udibo_oauth2_identity::error::IdentityErrorCode;

use super::{field, form, page, query, redirect, safe, with_cookie};
use crate::App;
use crate::html::{encode_component, escape_html};
use crate::identity::SignUpProfile;

pub(crate) fn router(app: &Arc<App>) -> axum::Router {
    let (login_app, create_app, create_form_app, logout_app) =
        (app.clone(), app.clone(), app.clone(), app.clone());
    axum::Router::new()
        .route(
            "/login",
            get(|request: Request| async move {
                let return_to = safe(query(request.uri(), "return_to").as_deref(), "/");
                page(StatusCode::OK, login_page(&return_to, None))
            })
            .post(move |request: Request| login(login_app.clone(), request)),
        )
        .route(
            "/create-account",
            get(move |request: Request| {
                let app = create_form_app.clone();
                async move {
                    let return_to = safe(query(request.uri(), "return_to").as_deref(), "/");
                    page(StatusCode::OK, create_account_page(&app, &return_to, None))
                }
            })
            .post(move |request: Request| create_account(create_app.clone(), request)),
        )
        .route(
            "/logout",
            post(move |request: Request| logout(logout_app.clone(), request)),
        )
}

type Form = (
    http::request::Parts,
    std::collections::HashMap<String, String>,
);

async fn read_form(request: Request) -> Result<Form, Box<Response>> {
    let (parts, body) = request.into_parts();
    let bytes = super::read_body(body).await?;
    let fields = form(&parts.headers, &bytes);
    Ok((parts, fields))
}

async fn login(app: Arc<App>, request: Request) -> Response {
    let (_, form) = match read_form(request).await {
        Ok(form) => form,
        Err(response) => return *response,
    };
    let return_to = safe(form.get("return_to").map(String::as_str), "/");
    match app
        .identity
        .sign_in(field(&form, "username"), field(&form, "password"))
        .await
    {
        Ok(Some(user)) => with_cookie(
            redirect(&return_to),
            &app.idp.start(&user.id, Some(&return_to)),
        ),
        Ok(None) => page(
            StatusCode::UNAUTHORIZED,
            login_page(&return_to, Some("Invalid username or password.")),
        ),
        Err(error) if error.code() == IdentityErrorCode::RateLimited => page(
            StatusCode::TOO_MANY_REQUESTS,
            login_page(&return_to, Some("Too many attempts. Try again later.")),
        ),
        Err(_) => page(
            StatusCode::INTERNAL_SERVER_ERROR,
            login_page(&return_to, Some("Sign-in is unavailable.")),
        ),
    }
}

async fn create_account(app: Arc<App>, request: Request) -> Response {
    let (_, form) = match read_form(request).await {
        Ok(form) => form,
        Err(response) => return *response,
    };
    let username = field(&form, "username").trim().to_owned();
    let name = field(&form, "name").trim().to_owned();
    let email = field(&form, "email").trim().to_owned();
    let password = field(&form, "password");
    let return_to = safe(form.get("return_to").map(String::as_str), "/");
    let refuse =
        |status, error: &str| page(status, create_account_page(&app, &return_to, Some(error)));

    if username.is_empty() || password.is_empty() {
        return refuse(
            StatusCode::BAD_REQUEST,
            "Username and password are required.",
        );
    }
    if app.users.find_by_username(&username).is_some() {
        return refuse(StatusCode::CONFLICT, "That username is taken.");
    }
    let profile = SignUpProfile {
        username,
        name,
        email: Some(email).filter(|email| !email.is_empty()),
    };
    let user = match app.identity.sign_up(password, profile).await {
        Ok(user) => user,
        Err(error) if error.code() == IdentityErrorCode::WeakPassword => {
            return refuse(
                StatusCode::UNPROCESSABLE_ENTITY,
                "Password must be at least 8 characters.",
            );
        }
        Err(_) => return refuse(StatusCode::INTERNAL_SERVER_ERROR, "Sign-up is unavailable."),
    };
    if let Some(email) = &user.email
        && app
            .identity
            .request_email_verification(&user.id, email)
            .await
            .is_err()
    {
        return refuse(StatusCode::INTERNAL_SERVER_ERROR, "Sign-up is unavailable.");
    }
    let continuation = app.bff.bff().login_continuation(Some(&return_to));
    with_cookie(
        redirect(&continuation),
        &app.idp.start(&user.id, Some(&return_to)),
    )
}

/// Ends the IDP session, then returns to a same-origin `return_to` (from the
/// query or a form body) or answers 204.
async fn logout(app: Arc<App>, request: Request) -> Response {
    let from_query = query(request.uri(), "return_to").filter(|value| !value.is_empty());
    let (parts, form) = match read_form(request).await {
        Ok(form) => form,
        Err(response) => return *response,
    };
    let cleared = app.idp.end(&parts.headers);
    let requested = from_query.or_else(|| form.get("return_to").cloned());
    let return_to = safe(requested.as_deref(), "");
    let response = if return_to.is_empty() {
        let mut response = Response::new(axum::body::Body::empty());
        *response.status_mut() = StatusCode::NO_CONTENT;
        response
    } else {
        redirect(&return_to)
    };
    with_cookie(response, &cleared)
}

fn error_line(error: Option<&str>) -> String {
    error
        .map(|error| format!(r#"<p style="color:red">{}</p>"#, escape_html(error)))
        .unwrap_or_default()
}

fn login_page(return_to: &str, error: Option<&str>) -> String {
    let create_href = escape_html(&format!(
        "/create-account?return_to={}",
        encode_component(return_to)
    ));
    let return_to = escape_html(return_to);
    let error = error_line(error);
    format!(
        r#"<!doctype html>
<title>Sign in</title>
<h1>Sign in</h1>
{error}
<form method="post" action="/login">
  <input type="hidden" name="return_to" value="{return_to}">
  <p>
    <label>Username <input name="username" autocomplete="username" required></label>
  </p>
  <p>
    <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
  </p>
  <button type="submit">Sign in</button>
</form>
<p style="font-size:smaller">
  <a href="{create_href}">Create account</a> &middot;
  <a href="/forgot-password">Forgot password?</a>
</p>
<p style="font-size:smaller;color:#666">
  Demo credentials: <code>admin</code> / <code>password</code> or <code>user</code> / <code>password</code>
</p>"#
    )
}

fn create_account_page(app: &App, return_to: &str, error: Option<&str>) -> String {
    let sign_in_href = escape_html(&app.bff.bff().login_continuation(Some(return_to)));
    let return_to = escape_html(return_to);
    let error = error_line(error);
    format!(
        r#"<!doctype html>
<title>Create account</title>
<h1>Create your account</h1>
{error}
<form method="post" action="/create-account">
  <input type="hidden" name="return_to" value="{return_to}">
  <p>
    <label>Username <input name="username" autocomplete="username" required></label>
  </p>
  <p>
    <label>Name <input name="name" autocomplete="name"></label>
  </p>
  <p>
    <label>Email <input name="email" type="email" autocomplete="email"></label>
  </p>
  <p>
    <label>Password <input name="password" type="password" autocomplete="new-password" required></label>
  </p>
  <button type="submit">Create account</button>
</form>
<p style="font-size:smaller;color:#666">
  Already have an account? <a href="{sign_in_href}">Sign in</a>
</p>"#
    )
}
