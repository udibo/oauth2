//! Email verification: the link from sign-up verifies the address only
//! from a session for the account it was sent for. Anyone else is asked to
//! sign in, and the link stays usable.

use std::sync::Arc;

use axum::extract::Request;
use axum::response::Response;
use axum::routing::get;
use http::StatusCode;
use udibo_oauth2_identity::service::VerifyEmailResult;

use super::{page, query};
use crate::App;
use crate::html::{encode_component, escape_html};

pub(crate) fn router(app: &Arc<App>) -> axum::Router {
    let app = app.clone();
    axum::Router::new().route(
        "/verify-email",
        get(move |request: Request| verify(app.clone(), request)),
    )
}

async fn verify(app: Arc<App>, request: Request) -> Response {
    let token = query(request.uri(), "token").unwrap_or_default();
    let session_user = app.idp.user_id(request.headers());
    let result = if token.is_empty() {
        Ok(VerifyEmailResult::Invalid)
    } else {
        app.identity
            .verify_email(&token, session_user.as_deref())
            .await
    };
    let here = request
        .uri()
        .path_and_query()
        .map_or_else(|| "/verify-email".to_owned(), ToString::to_string);
    let sign_in = format!("/login?return_to={}", encode_component(&here));
    match result {
        Ok(VerifyEmailResult::Success { .. }) => page(
            StatusCode::OK,
            outcome_page("Email verified", "Your email address is confirmed.", None),
        ),
        Ok(VerifyEmailResult::Expired) => page(
            StatusCode::BAD_REQUEST,
            outcome_page(
                "Verification link expired",
                "Verification links are single-use and expire after 24 hours. Sign in and request a fresh one.",
                None,
            ),
        ),
        Ok(VerifyEmailResult::SignInRequired) => page(
            StatusCode::UNAUTHORIZED,
            outcome_page(
                "Sign in to verify your email",
                "Sign in to the account this link was sent for, then open the link again.",
                Some(&sign_in),
            ),
        ),
        Ok(VerifyEmailResult::WrongAccount) => page(
            StatusCode::FORBIDDEN,
            outcome_page(
                "This link is for another account",
                "Sign in as the account this link was sent for, then open the link again.",
                Some(&sign_in),
            ),
        ),
        Ok(_) => page(
            StatusCode::BAD_REQUEST,
            outcome_page(
                "Verification link invalid",
                "This link is invalid or was already used.",
                None,
            ),
        ),
        Err(_) => page(
            StatusCode::INTERNAL_SERVER_ERROR,
            outcome_page(
                "Verification is unavailable",
                "Try the link again later.",
                None,
            ),
        ),
    }
}

fn outcome_page(title: &str, detail: &str, sign_in: Option<&str>) -> String {
    let sign_in = escape_html(sign_in.unwrap_or("/auth/login"));
    format!(
        r#"<!doctype html>
<title>{title}</title>
<h1>{title}</h1>
<p>{detail}</p>
<p><a href="{sign_in}">Sign in</a></p>"#
    )
}
