//! The app's routes, one module per page.

pub(crate) mod account;
pub(crate) mod api;
pub(crate) mod authorize;
pub(crate) mod consent;
pub(crate) mod device;
pub(crate) mod password;
pub(crate) mod verify_email;

use std::collections::HashMap;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::get;
use http::header::{CONTENT_TYPE, LOCATION, SET_COOKIE};
use http::{HeaderValue, StatusCode};
use udibo_oauth2::url::{SafeReturnToOptions, safe_return_to};
use udibo_oauth2_axum::authorization::AuthorizationRoutes;

use crate::App;
use crate::html::escape_html;
use crate::server::ISSUER_SESSION;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

pub(crate) fn router(app: &Arc<App>) -> Result<axum::Router, BoxError> {
    let oauth2 = AuthorizationRoutes::new(app.server.clone())
        .with_authorize(
            authorize::SignIn(app.clone()),
            Some(Arc::new(authorize::Approval(app.clone()))),
        )
        .with_device_authorization()
        .router();
    let bind_issuer_session = {
        let app = app.clone();
        move |request: Request, next: Next| {
            let session = app.idp.session_id(request.headers());
            async move { ISSUER_SESSION.scope(session, next.run(request)).await }
        }
    };
    let oauth2 = oauth2.layer(middleware::from_fn({
        let bind = bind_issuer_session.clone();
        move |request: Request, next: Next| {
            let bind = bind.clone();
            async move {
                if request.uri().path().ends_with("/authorize") {
                    bind(request, next).await
                } else {
                    next.run(request).await
                }
            }
        }
    }));
    let router = axum::Router::new()
        .route(
            "/",
            get(|| async { page(StatusCode::OK, include_str!("../home.html").to_owned()) }),
        )
        .merge(account::router(app))
        .merge(password::router(app))
        .merge(verify_email::router(app))
        .merge(consent::router(app))
        .merge(device::router(app).layer(middleware::from_fn(bind_issuer_session)))
        .nest("/oauth2", oauth2)
        .merge(api::router(app)?);
    Ok(app.bff.mount(router))
}

/// An HTML page.
pub(crate) fn page(status: StatusCode, html: String) -> Response {
    let mut response = Response::new(Body::from(html));
    *response.status_mut() = status;
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=UTF-8"),
    );
    response
}

/// A `302` to `location`.
pub(crate) fn redirect(location: &str) -> Response {
    let mut response = Response::new(Body::empty());
    *response.status_mut() = StatusCode::FOUND;
    if let Ok(location) = HeaderValue::from_str(location) {
        response.headers_mut().insert(LOCATION, location);
    }
    response
}

/// `response` with a `Set-Cookie` added.
pub(crate) fn with_cookie(mut response: Response, cookie: &str) -> Response {
    if let Ok(cookie) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(SET_COOKIE, cookie);
    }
    response
}

/// `value` when it is a same-origin path, else `fallback`.
pub(crate) fn safe(value: Option<&str>, fallback: &str) -> String {
    safe_return_to(value, fallback, &SafeReturnToOptions::default()).to_owned()
}

/// The fields of a form body, keeping the first of a repeated name;
/// empty for any other body.
pub(crate) fn form(headers: &http::HeaderMap, body: &[u8]) -> HashMap<String, String> {
    let is_form = headers
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.contains("form"));
    if !is_form {
        return HashMap::new();
    }
    let mut fields = HashMap::new();
    for (name, value) in url::form_urlencoded::parse(body).into_owned() {
        fields.entry(name).or_insert(value);
    }
    fields
}

/// The most bytes a form body may have.
const MAX_FORM_BYTES: usize = 64 * 1024;

/// The request body, or a `413` when it is over [`MAX_FORM_BYTES`].
pub(crate) async fn read_body(body: Body) -> Result<bytes::Bytes, Box<Response>> {
    axum::body::to_bytes(body, MAX_FORM_BYTES)
        .await
        .map_err(|_| {
            Box::new(page(
                StatusCode::PAYLOAD_TOO_LARGE,
                "Request too large".to_owned(),
            ))
        })
}

/// A field of `form`, or empty.
pub(crate) fn field<'a>(form: &'a HashMap<String, String>, name: &str) -> &'a str {
    form.get(name).map_or("", String::as_str)
}

/// The query parameter `name` of `uri`.
pub(crate) fn query(uri: &http::Uri, name: &str) -> Option<String> {
    url::form_urlencoded::parse(uri.query().unwrap_or_default().as_bytes())
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.into_owned())
}

pub(crate) type Form = (http::request::Parts, HashMap<String, String>);

pub(crate) async fn read_form(request: Request) -> Result<Form, Box<Response>> {
    let (parts, body) = request.into_parts();
    let bytes = read_body(body).await?;
    let fields = form(&parts.headers, &bytes);
    Ok((parts, fields))
}

pub(crate) fn error_line(error: Option<&str>) -> String {
    error
        .map(|error| format!(r#"<p style="color:red">{}</p>"#, escape_html(error)))
        .unwrap_or_default()
}
