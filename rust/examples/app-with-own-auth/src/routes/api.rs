//! The protected API. The BFF's `protect` middleware turns the session
//! cookie into the session's access token and checks it against the
//! resource server in-process; each route then reads the token's context.

use std::sync::Arc;

use axum::body::Body;
use axum::middleware;
use axum::response::Response;
use axum::routing::get;
use http::HeaderValue;
use http::header::CONTENT_TYPE;
use serde_json::{Value, json};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2_axum::resource::Protected;

use crate::App;
use crate::server::Demo;

type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn json_response(value: &Value) -> Response {
    let mut response = Response::new(Body::from(value.to_string()));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response
}

pub(crate) fn router(app: &Arc<App>) -> Result<axum::Router, BoxError> {
    let protect = |scope: Option<&str>| -> Result<_, BoxError> {
        let scope = scope.map(str::parse::<BasicScope>).transpose()?;
        Ok(middleware::from_fn(
            app.bff.protect(app.resource.clone(), scope),
        ))
    };
    Ok(axum::Router::new()
        .route(
            "/api/me",
            get(|Protected(token): Protected<Demo>| async move {
                json_response(&json!({
                    "message": "Any valid token.",
                    "sub": token.user().map(|user| user.id.clone()),
                    "client": token.client().id,
                    "scope": token.scope().map(ToString::to_string),
                }))
            })
            .layer(protect(None)?),
        )
        .route(
            "/api/write",
            get(|Protected(token): Protected<Demo>| async move {
                json_response(&json!({
                    "message": "Required scope: write.",
                    "sub": token.user().map(|user| user.id.clone()),
                    "scope": token.scope().map(ToString::to_string),
                }))
            })
            .layer(protect(Some("write"))?),
        )
        .route(
            "/api/admin",
            get(|Protected(token): Protected<Demo>| async move {
                json_response(&json!({
                    "message": "Required scope: admin.",
                    "sub": token.user().map(|user| user.id.clone()),
                    "scope": token.scope().map(ToString::to_string),
                }))
            })
            .layer(protect(Some("admin"))?),
        ))
}
