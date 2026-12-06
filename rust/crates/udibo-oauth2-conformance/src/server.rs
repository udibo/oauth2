//! The server harness: the authorization server and a protected resource
//! through the axum adapter, over in-memory stores, plus the control API
//! `conformance/HARNESS.md` defines.

mod build;
mod faults;
mod seed;

use std::convert::Infallible;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::response::{IntoResponse as _, Response};
use http::{Method, StatusCode};
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use tower::ServiceExt as _;

use self::build::{Built, build};
use self::seed::{DeviceDecision, Login, Seed};

const MAX_CONTROL_BODY_BYTES: usize = 1 << 20;

struct Harness {
    origin: String,
    current: Mutex<Option<Arc<Built>>>,
}

impl Harness {
    fn current(&self) -> Option<Arc<Built>> {
        self.current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn replace(&self, built: Option<Built>) {
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = built.map(Arc::new);
    }
}

/// The harness for a server listening at `origin`, which is the default
/// issuer. It starts unseeded: protocol requests answer `503` until the
/// first `POST /__conformance/reset`.
pub fn router(origin: String) -> Router {
    let harness = Arc::new(Harness {
        origin,
        current: Mutex::new(None),
    });
    Router::new().fallback(dispatch).with_state(harness)
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [(http::header::CONTENT_TYPE, "application/json")],
        body.to_string(),
    )
        .into_response()
}

fn control_error(status: StatusCode, message: impl Into<String>) -> Response {
    json_response(
        status,
        &json!({ "error": "invalid_request", "error_description": message.into() }),
    )
}

fn parse<T: DeserializeOwned>(body: &Value) -> Result<T, Box<Response>> {
    serde_json::from_value(body.clone())
        .map_err(|error| Box::new(control_error(StatusCode::BAD_REQUEST, error.to_string())))
}

async fn dispatch(State(harness): State<Arc<Harness>>, request: Request) -> Response {
    let path = request.uri().path().to_owned();
    if path == "/__conformance/info" {
        return json_response(
            StatusCode::OK,
            &json!({
                "language": "rust",
                "version": env!("CARGO_PKG_VERSION"),
                "features": [],
            }),
        );
    }
    if path.starts_with("/__conformance/") {
        return control(&harness, &path, request)
            .await
            .unwrap_or_else(|response| *response);
    }
    let Some(built) = harness.current() else {
        return json_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &json!({ "error": "not_seeded" }),
        );
    };
    let answer: Result<Response, Infallible> = built.router.clone().oneshot(request).await;
    match answer {
        Ok(response) => response,
        Err(never) => match never {},
    }
}

async fn control(
    harness: &Harness,
    path: &str,
    request: Request,
) -> Result<Response, Box<Response>> {
    if request.method() != Method::POST {
        return Err(Box::new(control_error(
            StatusCode::METHOD_NOT_ALLOWED,
            "control requests are POST",
        )));
    }
    let bytes = to_bytes(request.into_body(), MAX_CONTROL_BODY_BYTES)
        .await
        .map_err(|_| {
            Box::new(control_error(
                StatusCode::BAD_REQUEST,
                "could not read the body",
            ))
        })?;
    let body: Value = serde_json::from_slice(&bytes).map_err(|_| {
        Box::new(control_error(
            StatusCode::BAD_REQUEST,
            "the body must be JSON",
        ))
    })?;
    let no_content = || StatusCode::NO_CONTENT.into_response();
    let seeded = || {
        harness
            .current()
            .ok_or_else(|| Box::new(control_error(StatusCode::BAD_REQUEST, "reset first")))
    };
    match path {
        "/__conformance/reset" => {
            harness.replace(None);
            let seed: Seed = parse(&body)?;
            let built = build(seed, &harness.origin)
                .map_err(|error| Box::new(control_error(StatusCode::BAD_REQUEST, error)))?;
            harness.replace(Some(built));
            Ok(no_content())
        }
        "/__conformance/login" => {
            let built = seeded()?;
            built.set_login(parse::<Login>(&body)?);
            Ok(no_content())
        }
        "/__conformance/device" => {
            let built = seeded()?;
            built
                .decide_device(parse::<DeviceDecision>(&body)?)
                .await
                .map_err(|error| Box::new(control_error(StatusCode::BAD_REQUEST, error)))?;
            Ok(no_content())
        }
        "/__conformance/clock" => {
            let built = seeded()?;
            built
                .clock
                .apply(&body)
                .map_err(|error| Box::new(control_error(StatusCode::BAD_REQUEST, error)))?;
            Ok(json_response(
                StatusCode::OK,
                &json!({ "now": built.clock.seconds() }),
            ))
        }
        _ => Err(Box::new(control_error(
            StatusCode::NOT_FOUND,
            format!("no control route {path}"),
        ))),
    }
}
