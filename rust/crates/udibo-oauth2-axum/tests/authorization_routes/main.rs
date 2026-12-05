//! The authorization server's axum routes, driven through `tower::ServiceExt`
//! over the in-memory context.

#[cfg(feature = "authorization")]
mod cases;

#[cfg(not(feature = "authorization"))]
use {
    axum as _, bytes as _, futures_executor as _, http as _, http_body_util as _, serde_json as _,
    tower as _, udibo_oauth2 as _, udibo_oauth2_axum as _, udibo_oauth2_testing as _,
};
