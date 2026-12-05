//! The resource server's axum layers and extractor, driven through
//! `tower::ServiceExt` over an in-memory token reader.

#[cfg(feature = "resource")]
mod cases;

#[cfg(not(feature = "resource"))]
use {
    axum as _, bytes as _, futures_executor as _, http as _, http_body_util as _, serde_json as _,
    tower as _, udibo_oauth2 as _, udibo_oauth2_axum as _, udibo_oauth2_testing as _,
};
