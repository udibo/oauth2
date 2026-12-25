//! The resource server's axum layers and extractor, driven through
//! `tower::ServiceExt` over an in-memory token reader.

#[cfg(feature = "resource")]
mod cases;
