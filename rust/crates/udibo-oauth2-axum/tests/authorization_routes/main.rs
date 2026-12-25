//! The authorization server's axum routes, driven through `tower::ServiceExt`
//! over the in-memory context.

#[cfg(feature = "authorization")]
mod cases;
