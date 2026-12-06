//! Shared fixtures for the fuzz targets.

use std::borrow::Cow;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::models::{Client, User};

/// A client type for targets that need an [`OAuth2Types`].
#[derive(Clone, Debug)]
pub struct FuzzClient(pub String);

impl Client for FuzzClient {
    fn id(&self) -> &str {
        &self.0
    }
}

/// A user type for targets that need an [`OAuth2Types`].
#[derive(Clone, Debug)]
pub struct FuzzUser(pub String);

impl User for FuzzUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }
}

/// The [`OAuth2Types`] the targets use.
#[derive(Clone, Debug)]
pub struct FuzzApp;

impl OAuth2Types for FuzzApp {
    type Client = FuzzClient;
    type User = FuzzUser;
}

/// The public half of `conformance/vectors/jws.json`'s `es256-a` key.
pub const ES256_PUBLIC_JWK: &str = r#"{"kty":"EC","crv":"P-256","x":"Uqak1t9cA0m8LgyPOQYuUrVr15iUCi9zSDtMdh0bYZw","y":"4vsz0fV_k5gJ1CKawxwJDAmtlkLlCuE3bHQ5PPjKspg","alg":"ES256","kid":"es256-a"}"#;
