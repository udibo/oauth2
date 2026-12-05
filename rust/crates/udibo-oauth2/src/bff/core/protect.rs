//! `Bff::protect`: one guard for an API that both the BFF's own frontend
//! (session cookie) and machine clients (bearer token) call.

use std::sync::Arc;

use bytes::Bytes;
use http::header::{AUTHORIZATION, HOST};
use http::request::Parts;
use http::{HeaderValue, Version};

use super::{
    Bff, CookieJar, Resolution, csrf_reject, error_json, finish, has_bearer,
    temporarily_unavailable,
};
use crate::error::{ErrorCode, OAuth2Error, error_response};
use crate::resource::{Authenticated, ResourceServer};
use crate::services::{Resolver, ResourceContext};
use crate::{OAuth2Types, Request, Response};

/// What [`Bff::protect`] decided.
#[derive(Debug)]
#[non_exhaustive]
pub enum Protected<T: OAuth2Types> {
    /// The request is authenticated: go on, adding `set_cookies` to the
    /// response, such as a session cookie a refresh rotated.
    Authenticated {
        /// What the resource server accepted.
        authenticated: Box<Authenticated<T>>,
        /// `Set-Cookie` headers for the response.
        set_cookies: Vec<HeaderValue>,
    },
    /// Answer with this response: the resource server's refusal (with its
    /// `WWW-Authenticate` challenge), a CSRF refusal, or a refresh that
    /// could not finish. It carries any cookie the BFF set, such as one
    /// clearing a session whose refresh was refused.
    Respond(Response),
}

impl Bff {
    /// Authenticates `request` against `resource`, accepting either an
    /// inbound `Authorization: Bearer` token, validated as sent, or, with
    /// none, the session's access token (refreshed near expiry). Unlike
    /// [`Bff::attach_token`] it leaves the request untouched.
    ///
    /// The session path is CSRF-checked as the rest of the BFF is. With
    /// `required_scope`, a token lacking it is refused `insufficient_scope`.
    ///
    /// Before either path resolves anything, a request whose target names
    /// another host than its `Host` header, or an HTTP/1 absolute-form
    /// target with no `Host` header, is refused `invalid_request`: the
    /// resolver would otherwise key its context on a host the client chose
    /// alone. HTTP/2 and later carry the host in `:authority`, which the
    /// server puts in the URI, so they need no `Host`.
    ///
    /// # Errors
    ///
    /// The session store's error.
    pub async fn protect<T, R>(
        &self,
        resource: &ResourceServer<T, R>,
        request: &Parts,
        required_scope: Option<&T::Scope>,
    ) -> Result<Protected<T>, OAuth2Error>
    where
        T: OAuth2Types,
        R: Resolver<T>,
        R::Context: ResourceContext<T>,
    {
        let inner = &self.inner;
        let jar = Arc::new(CookieJar::from_headers(&request.headers));
        if let Err(error) = check_authority(request) {
            return Ok(Protected::Respond(error_response(&error)));
        }
        let auth_request = if has_bearer(request) {
            body_less(request, request.headers.clone())
        } else {
            if inner.csrf.is_some()
                && jar.get(&inner.cookie_name).is_some()
                && !inner.csrf_header_ok(request)
            {
                return Ok(Protected::Respond(finish(&jar, csrf_reject())));
            }
            match self.resolve_session_entry(&jar).await? {
                Err(too_large) => {
                    return Ok(Protected::Respond(finish(
                        &jar,
                        error_json(&OAuth2Error::new(ErrorCode::Server, too_large.to_string())),
                    )));
                }
                Ok(Resolution::Unavailable) => {
                    return Ok(Protected::Respond(finish(&jar, temporarily_unavailable())));
                }
                Ok(Resolution::Active(entry)) => {
                    let mut headers = request.headers.clone();
                    let bearer =
                        format!("Bearer {}", entry.data.tokens.access_token.expose_secret());
                    headers.insert(
                        AUTHORIZATION,
                        HeaderValue::from_str(&bearer).map_err(OAuth2Error::unexpected)?,
                    );
                    body_less(request, headers)
                }
                Ok(Resolution::Anonymous) => {
                    let mut headers = http::HeaderMap::new();
                    if let Some(host) = request.headers.get(HOST) {
                        headers.insert(HOST, host.clone());
                    }
                    body_less(request, headers)
                }
            }
        };
        match resource.authenticate(&auth_request, required_scope).await {
            Ok(authenticated) => Ok(Protected::Authenticated {
                authenticated: Box::new(authenticated),
                set_cookies: jar.set_cookie_headers(),
            }),
            Err(error) => Ok(Protected::Respond(finish(&jar, error_response(&error)))),
        }
    }
}

fn check_authority(request: &Parts) -> Result<(), OAuth2Error> {
    let Some(authority) = request.uri.authority() else {
        return Ok(());
    };
    let Some(host) = request.headers.get(HOST) else {
        if request.version >= Version::HTTP_2 {
            return Ok(());
        }
        return Err(OAuth2Error::new(
            ErrorCode::InvalidRequest,
            "request target names a host but the request has no Host header",
        ));
    };
    let named = host.to_str().unwrap_or_default().to_ascii_lowercase();
    let target = authority.as_str().to_ascii_lowercase();
    let default_port = match request.uri.scheme_str() {
        Some("https") => "443",
        _ => "80",
    };
    let same = named == target
        || (authority.port().is_none() && named == format!("{target}:{default_port}"));
    if same {
        Ok(())
    } else {
        Err(OAuth2Error::new(
            ErrorCode::InvalidRequest,
            "request target names a different host than the Host header",
        ))
    }
}

fn body_less(request: &Parts, headers: http::HeaderMap) -> Request {
    let mut auth_request = http::Request::new(Bytes::new());
    *auth_request.method_mut() = request.method.clone();
    *auth_request.uri_mut() = request.uri.clone();
    *auth_request.version_mut() = request.version;
    *auth_request.headers_mut() = headers;
    auth_request
}
