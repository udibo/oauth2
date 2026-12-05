//! [`check_request_authority`], the check every framework adapter runs before
//! it hands a request to a server.

use http::Version;
use http::header::HOST;
use http::request::Parts;

use crate::error::{ErrorCode, OAuth2Error};

/// Refuses a request whose target names another authority than its `Host`
/// header, as an HTTP/1 absolute-form target (`GET http://other/ HTTP/1.1`)
/// does, or an HTTP/1 absolute-form target sent with no `Host` header. Only
/// the host and port are compared, case-insensitively, never the scheme; a
/// `Host` that spells out the scheme's default port matches. A request whose
/// target has no authority (origin form) passes, and so does HTTP/2 or later
/// without `Host`, whose `:authority` is the target's.
///
/// Servers here never build URLs from the request's host: the issuer and
/// resource origin come from configuration. The check keeps a request from
/// reaching handlers or hooks with a URL that disagrees with its `Host`.
///
/// # Errors
///
/// `invalid_request` when the two disagree, or an HTTP/1 absolute-form
/// target has no `Host` header.
///
/// ```
/// use udibo_oauth2::authority::check_request_authority;
///
/// let (parts, ()) = http::Request::get("http://other.example/token")
///     .header("host", "auth.example.com")
///     .body(())
///     .unwrap()
///     .into_parts();
/// assert!(check_request_authority(&parts).is_err());
///
/// let (parts, ()) = http::Request::get("/token")
///     .header("host", "auth.example.com")
///     .body(())
///     .unwrap()
///     .into_parts();
/// assert!(check_request_authority(&parts).is_ok());
/// ```
pub fn check_request_authority(request: &Parts) -> Result<(), OAuth2Error> {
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
