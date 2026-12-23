//! [`check_request_authority`], the check every framework adapter runs before
//! it hands a request to a server.

use http::Version;
use http::header::{HOST, HeaderValue};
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
/// A host name that ends in `.`, in the target or the `Host` header, is
/// refused, so a request reaches handlers and hooks with one spelling of its
/// host.
///
/// Servers here never build URLs from the request's host: the issuer and
/// resource origin come from configuration. The check keeps a request from
/// reaching handlers or hooks with a URL that disagrees with its `Host`.
///
/// # Errors
///
/// `invalid_request` when the two disagree, when a host name ends in `.`, or
/// when an HTTP/1 absolute-form target has no `Host` header.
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
    let named_host = request.headers.get(HOST).map(HeaderValue::as_bytes);
    let target_host = request.uri.authority().map(|a| a.as_str().as_bytes());
    if named_host.into_iter().chain(target_host).any(ends_in_a_dot) {
        return Err(OAuth2Error::new(
            ErrorCode::InvalidRequest,
            "request host ends in a dot",
        ));
    }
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

fn ends_in_a_dot(authority: &[u8]) -> bool {
    let mut parts = authority.rsplitn(2, |byte| *byte == b':');
    let host = match (parts.next(), parts.next()) {
        (Some(port), Some(host)) if port.iter().all(u8::is_ascii_digit) => host,
        _ => authority,
    };
    host.ends_with(b".") || host.to_ascii_lowercase().ends_with(b"%2e")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(target: &str, host: Option<&str>) -> Result<(), OAuth2Error> {
        let mut request = http::Request::get(target);
        if let Some(host) = host {
            request = request.header(HOST, host);
        }
        check_request_authority(&request.body(()).unwrap().into_parts().0)
    }

    #[test]
    fn a_host_name_that_ends_in_a_dot_is_refused() {
        for host in ["a.example.", "a.example.:8443", "A.EXAMPLE%2E", "."] {
            assert!(check("/token", Some(host)).is_err(), "{host}");
        }
        assert!(check("https://a.example./token", Some("a.example.")).is_err());
        assert!(check("https://a.example./token", Some("a.example")).is_err());
    }

    #[test]
    fn a_host_name_without_a_trailing_dot_is_accepted() {
        for host in [
            "a.example",
            "a.example:8443",
            "127.0.0.1:80",
            "[::1]",
            "[::1]:80",
        ] {
            assert!(check("/token", Some(host)).is_ok(), "{host}");
        }
        assert!(check("/token", None).is_ok());
        assert!(check("https://a.example/token", Some("a.example:443")).is_ok());
    }
}
