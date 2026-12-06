//! The outbound HTTP the package sends: JWKS and discovery fetches, token
//! introspection, and the client's calls to an authorization server.
//!
//! Everything that calls out takes an [`HttpClient`], so an application
//! chooses the transport: the `reqwest` feature provides one
//! ([`ReqwestHttpClient`]), and any other client (a Cloudflare Workers
//! `fetch`, a client with mTLS or retries, a test double) works by
//! implementing the trait.
//!
//! An implementation must:
//!
//! - never follow a redirect: return the `3xx` response as it is, since the
//!   request may carry a credential or token that must not reach the host a
//!   `Location` names;
//! - give up once [`HttpLimits::timeout`] has passed, counting the connect
//!   and the whole body, and answer [`HttpError::Timeout`];
//! - stop reading a body past [`HttpLimits::max_response_bytes`] and answer
//!   [`HttpError::ResponseTooLarge`], whether or not it has a
//!   `Content-Length`.
//!
//! [`is_public_address`] is the address check an implementation applies when
//! its caller refuses private networks.

use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;

use crate::error::{ErrorCode, OAuth2Error};

#[cfg(feature = "reqwest")]
mod reqwest;
#[cfg(feature = "reqwest")]
#[cfg_attr(docsrs, doc(cfg(feature = "reqwest")))]
pub use self::reqwest::{ReqwestHttpClient, ReqwestHttpClientBuilder};

/// The deadline and response size one request is sent with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct HttpLimits {
    /// The wall-clock budget for the request, covering the connect, the
    /// response headers and the whole body.
    pub timeout: Duration,
    /// The largest response body, in bytes, to read.
    pub max_response_bytes: usize,
}

impl HttpLimits {
    /// Limits of `timeout` and `max_response_bytes`.
    pub fn new(timeout: Duration, max_response_bytes: usize) -> Self {
        Self {
            timeout,
            max_response_bytes,
        }
    }
}

/// Why an [`HttpClient`] could not return a response.
#[derive(Debug)]
#[non_exhaustive]
pub enum HttpError {
    /// The request did not complete before [`HttpLimits::timeout`].
    Timeout,
    /// The response body was larger than [`HttpLimits::max_response_bytes`].
    ResponseTooLarge {
        /// The limit the body passed.
        limit: usize,
    },
    /// The client refused to send the request, for example to a private
    /// address when private networks are not allowed.
    Refused {
        /// Why, for logs.
        reason: String,
    },
    /// The request could not be sent or its response could not be read.
    Transport(Box<dyn StdError + Send + Sync>),
}

impl HttpError {
    /// A transport failure caused by `source`.
    pub fn transport(source: impl StdError + Send + Sync + 'static) -> Self {
        Self::Transport(Box::new(source))
    }
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout => f.write_str("request timed out"),
            Self::ResponseTooLarge { limit } => write!(f, "response exceeded {limit} bytes"),
            Self::Refused { reason } => write!(f, "request refused: {reason}"),
            Self::Transport(source) => write!(f, "request failed: {source}"),
        }
    }
}

impl StdError for HttpError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match self {
            Self::Transport(source) => Some(&**source),
            _ => None,
        }
    }
}

/// Sends HTTP requests for the package. See the [module](self) for what an
/// implementation must guarantee.
///
/// The futures it returns must be `Send`. On `wasm32`, where a JavaScript
/// `fetch` future is not, wrap it in a `Send` adapter such as the `worker`
/// crate's `SendFuture`.
#[async_trait]
pub trait HttpClient: Send + Sync {
    /// Sends `request` within `limits` and returns the response, whatever
    /// its status, with its whole body.
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError>;
}

#[async_trait]
impl<C: HttpClient + ?Sized> HttpClient for std::sync::Arc<C> {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        (**self).send(request, limits).await
    }
}

/// Sends `request` and parses a `2xx` response as JSON, mapping every
/// failure to the error a token reader or client raises. `label` names the
/// call in error descriptions, such as `"jwks"`.
///
/// A transport failure, a timeout or a `5xx` is `temporarily_unavailable`, so
/// a down server is told apart from a refused token; a redirect, any other
/// status, a refused request, an oversized or non-JSON body is
/// `server_error`, a misconfiguration.
#[cfg_attr(
    not(feature = "resource"),
    expect(
        dead_code,
        reason = "only the token readers send through it until the client port"
    )
)]
pub(crate) async fn send_for_json(
    client: &(impl HttpClient + ?Sized),
    request: http::Request<Bytes>,
    limits: HttpLimits,
    label: &str,
) -> Result<serde_json::Value, OAuth2Error> {
    let response = match client.send(request, limits).await {
        Ok(response) => response,
        Err(error @ HttpError::ResponseTooLarge { .. }) => {
            return Err(too_large(label, limits).with_source(error));
        }
        Err(error @ HttpError::Refused { .. }) => {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                format!("{label} request was refused"),
            )
            .with_source(error));
        }
        Err(error) => {
            return Err(OAuth2Error::new(
                ErrorCode::TemporarilyUnavailable,
                format!("{label} request failed"),
            )
            .with_source(error));
        }
    };
    let status = response.status();
    if status.is_redirection() {
        return Err(OAuth2Error::new(
            ErrorCode::Server,
            format!("{label} request was redirected"),
        ));
    }
    if !status.is_success() {
        let code = if status.is_server_error() {
            ErrorCode::TemporarilyUnavailable
        } else {
            ErrorCode::Server
        };
        return Err(OAuth2Error::new(
            code,
            format!("{label} request failed (HTTP {})", status.as_u16()),
        ));
    }
    let body = response.into_body();
    if body.len() > limits.max_response_bytes {
        return Err(too_large(label, limits));
    }
    serde_json::from_slice(&body).map_err(|error| {
        OAuth2Error::new(ErrorCode::Server, format!("{label} response was not JSON"))
            .with_source(error)
    })
}

#[cfg_attr(
    not(feature = "resource"),
    expect(
        dead_code,
        reason = "only the token readers send through it until the client port"
    )
)]
fn too_large(label: &str, limits: HttpLimits) -> OAuth2Error {
    OAuth2Error::new(
        ErrorCode::Server,
        format!(
            "{label} response exceeded {} bytes",
            limits.max_response_bytes
        ),
    )
}

/// Whether `address` is publicly routable: not loopback, private (RFC 1918),
/// shared (RFC 6598), link-local, unique-local, multicast, unspecified,
/// documentation, benchmarking, 6to4 or another special-purpose range, as
/// `conformance/vectors/private-address.json` lists. An IPv4-mapped or NAT64
/// (`64:ff9b::/96`) IPv6 address is judged by the IPv4 address it carries.
///
/// An [`HttpClient`] that refuses private networks checks every address it
/// would connect to, after resolving the host, so a name that resolves to a
/// private address is refused too.
pub fn is_public_address(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(address: Ipv4Addr) -> bool {
    let [a, b, c, _] = address.octets();
    !(a == 0
        || a == 10
        || a == 127
        || (a == 100 && (64..128).contains(&b))
        || (a == 169 && b == 254)
        || (a == 172 && (16..32).contains(&b))
        || (a == 192 && b == 0 && c == 0)
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && (18..20).contains(&b))
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224)
}

fn is_public_v6(address: Ipv6Addr) -> bool {
    if let Some(v4) = address.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let segments = address.segments();
    let [s0, s1, ..] = segments;
    if s0 == 0x0064 && s1 == 0xff9b && segments[2..6] == [0, 0, 0, 0] {
        return is_public_v4(embedded_v4(segments[6], segments[7]));
    }
    let global_unicast = s0 & 0xe000 == 0x2000;
    global_unicast
        && s0 != 0x2002
        && !(s0 == 0x2001 && (s1 < 0x0200 || s1 == 0x0db8))
        && !(s0 == 0x3fff && s1 < 0x1000)
}

fn embedded_v4(high: u16, low: u16) -> Ipv4Addr {
    let [a, b] = high.to_be_bytes();
    let [c, d] = low.to_be_bytes();
    Ipv4Addr::new(a, b, c, d)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(address: &str) -> bool {
        is_public_address(address.parse().unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)))
    }

    #[test]
    fn refuses_every_non_public_ipv4_range() {
        for address in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.8",
            "192.0.2.1",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.7",
            "203.0.113.9",
            "192.88.99.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!public(address), "{address} should not be public");
        }
    }

    #[test]
    fn accepts_public_ipv4_addresses_beside_the_refused_ranges() {
        for address in [
            "1.1.1.1",
            "8.8.8.8",
            "11.0.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "126.255.255.255",
            "128.0.0.1",
            "169.253.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.0.1.1",
            "192.169.0.1",
            "198.17.255.255",
            "198.20.0.1",
            "223.255.255.255",
        ] {
            assert!(public(address), "{address} should be public");
        }
    }

    #[test]
    fn refuses_every_non_public_ipv6_range() {
        for address in [
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:c0a8:0101::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:0808:0808::1",
            "3fff::1",
        ] {
            assert!(!public(address), "{address} should not be public");
        }
    }

    #[test]
    fn accepts_public_ipv6_addresses_and_embedded_public_ipv4() {
        for address in [
            "2606:4700:4700::1111",
            "2001:200::1",
            "2a00:1450::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(public(address), "{address} should be public");
        }
    }

    #[test]
    fn errors_describe_themselves_and_expose_a_transport_source() {
        let io = std::io::Error::other("connection reset");
        let error = HttpError::transport(io);
        assert_eq!(error.to_string(), "request failed: connection reset");
        assert!(error.source().is_some());
        assert_eq!(HttpError::Timeout.to_string(), "request timed out");
        assert!(HttpError::Timeout.source().is_none());
        assert_eq!(
            HttpError::ResponseTooLarge { limit: 10 }.to_string(),
            "response exceeded 10 bytes"
        );
        assert_eq!(
            HttpError::Refused {
                reason: "private address 10.0.0.1".to_owned()
            }
            .to_string(),
            "request refused: private address 10.0.0.1"
        );
    }
}
