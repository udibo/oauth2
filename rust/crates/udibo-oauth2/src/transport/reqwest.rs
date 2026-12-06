//! [`ReqwestHttpClient`], the [`HttpClient`] the `reqwest` feature provides.

use std::error::Error as StdError;
use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use bytes::{Bytes, BytesMut};
use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use super::{HttpClient, HttpError, HttpLimits, is_public_address};

/// An [`HttpClient`] over [reqwest](https://docs.rs/reqwest) with rustls,
/// HTTP/1.1 and HTTP/2, that keeps the [module](super)'s guarantees: it never
/// follows a redirect, applies [`HttpLimits::timeout`] to the whole exchange
/// and stops reading past [`HttpLimits::max_response_bytes`].
///
/// By default it refuses private networks: a host written as a private
/// address is refused before anything is sent, and a name is resolved and
/// connected to only through its public addresses (see
/// [`is_public_address`]), so a name that resolves only to private ones is
/// refused too. Both answer [`HttpError::Refused`]. Allow them with
/// [`ReqwestHttpClientBuilder::allow_private_network`] for development, or
/// for an authorization server reached on a private network.
///
/// It ignores proxy environment variables, so a request goes to the host
/// its URL names. Certificates are checked by the operating system's
/// verifier. Use it inside a Tokio runtime.
///
/// ```no_run
/// # fn main() -> Result<(), udibo_oauth2::transport::HttpError> {
/// use udibo_oauth2::transport::ReqwestHttpClient;
///
/// let public_only = ReqwestHttpClient::new()?;
/// let local = ReqwestHttpClient::builder()
///     .allow_private_network(true)
///     .build()?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct ReqwestHttpClient {
    client: reqwest::Client,
    allow_private_network: bool,
}

/// Configures a [`ReqwestHttpClient`].
#[derive(Clone, Debug, Default)]
#[must_use]
pub struct ReqwestHttpClientBuilder {
    allow_private_network: bool,
}

impl ReqwestHttpClientBuilder {
    /// Whether requests may reach loopback, private and other non-public
    /// addresses. Off by default.
    pub fn allow_private_network(mut self, allow: bool) -> Self {
        self.allow_private_network = allow;
        self
    }

    /// Builds the client.
    ///
    /// # Errors
    ///
    /// [`HttpError::Transport`] when the TLS backend cannot start, such as
    /// when the platform certificate verifier is unavailable.
    pub fn build(self) -> Result<ReqwestHttpClient, HttpError> {
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy();
        if !self.allow_private_network {
            builder = builder.dns_resolver(Arc::new(PublicAddressResolver));
        }
        Ok(ReqwestHttpClient {
            client: builder.build().map_err(HttpError::transport)?,
            allow_private_network: self.allow_private_network,
        })
    }
}

impl ReqwestHttpClient {
    /// A client that refuses private networks.
    ///
    /// # Errors
    ///
    /// As [`ReqwestHttpClientBuilder::build`].
    pub fn new() -> Result<Self, HttpError> {
        Self::builder().build()
    }

    /// A builder for a client with other settings.
    pub fn builder() -> ReqwestHttpClientBuilder {
        ReqwestHttpClientBuilder::default()
    }

    fn check_address_literal(&self, url: &reqwest::Url) -> Result<(), HttpError> {
        if self.allow_private_network {
            return Ok(());
        }
        let address = match url.host() {
            Some(url::Host::Ipv4(address)) => IpAddr::V4(address),
            Some(url::Host::Ipv6(address)) => IpAddr::V6(address),
            Some(url::Host::Domain(_)) | None => return Ok(()),
        };
        if is_public_address(address) {
            Ok(())
        } else {
            Err(HttpError::Refused {
                reason: format!("{address} is not a public address"),
            })
        }
    }

    async fn exchange(
        &self,
        request: http::Request<Bytes>,
        limit: usize,
    ) -> Result<http::Response<Bytes>, HttpError> {
        let request = reqwest::Request::try_from(request).map_err(HttpError::transport)?;
        self.check_address_literal(request.url())?;
        let mut response = self.client.execute(request).await.map_err(classify)?;
        if response
            .content_length()
            .is_some_and(|length| length > limit as u64)
        {
            return Err(HttpError::ResponseTooLarge { limit });
        }
        let mut answer = http::Response::new(Bytes::new());
        *answer.status_mut() = response.status();
        *answer.version_mut() = response.version();
        *answer.headers_mut() = std::mem::take(response.headers_mut());
        let mut body = BytesMut::new();
        while let Some(chunk) = response.chunk().await.map_err(classify)? {
            if body.len().saturating_add(chunk.len()) > limit {
                return Err(HttpError::ResponseTooLarge { limit });
            }
            body.extend_from_slice(&chunk);
        }
        *answer.body_mut() = body.freeze();
        Ok(answer)
    }
}

#[async_trait]
impl HttpClient for ReqwestHttpClient {
    async fn send(
        &self,
        request: http::Request<Bytes>,
        limits: HttpLimits,
    ) -> Result<http::Response<Bytes>, HttpError> {
        tokio::time::timeout(
            limits.timeout,
            self.exchange(request, limits.max_response_bytes),
        )
        .await
        .map_err(|_elapsed| HttpError::Timeout)?
    }
}

fn classify(error: reqwest::Error) -> HttpError {
    let mut source: Option<&(dyn StdError + 'static)> = error.source();
    while let Some(cause) = source {
        if let Some(refused) = cause.downcast_ref::<NoPublicAddress>() {
            return HttpError::Refused {
                reason: refused.to_string(),
            };
        }
        source = cause.source();
    }
    HttpError::transport(error)
}

#[derive(Debug)]
struct NoPublicAddress {
    host: String,
}

impl fmt::Display for NoPublicAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} resolves to no public address", self.host)
    }
}

impl StdError for NoPublicAddress {}

struct PublicAddressResolver;

impl Resolve for PublicAddressResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let public: Vec<SocketAddr> = tokio::net::lookup_host((host.as_str(), 0))
                .await?
                .filter(|address| is_public_address(address.ip()))
                .collect();
            if public.is_empty() {
                return Err(Box::new(NoPublicAddress { host }) as Box<dyn StdError + Send + Sync>);
            }
            let addresses: Addrs = Box::new(public.into_iter());
            Ok(addresses)
        })
    }
}
