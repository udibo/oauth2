//! Runtime configuration, read once from the environment and checked up
//! front so a typo fails at startup rather than on the first request.

use std::net::IpAddr;

use url::Url;

/// The example's settings. Every variable has a default that pairs this
/// app with the local `app-with-own-auth` (as the identity provider) and
/// `api-service` examples, so `cargo run` works without setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `PORT`: the port to listen on; `0` picks a free one. Default 8003.
    pub port: u16,
    /// `HOST`: the interface to bind. Default loopback.
    pub host: IpAddr,
    /// `PUBLIC_URL`: this app's origin; `{PUBLIC_URL}/auth/callback` is the
    /// redirect URI. Default `http://localhost:{PORT}`.
    pub public_url: String,
    /// `IDP_BASE_URL`: the identity provider's origin. Default
    /// `http://localhost:8001`.
    pub idp_base_url: String,
    /// `IDP_CLIENT_ID`: the client this app is registered as. Default `spa`.
    pub idp_client_id: String,
    /// `IDP_CLIENT_SECRET`: that client's secret. Default `spa-secret`.
    pub idp_client_secret: String,
    /// `API_SERVICE_URL`: the separate API `/remote-api/*` forwards to.
    /// Default `http://localhost:8002/api`.
    pub api_service_url: String,
}

impl Config {
    /// Reads the settings through `lookup` (such as `std::env::var`).
    ///
    /// # Errors
    ///
    /// Every malformed variable, described.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, Vec<String>> {
        let mut problems = Vec::new();
        let read = |name: &str| lookup(name).filter(|value| !value.trim().is_empty());
        let port = match read("PORT") {
            None => 8003,
            Some(raw) => raw.trim().parse().unwrap_or_else(|_| {
                problems.push(format!(
                    "PORT must be an integer from 0 to 65535, got {raw:?}"
                ));
                8003
            }),
        };
        let host = match read("HOST") {
            None => IpAddr::from([127, 0, 0, 1]),
            Some(raw) => raw.trim().parse().unwrap_or_else(|_| {
                problems.push(format!("HOST must be an IP address, got {raw:?}"));
                IpAddr::from([127, 0, 0, 1])
            }),
        };
        let mut url = |name: &str, fallback: String, origin_only: bool| match read(name) {
            None => fallback,
            Some(raw) => match Url::parse(raw.trim()) {
                Ok(url) if matches!(url.scheme(), "http" | "https") => {
                    if origin_only {
                        url.origin().ascii_serialization()
                    } else {
                        url.as_str().trim_end_matches('/').to_owned()
                    }
                }
                _ => {
                    problems.push(format!("{name} must be an http(s) URL, got {raw:?}"));
                    fallback
                }
            },
        };
        let public_url = url("PUBLIC_URL", format!("http://localhost:{port}"), true);
        let idp_base_url = url("IDP_BASE_URL", "http://localhost:8001".to_owned(), true);
        let api_service_url = url(
            "API_SERVICE_URL",
            "http://localhost:8002/api".to_owned(),
            false,
        );
        let idp_client_id = read("IDP_CLIENT_ID").unwrap_or_else(|| "spa".to_owned());
        let idp_client_secret =
            read("IDP_CLIENT_SECRET").unwrap_or_else(|| "spa-secret".to_owned());
        if problems.is_empty() {
            Ok(Self {
                port,
                host,
                public_url,
                idp_base_url,
                idp_client_id,
                idp_client_secret,
                api_service_url,
            })
        } else {
            Err(problems)
        }
    }
}
