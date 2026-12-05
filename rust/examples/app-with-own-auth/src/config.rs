//! Runtime configuration, read once from the environment and checked up
//! front so a typo fails at startup rather than on the first request.

use std::net::IpAddr;

use url::Url;

/// The example's settings. Every variable has a default matching the
/// companion examples' local ports, so `cargo run` works without setup.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// `PORT`: the port to listen on; `0` picks a free one. Default 8001.
    pub port: u16,
    /// `HOST`: the interface to bind. Default loopback.
    pub host: IpAddr,
    /// `PUBLIC_URL`: this app's public origin, also the OAuth2 issuer.
    /// Default `http://localhost:{PORT}`.
    pub public_url: String,
    /// `API_SERVICE_ORIGIN`: the `api-service` example's origin, whose
    /// redirect URI is registered. Default `http://localhost:8002`.
    pub api_service_origin: String,
    /// `EXTERNAL_APP_ORIGIN`: the `app-with-external-auth` example's
    /// origin, likewise registered. Default `http://localhost:8003`.
    pub external_app_origin: String,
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
            None => 8001,
            Some(raw) => raw.trim().parse().unwrap_or_else(|_| {
                problems.push(format!(
                    "PORT must be an integer from 0 to 65535, got {raw:?}"
                ));
                8001
            }),
        };
        let host = match read("HOST") {
            None => IpAddr::from([127, 0, 0, 1]),
            Some(raw) => raw.trim().parse().unwrap_or_else(|_| {
                problems.push(format!("HOST must be an IP address, got {raw:?}"));
                IpAddr::from([127, 0, 0, 1])
            }),
        };
        let mut origin = |name: &str, fallback: String| match read(name) {
            None => fallback,
            Some(raw) => match Url::parse(&raw) {
                Ok(url) if matches!(url.scheme(), "http" | "https") => {
                    url.origin().ascii_serialization()
                }
                _ => {
                    problems.push(format!("{name} must be an http(s) URL, got {raw:?}"));
                    fallback
                }
            },
        };
        let public_url = origin("PUBLIC_URL", format!("http://localhost:{port}"));
        let api_service_origin = origin("API_SERVICE_ORIGIN", "http://localhost:8002".to_owned());
        let external_app_origin = origin("EXTERNAL_APP_ORIGIN", "http://localhost:8003".to_owned());
        if problems.is_empty() {
            Ok(Self {
                port,
                host,
                public_url,
                api_service_origin,
                external_app_origin,
            })
        } else {
            Err(problems)
        }
    }
}
