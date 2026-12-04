use std::error::Error as StdError;
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::secret::SecretString;

/// An OAuth 2.0 client as the framework reads it. Implement it on your own
/// client type, which holds whatever else your application needs (a name,
/// secret hashes, token lifetimes).
///
/// Only [`id`](Self::id) is required; each other method's default is what the
/// TypeScript package does when the field is omitted.
pub trait Client {
    /// The unique client identifier.
    fn id(&self) -> &str;

    /// The grant type identifiers this client may use, such as
    /// `authorization_code`, `client_credentials` or
    /// `urn:ietf:params:oauth:grant-type:device_code`. A request for a grant
    /// not listed is refused. Defaults to none.
    fn grants(&self) -> &[String] {
        &[]
    }

    /// The redirect URIs the authorization code flow may send the browser to.
    ///
    /// An entry is a literal, compared by exact string match (RFC 6749 section
    /// 3.1.2.3), and a literal on a loopback IP host (`127.0.0.1` or `[::1]`)
    /// also matches any port (RFC 8252 section 7.3). An entry with a `*` is a
    /// pattern: one `*` in the leftmost host label, `https` only, over one
    /// registrable domain. A pattern is inert unless the server can check
    /// public suffixes. A request may omit `redirect_uri` only when the list
    /// holds exactly one literal. Defaults to none, which authorizes no
    /// redirect.
    fn redirect_uris(&self) -> &[String] {
        &[]
    }

    /// Where the browser may go after an RP-initiated logout (OpenID Connect
    /// RP-Initiated Logout 1.0 section 2), by exact string match only. Defaults
    /// to none: logout still ends the session and answers directly.
    fn post_logout_redirect_uris(&self) -> &[String] {
        &[]
    }

    /// Whether every token request from this client must carry a DPoP proof
    /// (RFC 9449 section 5.2), so it never receives a bearer token. Defaults to
    /// `false`.
    fn dpop_bound_access_tokens(&self) -> bool {
        false
    }

    /// The algorithm this client's ID tokens are signed with
    /// (`id_token_signed_response_alg`). `None`, the default, uses the
    /// signing key provider's default key.
    fn id_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        None
    }

    /// The algorithm this client's JWT access tokens are signed with. `None`,
    /// the default, uses the signing key provider's default key.
    fn access_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        None
    }

    /// Whether this client's access tokens are signed JWTs, the default, or
    /// opaque strings resolved through introspection.
    fn access_token_format(&self) -> AccessTokenFormat {
        AccessTokenFormat::Jwt
    }
}

/// How a client's access tokens are issued.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AccessTokenFormat {
    /// Signed `at+jwt` access tokens (RFC 9068).
    #[default]
    Jwt,
    /// Random opaque access tokens, resolved through introspection.
    Opaque,
}

impl AccessTokenFormat {
    /// The format's name: `jwt` or `opaque`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Jwt => "jwt",
            Self::Opaque => "opaque",
        }
    }
}

/// The client credentials a request presented.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientCredentials {
    /// The client identifier.
    pub client_id: String,
    /// The client secret, present only for confidential clients.
    pub client_secret: Option<SecretString>,
}

/// A JWS algorithm the authorization server signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum SigningAlgorithm {
    /// ECDSA with P-256 and SHA-256, the default.
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256 and a key of at least 2048 bits.
    Rs256,
    /// ML-DSA-44 (FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (FIPS 204).
    MlDsa65,
    /// ML-DSA-87 (FIPS 204).
    MlDsa87,
}

impl SigningAlgorithm {
    /// Every signing algorithm, in the TypeScript `SIGNING_ALGORITHMS` order.
    pub const ALL: &'static [Self] = &[
        Self::Es256,
        Self::Rs256,
        Self::MlDsa44,
        Self::MlDsa65,
        Self::MlDsa87,
    ];

    /// The JOSE `alg` name, such as `ES256` or `ML-DSA-44`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
            Self::MlDsa87 => "ML-DSA-87",
        }
    }
}

impl fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The error [`SigningAlgorithm::from_str`] returns for a name it does not
/// support.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownSigningAlgorithm;

impl fmt::Display for UnknownSigningAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("unsupported signing algorithm")
    }
}

impl StdError for UnknownSigningAlgorithm {}

impl FromStr for SigningAlgorithm {
    type Err = UnknownSigningAlgorithm;

    /// Parses a JOSE `alg` name, case-sensitively.
    fn from_str(alg: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .iter()
            .copied()
            .find(|candidate| candidate.as_str() == alg)
            .ok_or(UnknownSigningAlgorithm)
    }
}

impl Serialize for SigningAlgorithm {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for SigningAlgorithm {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let alg = String::deserialize(deserializer)?;
        alg.parse()
            .map_err(|_| serde::de::Error::custom("unsupported signing algorithm"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Minimal;

    impl Client for Minimal {
        fn id(&self) -> &str {
            "minimal"
        }
    }

    #[test]
    fn defaults_match_an_omitted_typescript_field() {
        let client = Minimal;
        assert_eq!(client.id(), "minimal");
        assert!(client.grants().is_empty());
        assert!(client.redirect_uris().is_empty());
        assert!(client.post_logout_redirect_uris().is_empty());
        assert!(!client.dpop_bound_access_tokens());
        assert_eq!(client.id_token_signed_response_alg(), None);
        assert_eq!(client.access_token_signed_response_alg(), None);
        assert_eq!(client.access_token_format(), AccessTokenFormat::Jwt);
    }

    #[test]
    fn signing_algorithms_round_trip_their_jose_names() {
        let names = ["ES256", "RS256", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
        for (&alg, name) in SigningAlgorithm::ALL.iter().zip(names) {
            assert_eq!(alg.as_str(), name);
            assert_eq!(name.parse(), Ok(alg));
            assert_eq!(serde_json::to_string(&alg).unwrap(), format!("\"{name}\""));
        }
        for name in ["es256", "EdDSA", "HS256", "none", ""] {
            assert_eq!(
                name.parse::<SigningAlgorithm>(),
                Err(UnknownSigningAlgorithm)
            );
        }
        assert!(serde_json::from_str::<SigningAlgorithm>("\"EdDSA\"").is_err());
    }

    #[test]
    fn access_token_formats_serialize_in_lowercase() {
        assert_eq!(
            serde_json::to_string(&AccessTokenFormat::Opaque).unwrap(),
            "\"opaque\""
        );
        assert_eq!(AccessTokenFormat::default().as_str(), "jwt");
    }
}
