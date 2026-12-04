use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::CryptoError;

/// A JSON Web Key (RFC 7517) with the members the supported key types use.
/// Binary members hold base64url without padding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Jwk {
    pub(crate) kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) alg: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) e: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) d: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) p: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) q: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dp: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) dq: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) qi: Option<String>,
    #[serde(default, rename = "pub", skip_serializing_if = "Option::is_none")]
    pub(crate) public: Option<String>,
    #[serde(default, rename = "priv", skip_serializing_if = "Option::is_none")]
    pub(crate) private: Option<String>,
}

pub(crate) fn encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Decodes a required binary member.
pub(crate) fn member(value: Option<&String>) -> Result<Vec<u8>, CryptoError> {
    let value = value.ok_or(CryptoError::InvalidKey)?;
    URL_SAFE_NO_PAD
        .decode(value)
        .map_err(|_| CryptoError::InvalidKey)
}

/// Decodes a required binary member of exactly `N` bytes.
pub(crate) fn fixed<const N: usize>(value: Option<&String>) -> Result<[u8; N], CryptoError> {
    member(value)?
        .try_into()
        .map_err(|_| CryptoError::InvalidKey)
}

impl Jwk {
    /// Checks `kty` and, for EC and OKP keys, `crv`.
    pub(crate) fn expect_type(&self, kty: &str, crv: Option<&str>) -> Result<(), CryptoError> {
        if self.kty != kty || (crv.is_some() && self.crv.as_deref() != crv) {
            return Err(CryptoError::InvalidKey);
        }
        Ok(())
    }

    /// Checks the optional `alg` member against the algorithm the key is used for.
    pub(crate) fn expect_alg(&self, alg: &str) -> Result<(), CryptoError> {
        match &self.alg {
            Some(value) if value != alg => Err(CryptoError::InvalidKey),
            _ => Ok(()),
        }
    }
}
