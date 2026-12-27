use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::{Deserialize, Serialize};

use super::{CryptoError, SignatureAlgorithm};

/// A JSON Web Key (RFC 7517) with the members the supported key types use.
/// Binary members hold base64url without padding.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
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

// The typed wire representation can carry private key members.
impl std::fmt::Debug for Jwk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Jwk")
            .field("kty", &self.kty)
            .field("alg", &self.alg)
            .finish_non_exhaustive()
    }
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

/// The uncompressed SEC1 point of an EC key on `curve`.
pub(crate) fn sec1_point<const N: usize>(jwk: &Jwk, curve: &str) -> Result<Vec<u8>, CryptoError> {
    jwk.expect_type("EC", Some(curve))?;
    let x = fixed::<N>(jwk.x.as_ref())?;
    let y = fixed::<N>(jwk.y.as_ref())?;
    let mut point = Vec::with_capacity(1 + 2 * N);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Ok(point)
}

/// Checks that `jwk` is an AKP key of `algorithm`.
pub(crate) fn ml_dsa_jwk(algorithm: SignatureAlgorithm, jwk: &Jwk) -> Result<(), CryptoError> {
    jwk.expect_type("AKP", None)?;
    if jwk.alg.as_deref() != Some(algorithm.as_str()) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(())
}

/// The RFC 7638 SHA-256 thumbprint of `jwk`, base64url without padding.
/// Only the key type's required public members are hashed.
///
/// # Errors
///
/// [`CryptoError::InvalidKey`] for a key type other than `AKP`, `EC`, `OKP`
/// or `RSA`, or a required member that is missing or not a string.
pub(crate) fn jwk_thumbprint(
    jwk: &serde_json::Map<String, serde_json::Value>,
) -> Result<String, CryptoError> {
    let members: &[&str] = match jwk.get("kty").and_then(serde_json::Value::as_str) {
        Some("AKP") => &["alg", "kty", "pub"],
        Some("EC") => &["crv", "kty", "x", "y"],
        Some("OKP") => &["crv", "kty", "x"],
        Some("RSA") => &["e", "kty", "n"],
        _ => return Err(CryptoError::InvalidKey),
    };
    let mut canonical = String::from("{");
    for (index, member) in members.iter().enumerate() {
        let value = jwk
            .get(*member)
            .and_then(serde_json::Value::as_str)
            .ok_or(CryptoError::InvalidKey)?;
        if index > 0 {
            canonical.push(',');
        }
        canonical.push_str(&format!("\"{member}\":"));
        canonical.push_str(&serde_json::Value::from(value).to_string());
    }
    canonical.push('}');
    Ok(super::base64url_encode(&super::sha256(
        canonical.as_bytes(),
    )))
}
