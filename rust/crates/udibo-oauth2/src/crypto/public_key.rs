//! Public-key signatures over raw bytes, for protocols that are not JOSE,
//! such as WebAuthn assertions.

use std::fmt;

use serde_json::{Map, Value};

use super::jwk::{self, Jwk};
use super::{Active, Provider, SignatureAlgorithm};

/// A signature algorithm a [`VerifyingKey`] verifies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PublicKeyAlgorithm {
    /// ECDSA on P-256 with SHA-256. Signatures are the 64-byte `r || s`
    /// form, as in JOSE, not ASN.1 DER.
    Es256,
    /// RSASSA-PKCS1-v1_5 with SHA-256; the modulus must be 2048 to 8192 bits.
    Rs256,
    /// Ed25519.
    EdDsa,
    /// ML-DSA-44 (FIPS 204), pure, with an empty context.
    MlDsa44,
    /// ML-DSA-65 (FIPS 204), pure, with an empty context.
    MlDsa65,
    /// ML-DSA-87 (FIPS 204), pure, with an empty context.
    MlDsa87,
}

impl PublicKeyAlgorithm {
    fn signature_algorithm(self) -> SignatureAlgorithm {
        match self {
            Self::Es256 => SignatureAlgorithm::Es256,
            Self::Rs256 => SignatureAlgorithm::Rs256,
            Self::EdDsa => SignatureAlgorithm::EdDsa,
            Self::MlDsa44 => SignatureAlgorithm::MlDsa44,
            Self::MlDsa65 => SignatureAlgorithm::MlDsa65,
            Self::MlDsa87 => SignatureAlgorithm::MlDsa87,
        }
    }

    /// The JOSE `alg` name.
    pub fn as_str(self) -> &'static str {
        self.signature_algorithm().as_str()
    }
}

/// A JWK that is not a valid public key of the algorithm it was read as.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct InvalidKeyError;

impl fmt::Display for InvalidKeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid public key")
    }
}

impl std::error::Error for InvalidKeyError {}

const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 8192;

fn rsa_modulus_bits(jwk: &Jwk) -> Option<usize> {
    let n = jwk::member(jwk.n.as_ref()).ok()?;
    let start = n.iter().position(|byte| *byte != 0)?;
    let first = n.get(start)?;
    let whole = n.len().checked_sub(start)?.checked_sub(1)?.checked_mul(8)?;
    whole.checked_add(8 - first.leading_zeros() as usize)
}

fn parse_jwk(
    algorithm: PublicKeyAlgorithm,
    jwk: &Map<String, Value>,
) -> Result<Jwk, InvalidKeyError> {
    let jwk: Jwk =
        serde_json::from_value(Value::Object(jwk.clone())).map_err(|_| InvalidKeyError)?;
    if algorithm == PublicKeyAlgorithm::Rs256
        && !rsa_modulus_bits(&jwk).is_some_and(|bits| (RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bits))
    {
        return Err(InvalidKeyError);
    }
    Ok(jwk)
}

/// A public key that verifies one [`PublicKeyAlgorithm`] over raw bytes, on
/// the crate's crypto backend.
///
/// ```
/// use serde_json::json;
/// use udibo_oauth2::crypto::{PublicKeyAlgorithm, VerifyingKey};
/// use base64::Engine as _;
///
/// let jwk = json!({
///     "kty": "OKP",
///     "crv": "Ed25519",
///     "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
/// });
/// let key = VerifyingKey::from_jwk(PublicKeyAlgorithm::EdDsa, jwk.as_object().unwrap())?;
/// let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(
///     "5VZDAMNgrHKQhuLMgG6CioSHfx645dl02HPgZSJJAVVfuIIVkKM7rMYeOXAc-bRr0lv18FlbviRlUUFDjnoQCw",
/// )?;
/// assert!(key.verify(b"", &signature));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct VerifyingKey {
    algorithm: PublicKeyAlgorithm,
    key: <Active as Provider>::VerifyingKey,
}

impl fmt::Debug for VerifyingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifyingKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

impl VerifyingKey {
    /// Reads a public JWK as a key for `algorithm`. Private members, if
    /// present, are ignored; an `alg` member must name `algorithm`.
    ///
    /// # Errors
    ///
    /// [`InvalidKeyError`] when the JWK is not a valid public key of
    /// `algorithm`'s type: a point off the curve, a wrong length, or an RSA
    /// modulus outside 2048 to 8192 bits.
    pub fn from_jwk(
        algorithm: PublicKeyAlgorithm,
        jwk: &Map<String, Value>,
    ) -> Result<Self, InvalidKeyError> {
        let jwk = parse_jwk(algorithm, jwk)?;
        let key = Active::verifying_key_from_jwk(algorithm.signature_algorithm(), &jwk)
            .map_err(|_| InvalidKeyError)?;
        Ok(Self { algorithm, key })
    }

    /// The algorithm this key verifies.
    pub fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    /// Whether `signature` is a valid signature of `data` under this key.
    /// ES256 signatures are the 64-byte `r || s` form.
    pub fn verify(&self, data: &[u8], signature: &[u8]) -> bool {
        Active::verify(&self.key, data, signature)
    }
}

/// A private key for test tooling, such as a software WebAuthn
/// authenticator. `Debug` shows only the algorithm, and the private key
/// cannot be exported.
#[cfg(any(test, feature = "test-keys"))]
#[cfg_attr(docsrs, doc(cfg(feature = "test-keys")))]
pub struct PrivateKey {
    algorithm: PublicKeyAlgorithm,
    key: <Active as Provider>::SigningKey,
}

#[cfg(any(test, feature = "test-keys"))]
impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PrivateKey")
            .field("algorithm", &self.algorithm)
            .finish_non_exhaustive()
    }
}

#[cfg(any(test, feature = "test-keys"))]
impl PrivateKey {
    /// A new random key. RS256 keys are 2048-bit.
    ///
    /// # Errors
    ///
    /// [`InvalidKeyError`] when the backend cannot generate keys for
    /// `algorithm`: RS256 with RustCrypto only.
    pub fn generate(algorithm: PublicKeyAlgorithm) -> Result<Self, InvalidKeyError> {
        let key = Active::generate_signing_key(algorithm.signature_algorithm())
            .map_err(|_| InvalidKeyError)?;
        Ok(Self { algorithm, key })
    }

    /// The algorithm this key signs with.
    pub fn algorithm(&self) -> PublicKeyAlgorithm {
        self.algorithm
    }

    /// Signs `data`. ES256 signatures are the 64-byte `r || s` form.
    ///
    /// # Errors
    ///
    /// [`InvalidKeyError`] when the backend fails to sign.
    pub fn sign(&self, data: &[u8]) -> Result<Vec<u8>, InvalidKeyError> {
        Active::sign(&self.key, data).map_err(|_| InvalidKeyError)
    }

    /// The public JWK, holding only key material.
    pub fn public_jwk(&self) -> Map<String, Value> {
        match serde_json::to_value(Active::public_jwk(&self.key)) {
            Ok(Value::Object(map)) => map,
            _ => Map::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn object(value: Value) -> Map<String, Value> {
        match value {
            Value::Object(map) => map,
            _ => Map::new(),
        }
    }

    fn rsa_jwk(modulus_bytes: usize) -> Map<String, Value> {
        let mut n = vec![0xff; modulus_bytes];
        if let Some(last) = n.last_mut() {
            *last = 0xfd;
        }
        object(json!({ "kty": "RSA", "n": jwk::encode(&n), "e": "AQAB" }))
    }

    #[test]
    fn refuses_rsa_moduli_outside_2048_to_8192_bits() {
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::Rs256, &rsa_jwk(128)).is_err());
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::Rs256, &rsa_jwk(255)).is_err());
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::Rs256, &rsa_jwk(1025)).is_err());
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::Rs256, &rsa_jwk(256)).is_ok());
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::Rs256, &rsa_jwk(1024)).is_ok());
    }

    #[test]
    fn refuses_a_point_off_the_curve_and_a_key_of_another_type() {
        let off_curve = object(json!({
            "kty": "EC",
            "crv": "P-256",
            "x": jwk::encode(&[1; 32]),
            "y": jwk::encode(&[2; 32]),
        }));
        assert_eq!(
            VerifyingKey::from_jwk(PublicKeyAlgorithm::Es256, &off_curve).err(),
            Some(InvalidKeyError)
        );
        let ed25519 = object(json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo",
        }));
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::Es256, &ed25519).is_err());
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::EdDsa, &ed25519).is_ok());
        let mut labelled = ed25519.clone();
        labelled.insert("alg".into(), json!("ES256"));
        assert!(VerifyingKey::from_jwk(PublicKeyAlgorithm::EdDsa, &labelled).is_err());
    }

    #[cfg(feature = "test-keys")]
    #[test]
    fn signs_and_verifies_every_algorithm_the_backend_can_generate() {
        let algorithms = [
            PublicKeyAlgorithm::Es256,
            PublicKeyAlgorithm::EdDsa,
            PublicKeyAlgorithm::MlDsa44,
            PublicKeyAlgorithm::MlDsa65,
            PublicKeyAlgorithm::MlDsa87,
        ];
        for algorithm in algorithms {
            let private = PrivateKey::generate(algorithm).unwrap();
            assert_eq!(private.algorithm(), algorithm);
            assert_eq!(
                format!("{private:?}"),
                format!("PrivateKey {{ algorithm: {algorithm:?}, .. }}")
            );
            let public = VerifyingKey::from_jwk(algorithm, &private.public_jwk()).unwrap();
            let signature = private.sign(b"data").unwrap();
            if algorithm == PublicKeyAlgorithm::Es256 {
                assert_eq!(signature.len(), 64);
            }
            assert!(public.verify(b"data", &signature), "{algorithm:?}");
            assert!(!public.verify(b"other", &signature), "{algorithm:?}");
        }
    }
}
