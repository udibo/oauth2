use aes_gcm::aead::Aead as _;
use aes_gcm::{Aes256Gcm, Nonce};
use hmac::{EagerHash, Hmac, KeyInit, Mac};
use ml_dsa::{Keypair as _, MlDsa44, MlDsa65, MlDsa87, MlDsaParams};
use p256::ecdsa;
use rsa::BoxedUint;
use sha1::Sha1;
use sha2::{Digest as _, Sha256, Sha384, Sha512};
use subtle::ConstantTimeEq as _;

use super::jwk::{self, Jwk};
use super::{CryptoError, HashAlgorithm, Provider, SignatureAlgorithm};

/// The RustCrypto backend. RSA keys verify but never sign: the `rsa` crate's
/// private-key operations are open to the Marvin timing attack
/// (RUSTSEC-2023-0071).
#[derive(Debug)]
pub(crate) struct RustCrypto;

pub(crate) enum SigningKey {
    Es256(Box<ecdsa::SigningKey>),
    EdDsa(Box<ed25519_dalek::SigningKey>),
    MlDsa44(Box<ml_dsa::SigningKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::SigningKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::SigningKey<MlDsa87>>),
}

pub(crate) enum VerifyingKey {
    Es256(Box<ecdsa::VerifyingKey>),
    Es384(Box<p384::ecdsa::VerifyingKey>),
    Es512(Box<p521::ecdsa::VerifyingKey>),
    Rsa(Box<rsa::PublicKey>, SignatureAlgorithm),
    EdDsa(Box<ed25519_dalek::VerifyingKey>),
    MlDsa44(Box<ml_dsa::VerifyingKey<MlDsa44>>),
    MlDsa65(Box<ml_dsa::VerifyingKey<MlDsa65>>),
    MlDsa87(Box<ml_dsa::VerifyingKey<MlDsa87>>),
}

const RSA_MIN_BITS: usize = 2048;
const RSA_MAX_BITS: usize = 8192;

fn bit_len(bytes: &[u8]) -> usize {
    match bytes.iter().position(|b| *b != 0) {
        Some(start) => {
            let first = bytes.get(start).copied().unwrap_or(0);
            (bytes.len() - start - 1) * 8 + (8 - first.leading_zeros() as usize)
        }
        None => 0,
    }
}

fn biguint(bytes: &[u8]) -> Result<BoxedUint, CryptoError> {
    let bits = u32::try_from(bytes.len().max(1) * 8).map_err(|_| CryptoError::InvalidKey)?;
    BoxedUint::from_be_slice(bytes, bits).map_err(|_| CryptoError::InvalidKey)
}

fn ec_verifying_key(jwk: &Jwk) -> Result<ecdsa::VerifyingKey, CryptoError> {
    let point = sec1_point::<32>(jwk, "P-256")?;
    ecdsa::VerifyingKey::from_sec1_bytes(&point).map_err(|_| CryptoError::InvalidKey)
}

fn sec1_point<const N: usize>(jwk: &Jwk, curve: &str) -> Result<Vec<u8>, CryptoError> {
    jwk.expect_type("EC", Some(curve))?;
    let x = jwk::fixed::<N>(jwk.x.as_ref())?;
    let y = jwk::fixed::<N>(jwk.y.as_ref())?;
    let mut point = Vec::with_capacity(1 + 2 * N);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Ok(point)
}

fn rsa_verify(
    key: &rsa::PublicKey,
    algorithm: SignatureAlgorithm,
    data: &[u8],
    signature: &[u8],
) -> bool {
    macro_rules! verify_with {
        ($scheme:ident, $digest:ty) => {{
            let key = rsa::$scheme::VerifyingKey::<$digest>::new(key.clone());
            rsa::$scheme::Signature::try_from(signature)
                .is_ok_and(|signature| signature::Verifier::verify(&key, data, &signature).is_ok())
        }};
    }
    match algorithm {
        SignatureAlgorithm::Rs384 => verify_with!(pkcs1v15, Sha384),
        SignatureAlgorithm::Rs512 => verify_with!(pkcs1v15, Sha512),
        SignatureAlgorithm::Ps256 => verify_with!(pss, Sha256),
        SignatureAlgorithm::Ps384 => verify_with!(pss, Sha384),
        SignatureAlgorithm::Ps512 => verify_with!(pss, Sha512),
        _ => verify_with!(pkcs1v15, Sha256),
    }
}

fn ml_dsa_jwk(algorithm: SignatureAlgorithm, jwk: &Jwk) -> Result<(), CryptoError> {
    jwk.expect_type("AKP", None)?;
    if jwk.alg.as_deref() != Some(algorithm.as_str()) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(())
}

fn ml_dsa_signing<P: MlDsaParams>(seed: &[u8; 32]) -> Box<ml_dsa::SigningKey<P>> {
    Box::new(ml_dsa::SigningKey::<P>::from_seed(&(*seed).into()))
}

fn ml_dsa_verifying<P: MlDsaParams>(
    public: &[u8],
) -> Result<Box<ml_dsa::VerifyingKey<P>>, CryptoError> {
    let encoded = public.try_into().map_err(|_| CryptoError::InvalidKey)?;
    Ok(Box::new(ml_dsa::VerifyingKey::<P>::decode(encoded)))
}

fn ml_dsa_verify<P: MlDsaParams>(
    key: &ml_dsa::VerifyingKey<P>,
    data: &[u8],
    signature: &[u8],
) -> bool {
    let Ok(encoded) = signature.try_into() else {
        return false;
    };
    ml_dsa::Signature::<P>::decode(encoded)
        .is_some_and(|signature| key.verify_with_context(data, &[], &signature))
}

fn ml_dsa_sign<P: MlDsaParams>(
    key: &ml_dsa::SigningKey<P>,
    data: &[u8],
) -> Result<Vec<u8>, CryptoError> {
    key.expanded_key()
        .sign_deterministic(data, &[])
        .map(|signature| signature.encode().to_vec())
        .map_err(|_| CryptoError::InvalidInput)
}

fn ml_dsa_public<P: MlDsaParams>(key: &ml_dsa::SigningKey<P>) -> Vec<u8> {
    key.verifying_key().encode().to_vec()
}

fn ml_dsa_seed<P: MlDsaParams>(key: &ml_dsa::SigningKey<P>) -> Vec<u8> {
    key.to_seed().to_vec()
}

impl Provider for RustCrypto {
    type SigningKey = SigningKey;
    type VerifyingKey = VerifyingKey;

    #[expect(
        clippy::expect_used,
        reason = "no caller can continue safely without random bytes; see crypto::random_bytes"
    )]
    fn fill_random(dest: &mut [u8]) {
        getrandom::fill(dest).expect("the operating system's random number generator failed");
    }

    fn digest(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
        match algorithm {
            HashAlgorithm::Sha1 => Sha1::digest(data).to_vec(),
            HashAlgorithm::Sha256 => Sha256::digest(data).to_vec(),
            HashAlgorithm::Sha384 => Sha384::digest(data).to_vec(),
            HashAlgorithm::Sha512 => Sha512::digest(data).to_vec(),
        }
    }

    fn hmac(algorithm: HashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
        match algorithm {
            HashAlgorithm::Sha1 => mac::<Sha1>(key, data),
            HashAlgorithm::Sha256 => mac::<Sha256>(key, data),
            HashAlgorithm::Sha384 => mac::<Sha384>(key, data),
            HashAlgorithm::Sha512 => mac::<Sha512>(key, data),
        }
    }

    fn hkdf_sha256(
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        hkdf::Hkdf::<Sha256>::new(Some(salt), ikm)
            .expand(info, out)
            .map_err(|_| CryptoError::InvalidInput)
    }

    fn pbkdf2(
        algorithm: HashAlgorithm,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        if iterations == 0 || out.is_empty() {
            return Err(CryptoError::InvalidInput);
        }
        match algorithm {
            HashAlgorithm::Sha1 => pbkdf2::pbkdf2_hmac::<Sha1>(password, salt, iterations, out),
            HashAlgorithm::Sha256 => pbkdf2::pbkdf2_hmac::<Sha256>(password, salt, iterations, out),
            HashAlgorithm::Sha384 => pbkdf2::pbkdf2_hmac::<Sha384>(password, salt, iterations, out),
            HashAlgorithm::Sha512 => pbkdf2::pbkdf2_hmac::<Sha512>(password, salt, iterations, out),
        }
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "AES-256-GCM encryption fails only past 64 GiB of plaintext"
    )]
    fn aes_256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
        Aes256Gcm::new(key.into())
            .encrypt(&Nonce::from(*nonce), plaintext)
            .expect("AES-256-GCM seal")
    }

    fn aes_256_gcm_open(
        key: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        Aes256Gcm::new(key.into())
            .decrypt(&Nonce::from(*nonce), ciphertext_and_tag)
            .map_err(|_| CryptoError::Decrypt)
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        a.len() == b.len() && bool::from(a.ct_eq(b))
    }

    fn generate_signing_key(algorithm: SignatureAlgorithm) -> Result<SigningKey, CryptoError> {
        match algorithm {
            SignatureAlgorithm::Es256 => loop {
                let mut d = [0; 32];
                Self::fill_random(&mut d);
                if let Ok(key) = ecdsa::SigningKey::from_slice(&d) {
                    return Ok(SigningKey::Es256(Box::new(key)));
                }
            },
            SignatureAlgorithm::EdDsa => {
                let mut seed = [0; 32];
                Self::fill_random(&mut seed);
                Ok(SigningKey::EdDsa(Box::new(
                    ed25519_dalek::SigningKey::from_bytes(&seed),
                )))
            }
            SignatureAlgorithm::Rs256
            | SignatureAlgorithm::Es384
            | SignatureAlgorithm::Es512
            | SignatureAlgorithm::Rs384
            | SignatureAlgorithm::Rs512
            | SignatureAlgorithm::Ps256
            | SignatureAlgorithm::Ps384
            | SignatureAlgorithm::Ps512 => Err(CryptoError::Unsupported),
            SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87 => {
                let mut seed = [0; 32];
                Self::fill_random(&mut seed);
                Ok(ml_dsa_from_seed(algorithm, &seed))
            }
        }
    }

    fn signing_key_from_jwk(
        algorithm: SignatureAlgorithm,
        jwk: &Jwk,
    ) -> Result<SigningKey, CryptoError> {
        jwk.expect_alg(algorithm.as_str())?;
        match algorithm {
            SignatureAlgorithm::Es256 => {
                let public = ec_verifying_key(jwk)?;
                let d = jwk::fixed::<32>(jwk.d.as_ref())?;
                let key = ecdsa::SigningKey::from_slice(&d).map_err(|_| CryptoError::InvalidKey)?;
                if *key.verifying_key() != public {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(SigningKey::Es256(Box::new(key)))
            }
            SignatureAlgorithm::EdDsa => {
                jwk.expect_type("OKP", Some("Ed25519"))?;
                let key = ed25519_dalek::SigningKey::from_bytes(&jwk::fixed::<32>(jwk.d.as_ref())?);
                if let Some(x) = &jwk.x
                    && *x != jwk::encode(key.verifying_key().as_bytes())
                {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(SigningKey::EdDsa(Box::new(key)))
            }
            SignatureAlgorithm::Rs256
            | SignatureAlgorithm::Es384
            | SignatureAlgorithm::Es512
            | SignatureAlgorithm::Rs384
            | SignatureAlgorithm::Rs512
            | SignatureAlgorithm::Ps256
            | SignatureAlgorithm::Ps384
            | SignatureAlgorithm::Ps512 => Err(CryptoError::Unsupported),
            SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87 => {
                ml_dsa_jwk(algorithm, jwk)?;
                let key = ml_dsa_from_seed(algorithm, &jwk::fixed::<32>(jwk.private.as_ref())?);
                if let Some(public) = &jwk.public
                    && Self::public_jwk(&key).public.as_ref() != Some(public)
                {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(key)
            }
        }
    }

    fn signing_key_to_jwk(key: &SigningKey) -> Result<Jwk, CryptoError> {
        let public = Self::public_jwk(key);
        Ok(match key {
            SigningKey::Es256(key) => Jwk {
                d: Some(jwk::encode(&key.to_bytes())),
                ..public
            },
            SigningKey::EdDsa(key) => Jwk {
                d: Some(jwk::encode(key.as_bytes())),
                ..public
            },
            SigningKey::MlDsa44(key) => Jwk {
                private: Some(jwk::encode(&ml_dsa_seed(key))),
                ..public
            },
            SigningKey::MlDsa65(key) => Jwk {
                private: Some(jwk::encode(&ml_dsa_seed(key))),
                ..public
            },
            SigningKey::MlDsa87(key) => Jwk {
                private: Some(jwk::encode(&ml_dsa_seed(key))),
                ..public
            },
        })
    }

    fn public_jwk(key: &SigningKey) -> Jwk {
        let akp = |algorithm: SignatureAlgorithm, public: Vec<u8>| Jwk {
            kty: "AKP".into(),
            alg: Some(algorithm.as_str().into()),
            public: Some(jwk::encode(&public)),
            ..Jwk::default()
        };
        match key {
            SigningKey::Es256(key) => {
                let point = key.verifying_key().to_sec1_bytes();
                Jwk {
                    kty: "EC".into(),
                    crv: Some("P-256".into()),
                    x: point.get(1..33).map(jwk::encode),
                    y: point.get(33..65).map(jwk::encode),
                    ..Jwk::default()
                }
            }
            SigningKey::EdDsa(key) => Jwk {
                kty: "OKP".into(),
                crv: Some("Ed25519".into()),
                x: Some(jwk::encode(key.verifying_key().as_bytes())),
                ..Jwk::default()
            },
            SigningKey::MlDsa44(key) => akp(SignatureAlgorithm::MlDsa44, ml_dsa_public(key)),
            SigningKey::MlDsa65(key) => akp(SignatureAlgorithm::MlDsa65, ml_dsa_public(key)),
            SigningKey::MlDsa87(key) => akp(SignatureAlgorithm::MlDsa87, ml_dsa_public(key)),
        }
    }

    fn signing_algorithm(key: &SigningKey) -> SignatureAlgorithm {
        match key {
            SigningKey::Es256(_) => SignatureAlgorithm::Es256,
            SigningKey::EdDsa(_) => SignatureAlgorithm::EdDsa,
            SigningKey::MlDsa44(_) => SignatureAlgorithm::MlDsa44,
            SigningKey::MlDsa65(_) => SignatureAlgorithm::MlDsa65,
            SigningKey::MlDsa87(_) => SignatureAlgorithm::MlDsa87,
        }
    }

    fn sign(key: &SigningKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        match key {
            SigningKey::Es256(key) => {
                let signature: ecdsa::Signature = signature::Signer::sign(key.as_ref(), data);
                Ok(signature.to_bytes().to_vec())
            }
            SigningKey::EdDsa(key) => {
                let signature: ed25519_dalek::Signature =
                    signature::Signer::sign(key.as_ref(), data);
                Ok(signature.to_bytes().to_vec())
            }
            SigningKey::MlDsa44(key) => ml_dsa_sign(key, data),
            SigningKey::MlDsa65(key) => ml_dsa_sign(key, data),
            SigningKey::MlDsa87(key) => ml_dsa_sign(key, data),
        }
    }

    fn verifying_key_from_jwk(
        algorithm: SignatureAlgorithm,
        jwk: &Jwk,
    ) -> Result<VerifyingKey, CryptoError> {
        jwk.expect_alg(algorithm.as_str())?;
        match algorithm {
            SignatureAlgorithm::Es256 => Ok(VerifyingKey::Es256(Box::new(ec_verifying_key(jwk)?))),
            SignatureAlgorithm::Es384 => {
                let point = sec1_point::<48>(jwk, "P-384")?;
                p384::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(|key| VerifyingKey::Es384(Box::new(key)))
                    .map_err(|_| CryptoError::InvalidKey)
            }
            SignatureAlgorithm::Es512 => {
                let point = sec1_point::<66>(jwk, "P-521")?;
                p521::ecdsa::VerifyingKey::from_sec1_bytes(&point)
                    .map(|key| VerifyingKey::Es512(Box::new(key)))
                    .map_err(|_| CryptoError::InvalidKey)
            }
            SignatureAlgorithm::Rs256
            | SignatureAlgorithm::Rs384
            | SignatureAlgorithm::Rs512
            | SignatureAlgorithm::Ps256
            | SignatureAlgorithm::Ps384
            | SignatureAlgorithm::Ps512 => {
                jwk.expect_type("RSA", None)?;
                let n = jwk::member(jwk.n.as_ref())?;
                let e = jwk::member(jwk.e.as_ref())?;
                if !(RSA_MIN_BITS..=RSA_MAX_BITS).contains(&bit_len(&n)) {
                    return Err(CryptoError::InvalidKey);
                }
                let key = rsa::PublicKey::new_with_size_limits(
                    biguint(&n)?,
                    biguint(&e)?,
                    RSA_MIN_BITS..=RSA_MAX_BITS,
                )
                .map_err(|_| CryptoError::InvalidKey)?;
                Ok(VerifyingKey::Rsa(Box::new(key), algorithm))
            }
            SignatureAlgorithm::EdDsa => {
                jwk.expect_type("OKP", Some("Ed25519"))?;
                let x = jwk::fixed::<32>(jwk.x.as_ref())?;
                ed25519_dalek::VerifyingKey::from_bytes(&x)
                    .map(|key| VerifyingKey::EdDsa(Box::new(key)))
                    .map_err(|_| CryptoError::InvalidKey)
            }
            SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87 => {
                ml_dsa_jwk(algorithm, jwk)?;
                let public = jwk::member(jwk.public.as_ref())?;
                Ok(match algorithm {
                    SignatureAlgorithm::MlDsa44 => {
                        VerifyingKey::MlDsa44(ml_dsa_verifying(&public)?)
                    }
                    SignatureAlgorithm::MlDsa65 => {
                        VerifyingKey::MlDsa65(ml_dsa_verifying(&public)?)
                    }
                    _ => VerifyingKey::MlDsa87(ml_dsa_verifying(&public)?),
                })
            }
        }
    }

    fn verify(key: &VerifyingKey, data: &[u8], signature: &[u8]) -> bool {
        match key {
            VerifyingKey::Es256(key) => {
                ecdsa::Signature::from_slice(signature).is_ok_and(|signature| {
                    signature::Verifier::verify(key.as_ref(), data, &signature).is_ok()
                })
            }
            VerifyingKey::Es384(key) => {
                p384::ecdsa::Signature::from_slice(signature).is_ok_and(|signature| {
                    signature::Verifier::verify(key.as_ref(), data, &signature).is_ok()
                })
            }
            VerifyingKey::Es512(key) => {
                p521::ecdsa::Signature::from_slice(signature).is_ok_and(|signature| {
                    signature::Verifier::verify(key.as_ref(), data, &signature).is_ok()
                })
            }
            VerifyingKey::Rsa(key, algorithm) => rsa_verify(key, *algorithm, data, signature),
            VerifyingKey::EdDsa(key) => {
                ed25519_dalek::Signature::from_slice(signature).is_ok_and(|signature| {
                    signature::Verifier::verify(key.as_ref(), data, &signature).is_ok()
                })
            }
            VerifyingKey::MlDsa44(key) => ml_dsa_verify(key, data, signature),
            VerifyingKey::MlDsa65(key) => ml_dsa_verify(key, data, signature),
            VerifyingKey::MlDsa87(key) => ml_dsa_verify(key, data, signature),
        }
    }
}

fn ml_dsa_from_seed(algorithm: SignatureAlgorithm, seed: &[u8; 32]) -> SigningKey {
    match algorithm {
        SignatureAlgorithm::MlDsa65 => SigningKey::MlDsa65(ml_dsa_signing(seed)),
        SignatureAlgorithm::MlDsa87 => SigningKey::MlDsa87(ml_dsa_signing(seed)),
        _ => SigningKey::MlDsa44(ml_dsa_signing(seed)),
    }
}

#[expect(clippy::expect_used, reason = "HMAC accepts a key of any length")]
fn mac<H>(key: &[u8], data: &[u8]) -> Vec<u8>
where
    Hmac<H>: KeyInit + Mac,
    H: EagerHash,
{
    let mut mac = <Hmac<H> as KeyInit>::new_from_slice(key).expect("HMAC key of any length");
    mac.update(data);
    mac.finalize().into_bytes().to_vec()
}
