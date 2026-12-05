use aws_lc_rs::encoding::{AsBigEndian as _, AsDer as _};
use aws_lc_rs::signature::{self, KeyPair as _};
use aws_lc_rs::{aead, constant_time, digest, hkdf, hmac, pbkdf2, rand, rsa};

use super::jwk::{self, Jwk};
use super::{CryptoError, HashAlgorithm, Provider, SignatureAlgorithm, der};

/// The aws-lc-rs backend.
#[derive(Debug)]
pub(crate) struct AwsLc;

pub(crate) enum SigningKey {
    Es256(signature::EcdsaKeyPair),
    Rs256(rsa::KeyPair),
    EdDsa(signature::Ed25519KeyPair),
    MlDsa {
        algorithm: SignatureAlgorithm,
        seed: [u8; 32],
        key_pair: signature::PqdsaKeyPair,
    },
}

pub(crate) enum VerifyingKey {
    Ecdsa {
        algorithm: &'static signature::EcdsaVerificationAlgorithm,
        point: Vec<u8>,
    },
    Rsa {
        algorithm: &'static signature::RsaParameters,
        n: Vec<u8>,
        e: Vec<u8>,
    },
    EdDsa([u8; 32]),
    MlDsa {
        algorithm: SignatureAlgorithm,
        public: Vec<u8>,
    },
}

fn ml_dsa_signing(
    algorithm: SignatureAlgorithm,
) -> Option<&'static signature::PqdsaSigningAlgorithm> {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => Some(&signature::ML_DSA_44_SIGNING),
        SignatureAlgorithm::MlDsa65 => Some(&signature::ML_DSA_65_SIGNING),
        SignatureAlgorithm::MlDsa87 => Some(&signature::ML_DSA_87_SIGNING),
        _ => None,
    }
}

fn ml_dsa_verification(
    algorithm: SignatureAlgorithm,
) -> Option<&'static signature::PqdsaVerificationAlgorithm> {
    match algorithm {
        SignatureAlgorithm::MlDsa44 => Some(&signature::ML_DSA_44),
        SignatureAlgorithm::MlDsa65 => Some(&signature::ML_DSA_65),
        SignatureAlgorithm::MlDsa87 => Some(&signature::ML_DSA_87),
        _ => None,
    }
}

fn digest_algorithm(algorithm: HashAlgorithm) -> &'static digest::Algorithm {
    match algorithm {
        HashAlgorithm::Sha1 => &digest::SHA1_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha256 => &digest::SHA256,
        HashAlgorithm::Sha384 => &digest::SHA384,
        HashAlgorithm::Sha512 => &digest::SHA512,
    }
}

fn hmac_algorithm(algorithm: HashAlgorithm) -> hmac::Algorithm {
    match algorithm {
        HashAlgorithm::Sha1 => hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        HashAlgorithm::Sha256 => hmac::HMAC_SHA256,
        HashAlgorithm::Sha384 => hmac::HMAC_SHA384,
        HashAlgorithm::Sha512 => hmac::HMAC_SHA512,
    }
}

fn pbkdf2_algorithm(algorithm: HashAlgorithm) -> pbkdf2::Algorithm {
    match algorithm {
        HashAlgorithm::Sha1 => pbkdf2::PBKDF2_HMAC_SHA1,
        HashAlgorithm::Sha256 => pbkdf2::PBKDF2_HMAC_SHA256,
        HashAlgorithm::Sha384 => pbkdf2::PBKDF2_HMAC_SHA384,
        HashAlgorithm::Sha512 => pbkdf2::PBKDF2_HMAC_SHA512,
    }
}

fn ec_point(jwk: &Jwk) -> Result<Vec<u8>, CryptoError> {
    ec_point_of::<32>(jwk, "P-256")
}

fn ec_point_of<const N: usize>(jwk: &Jwk, curve: &str) -> Result<Vec<u8>, CryptoError> {
    jwk.expect_type("EC", Some(curve))?;
    let x = jwk::fixed::<N>(jwk.x.as_ref())?;
    let y = jwk::fixed::<N>(jwk.y.as_ref())?;
    let mut point = Vec::with_capacity(1 + 2 * N);
    point.push(0x04);
    point.extend_from_slice(&x);
    point.extend_from_slice(&y);
    Ok(point)
}

fn strip_leading_zeros(bytes: Vec<u8>) -> Vec<u8> {
    let start = bytes.iter().position(|b| *b != 0).unwrap_or(bytes.len());
    bytes.get(start..).map(<[u8]>::to_vec).unwrap_or_default()
}

fn rsa_public(jwk: &Jwk) -> Result<(Vec<u8>, Vec<u8>), CryptoError> {
    jwk.expect_type("RSA", None)?;
    let n = strip_leading_zeros(jwk::member(jwk.n.as_ref())?);
    let e = strip_leading_zeros(jwk::member(jwk.e.as_ref())?);
    if n.is_empty() || e.is_empty() {
        return Err(CryptoError::InvalidKey);
    }
    Ok((n, e))
}

fn ml_dsa_jwk(algorithm: SignatureAlgorithm, jwk: &Jwk) -> Result<(), CryptoError> {
    jwk.expect_type("AKP", None)?;
    if jwk.alg.as_deref() != Some(algorithm.as_str()) {
        return Err(CryptoError::InvalidKey);
    }
    Ok(())
}

fn rsa_private_jwk(key: &rsa::KeyPair) -> Result<Jwk, CryptoError> {
    let document = key.as_der().map_err(|_| CryptoError::Unsupported)?;
    let inner = der::pkcs8_private_key(document.as_ref()).ok_or(CryptoError::Unsupported)?;
    let (sequence, _) = der::read(inner).ok_or(CryptoError::Unsupported)?;
    let fields = der::elements(sequence.contents).ok_or(CryptoError::Unsupported)?;
    let field = |index: usize| -> Result<String, CryptoError> {
        let element = fields.get(index).ok_or(CryptoError::Unsupported)?;
        der::unsigned(element)
            .map(|bytes| jwk::encode(&bytes))
            .ok_or(CryptoError::Unsupported)
    };
    Ok(Jwk {
        kty: "RSA".into(),
        n: Some(field(1)?),
        e: Some(field(2)?),
        d: Some(field(3)?),
        p: Some(field(4)?),
        q: Some(field(5)?),
        dp: Some(field(6)?),
        dq: Some(field(7)?),
        qi: Some(field(8)?),
        ..Jwk::default()
    })
}

impl Provider for AwsLc {
    type SigningKey = SigningKey;
    type VerifyingKey = VerifyingKey;

    #[expect(
        clippy::expect_used,
        reason = "no caller can continue safely without random bytes; see crypto::random_bytes"
    )]
    fn fill_random(dest: &mut [u8]) {
        rand::fill(dest).expect("the operating system's random number generator failed");
    }

    fn digest(algorithm: HashAlgorithm, data: &[u8]) -> Vec<u8> {
        digest::digest(digest_algorithm(algorithm), data)
            .as_ref()
            .to_vec()
    }

    fn hmac(algorithm: HashAlgorithm, key: &[u8], data: &[u8]) -> Vec<u8> {
        let key = hmac::Key::new(hmac_algorithm(algorithm), key);
        hmac::sign(&key, data).as_ref().to_vec()
    }

    fn hkdf_sha256(
        ikm: &[u8],
        salt: &[u8],
        info: &[u8],
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        struct Len(usize);
        impl hkdf::KeyType for Len {
            fn len(&self) -> usize {
                self.0
            }
        }
        let info = [info];
        hkdf::Salt::new(hkdf::HKDF_SHA256, salt)
            .extract(ikm)
            .expand(&info, Len(out.len()))
            .and_then(|okm| okm.fill(out))
            .map_err(|_| CryptoError::InvalidInput)
    }

    fn pbkdf2(
        algorithm: HashAlgorithm,
        password: &[u8],
        salt: &[u8],
        iterations: u32,
        out: &mut [u8],
    ) -> Result<(), CryptoError> {
        let iterations = std::num::NonZeroU32::new(iterations).ok_or(CryptoError::InvalidInput)?;
        if out.is_empty() {
            return Err(CryptoError::InvalidInput);
        }
        pbkdf2::derive(pbkdf2_algorithm(algorithm), iterations, salt, password, out);
        Ok(())
    }

    #[expect(
        clippy::expect_used,
        reason = "a 32-byte key and 12-byte nonce are always valid for AES-256-GCM"
    )]
    fn aes_256_gcm_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Vec<u8> {
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, key).expect("AES-256-GCM key"),
        );
        let mut buffer = plaintext.to_vec();
        key.seal_in_place_append_tag(
            aead::Nonce::assume_unique_for_key(*nonce),
            aead::Aad::empty(),
            &mut buffer,
        )
        .expect("AES-256-GCM seal");
        buffer
    }

    fn aes_256_gcm_open(
        key: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext_and_tag: &[u8],
    ) -> Result<Vec<u8>, CryptoError> {
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, key).map_err(|_| CryptoError::InvalidKey)?,
        );
        let mut buffer = ciphertext_and_tag.to_vec();
        let plaintext = key
            .open_in_place(
                aead::Nonce::assume_unique_for_key(*nonce),
                aead::Aad::empty(),
                &mut buffer,
            )
            .map_err(|_| CryptoError::Decrypt)?;
        Ok(plaintext.to_vec())
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        constant_time::verify_slices_are_equal(a, b).is_ok()
    }

    fn generate_signing_key(algorithm: SignatureAlgorithm) -> Result<SigningKey, CryptoError> {
        match algorithm {
            SignatureAlgorithm::Es256 => {
                signature::EcdsaKeyPair::generate(&signature::ECDSA_P256_SHA256_FIXED_SIGNING)
                    .map(SigningKey::Es256)
                    .map_err(|_| CryptoError::InvalidKey)
            }
            SignatureAlgorithm::Rs256 => rsa::KeyPair::generate(rsa::KeySize::Rsa2048)
                .map(SigningKey::Rs256)
                .map_err(|_| CryptoError::InvalidKey),
            SignatureAlgorithm::EdDsa => signature::Ed25519KeyPair::generate()
                .map(SigningKey::EdDsa)
                .map_err(|_| CryptoError::InvalidKey),
            SignatureAlgorithm::Es384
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
                ml_dsa_from_seed(algorithm, seed)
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
                let point = ec_point(jwk)?;
                let d = jwk::fixed::<32>(jwk.d.as_ref())?;
                signature::EcdsaKeyPair::from_private_key_and_public_key(
                    &signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &d,
                    &point,
                )
                .map(SigningKey::Es256)
                .map_err(|_| CryptoError::InvalidKey)
            }
            SignatureAlgorithm::Rs256 => {
                let (n, e) = rsa_public(jwk)?;
                let components = rsa::KeyPairComponents {
                    public_key: rsa::PublicKeyComponents { n, e },
                    d: jwk::member(jwk.d.as_ref())?,
                    p: jwk::member(jwk.p.as_ref())?,
                    q: jwk::member(jwk.q.as_ref())?,
                    dP: jwk::member(jwk.dp.as_ref())?,
                    dQ: jwk::member(jwk.dq.as_ref())?,
                    qInv: jwk::member(jwk.qi.as_ref())?,
                };
                rsa::KeyPair::from_components(&components)
                    .map(SigningKey::Rs256)
                    .map_err(|_| CryptoError::InvalidKey)
            }
            SignatureAlgorithm::EdDsa => {
                jwk.expect_type("OKP", Some("Ed25519"))?;
                let seed = jwk::fixed::<32>(jwk.d.as_ref())?;
                let pair = signature::Ed25519KeyPair::from_seed_unchecked(&seed)
                    .map_err(|_| CryptoError::InvalidKey)?;
                if let Some(x) = &jwk.x
                    && *x != jwk::encode(pair.public_key().as_ref())
                {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(SigningKey::EdDsa(pair))
            }
            SignatureAlgorithm::Es384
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
                let key = ml_dsa_from_seed(algorithm, jwk::fixed::<32>(jwk.private.as_ref())?)?;
                if let Some(public) = &jwk.public
                    && *public != jwk::encode(Self::public_bytes(&key))
                {
                    return Err(CryptoError::InvalidKey);
                }
                Ok(key)
            }
        }
    }

    fn signing_key_to_jwk(key: &SigningKey) -> Result<Jwk, CryptoError> {
        match key {
            SigningKey::Es256(pair) => {
                let d = pair
                    .private_key()
                    .as_be_bytes()
                    .map_err(|_| CryptoError::Unsupported)?;
                Ok(Jwk {
                    d: Some(jwk::encode(d.as_ref())),
                    ..Self::public_jwk(key)
                })
            }
            SigningKey::Rs256(pair) => rsa_private_jwk(pair),
            SigningKey::EdDsa(pair) => {
                let seed = pair.seed().map_err(|_| CryptoError::Unsupported)?;
                let seed = seed.as_be_bytes().map_err(|_| CryptoError::Unsupported)?;
                Ok(Jwk {
                    d: Some(jwk::encode(seed.as_ref())),
                    ..Self::public_jwk(key)
                })
            }
            SigningKey::MlDsa { seed, .. } => Ok(Jwk {
                private: Some(jwk::encode(seed)),
                ..Self::public_jwk(key)
            }),
        }
    }

    fn public_jwk(key: &SigningKey) -> Jwk {
        match key {
            SigningKey::Es256(pair) => {
                let point = pair.public_key().as_ref();
                Jwk {
                    kty: "EC".into(),
                    crv: Some("P-256".into()),
                    x: point.get(1..33).map(jwk::encode),
                    y: point.get(33..65).map(jwk::encode),
                    ..Jwk::default()
                }
            }
            SigningKey::Rs256(pair) => Jwk {
                kty: "RSA".into(),
                n: Some(jwk::encode(
                    pair.public_key()
                        .modulus()
                        .big_endian_without_leading_zero(),
                )),
                e: Some(jwk::encode(
                    pair.public_key()
                        .exponent()
                        .big_endian_without_leading_zero(),
                )),
                ..Jwk::default()
            },
            SigningKey::EdDsa(pair) => Jwk {
                kty: "OKP".into(),
                crv: Some("Ed25519".into()),
                x: Some(jwk::encode(pair.public_key().as_ref())),
                ..Jwk::default()
            },
            SigningKey::MlDsa { algorithm, .. } => Jwk {
                kty: "AKP".into(),
                alg: Some(algorithm.as_str().into()),
                public: Some(jwk::encode(Self::public_bytes(key))),
                ..Jwk::default()
            },
        }
    }

    fn signing_algorithm(key: &SigningKey) -> SignatureAlgorithm {
        match key {
            SigningKey::Es256(_) => SignatureAlgorithm::Es256,
            SigningKey::Rs256(_) => SignatureAlgorithm::Rs256,
            SigningKey::EdDsa(_) => SignatureAlgorithm::EdDsa,
            SigningKey::MlDsa { algorithm, .. } => *algorithm,
        }
    }

    fn sign(key: &SigningKey, data: &[u8]) -> Result<Vec<u8>, CryptoError> {
        let rng = rand::SystemRandom::new();
        match key {
            SigningKey::Es256(pair) => pair
                .sign(&rng, data)
                .map(|signature| signature.as_ref().to_vec())
                .map_err(|_| CryptoError::InvalidKey),
            SigningKey::Rs256(pair) => {
                let mut signature = vec![0; pair.public_modulus_len()];
                pair.sign(&signature::RSA_PKCS1_SHA256, &rng, data, &mut signature)
                    .map_err(|_| CryptoError::InvalidKey)?;
                Ok(signature)
            }
            SigningKey::EdDsa(pair) => Ok(pair.sign(data).as_ref().to_vec()),
            SigningKey::MlDsa { key_pair, .. } => {
                let mut signature = vec![0; key_pair.algorithm().signature_len()];
                let len = key_pair
                    .sign(data, &mut signature)
                    .map_err(|_| CryptoError::InvalidKey)?;
                signature.truncate(len);
                Ok(signature)
            }
        }
    }

    fn verifying_key_from_jwk(
        algorithm: SignatureAlgorithm,
        jwk: &Jwk,
    ) -> Result<VerifyingKey, CryptoError> {
        jwk.expect_alg(algorithm.as_str())?;
        match algorithm {
            SignatureAlgorithm::Es256 | SignatureAlgorithm::Es384 | SignatureAlgorithm::Es512 => {
                let (point, algorithm) = match algorithm {
                    SignatureAlgorithm::Es384 => (
                        ec_point_of::<48>(jwk, "P-384")?,
                        &signature::ECDSA_P384_SHA384_FIXED,
                    ),
                    SignatureAlgorithm::Es512 => (
                        ec_point_of::<66>(jwk, "P-521")?,
                        &signature::ECDSA_P521_SHA512_FIXED,
                    ),
                    _ => (ec_point(jwk)?, &signature::ECDSA_P256_SHA256_FIXED),
                };
                signature::UnparsedPublicKey::new(algorithm, &point)
                    .parse()
                    .map_err(|_| CryptoError::InvalidKey)?;
                Ok(VerifyingKey::Ecdsa { algorithm, point })
            }
            SignatureAlgorithm::Rs256
            | SignatureAlgorithm::Rs384
            | SignatureAlgorithm::Rs512
            | SignatureAlgorithm::Ps256
            | SignatureAlgorithm::Ps384
            | SignatureAlgorithm::Ps512 => {
                let (n, e) = rsa_public(jwk)?;
                let algorithm: &'static signature::RsaParameters = match algorithm {
                    SignatureAlgorithm::Rs384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    SignatureAlgorithm::Rs512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    SignatureAlgorithm::Ps256 => &signature::RSA_PSS_2048_8192_SHA256,
                    SignatureAlgorithm::Ps384 => &signature::RSA_PSS_2048_8192_SHA384,
                    SignatureAlgorithm::Ps512 => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => &signature::RSA_PKCS1_2048_8192_SHA256,
                };
                Ok(VerifyingKey::Rsa { algorithm, n, e })
            }
            SignatureAlgorithm::EdDsa => {
                jwk.expect_type("OKP", Some("Ed25519"))?;
                Ok(VerifyingKey::EdDsa(jwk::fixed::<32>(jwk.x.as_ref())?))
            }
            SignatureAlgorithm::MlDsa44
            | SignatureAlgorithm::MlDsa65
            | SignatureAlgorithm::MlDsa87 => {
                ml_dsa_jwk(algorithm, jwk)?;
                let public = jwk::member(jwk.public.as_ref())?;
                let verification = ml_dsa_verification(algorithm).ok_or(CryptoError::InvalidKey)?;
                signature::UnparsedPublicKey::new(verification, &public)
                    .parse()
                    .map_err(|_| CryptoError::InvalidKey)?;
                Ok(VerifyingKey::MlDsa { algorithm, public })
            }
        }
    }

    fn verify(key: &VerifyingKey, data: &[u8], signature_bytes: &[u8]) -> bool {
        match key {
            VerifyingKey::Ecdsa { algorithm, point } => {
                signature::UnparsedPublicKey::new(*algorithm, point)
                    .verify(data, signature_bytes)
                    .is_ok()
            }
            VerifyingKey::Rsa { algorithm, n, e } => rsa::PublicKeyComponents { n, e }
                .verify(algorithm, data, signature_bytes)
                .is_ok(),
            VerifyingKey::EdDsa(x) => signature::UnparsedPublicKey::new(&signature::ED25519, x)
                .verify(data, signature_bytes)
                .is_ok(),
            VerifyingKey::MlDsa { algorithm, public } => ml_dsa_verification(*algorithm)
                .is_some_and(|verification| {
                    signature::UnparsedPublicKey::new(verification, public)
                        .verify(data, signature_bytes)
                        .is_ok()
                }),
        }
    }
}

impl AwsLc {
    fn public_bytes(key: &SigningKey) -> &[u8] {
        match key {
            SigningKey::Es256(pair) => pair.public_key().as_ref(),
            SigningKey::Rs256(_) => &[],
            SigningKey::EdDsa(pair) => pair.public_key().as_ref(),
            SigningKey::MlDsa { key_pair, .. } => key_pair.public_key().as_ref(),
        }
    }
}

fn ml_dsa_from_seed(
    algorithm: SignatureAlgorithm,
    seed: [u8; 32],
) -> Result<SigningKey, CryptoError> {
    let signing = ml_dsa_signing(algorithm).ok_or(CryptoError::InvalidKey)?;
    let key_pair =
        signature::PqdsaKeyPair::from_seed(signing, &seed).map_err(|_| CryptoError::InvalidKey)?;
    Ok(SigningKey::MlDsa {
        algorithm,
        seed,
        key_pair,
    })
}
