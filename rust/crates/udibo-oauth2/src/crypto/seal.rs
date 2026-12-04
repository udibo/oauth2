use std::fmt;

use serde::Serialize;
use serde::de::DeserializeOwned;
use zeroize::Zeroizing;

use super::{Active, Provider, base64url_decode, base64url_encode};

const IV_LEN: usize = 12;

/// An AES-256-GCM key for [`seal`] and [`unseal`], derived from an
/// application secret by [`derive_seal_key`].
#[derive(Clone)]
pub struct SealKey(Zeroizing<[u8; 32]>);

impl fmt::Debug for SealKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SealKey([REDACTED])")
    }
}

/// Derives a [`SealKey`] from `secret` with HKDF-SHA-256 (empty salt, `info`
/// as UTF-8). Each purpose gets its own `info` label, so a value sealed for
/// one cannot be opened as another.
///
/// # Example
///
/// ```
/// use udibo_oauth2::crypto::{derive_seal_key, seal, unseal};
///
/// let key = derive_seal_key("a long random application secret", "myapp:session:v1");
/// let sealed = seal(&key, b"hello");
/// assert_eq!(unseal(&key, &sealed).as_deref(), Some(&b"hello"[..]));
/// ```
pub fn derive_seal_key(secret: impl AsRef<[u8]>, info: &str) -> SealKey {
    let mut key = Zeroizing::new([0; 32]);
    // A 32-byte output is always within HKDF-SHA-256's 8160-byte limit.
    let _ = Active::hkdf_sha256(secret.as_ref(), &[], info.as_bytes(), key.as_mut());
    SealKey(key)
}

/// Encrypts `plaintext` under `key` with a fresh random IV: base64url without
/// padding of the 12-byte IV, the ciphertext and the 16-byte tag.
pub fn seal(key: &SealKey, plaintext: &[u8]) -> String {
    let iv = super::random_bytes::<IV_LEN>();
    let ciphertext = Active::aes_256_gcm_seal(&key.0, &iv, plaintext);
    let mut packed = Vec::with_capacity(IV_LEN + ciphertext.len());
    packed.extend_from_slice(&iv);
    packed.extend_from_slice(&ciphertext);
    base64url_encode(&packed)
}

/// Decrypts a value from [`seal`], or `None` when it is not base64url, too
/// short, sealed under another key or `info`, or tampered with.
pub fn unseal(key: &SealKey, sealed: &str) -> Option<Vec<u8>> {
    let bytes = base64url_decode(sealed).ok()?;
    if bytes.len() <= IV_LEN {
        return None;
    }
    let (iv, ciphertext) = bytes.split_at(IV_LEN);
    let iv: &[u8; IV_LEN] = iv.try_into().ok()?;
    Active::aes_256_gcm_open(&key.0, iv, ciphertext).ok()
}

/// Seals `value` as JSON.
///
/// # Errors
///
/// When `value` cannot be serialized as JSON, such as a map with non-string
/// keys.
pub fn seal_json<T: Serialize + ?Sized>(
    key: &SealKey,
    value: &T,
) -> Result<String, serde_json::Error> {
    let json = Zeroizing::new(serde_json::to_vec(value)?);
    Ok(seal(key, &json))
}

/// Unseals a value from [`seal_json`], or `None` when it does not unseal or
/// is not JSON for `T`. Parsing is `serde_json`'s: stricter than `JSON.parse`,
/// it refuses nesting 128 levels deep or more, lone-surrogate escapes, a byte
/// order mark and invalid UTF-8.
pub fn unseal_json<T: DeserializeOwned>(key: &SealKey, sealed: &str) -> Option<T> {
    let json = Zeroizing::new(unseal(key, sealed)?);
    serde_json::from_slice(&json).ok()
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn vectors() -> Value {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../conformance/vectors/seal.json"
        );
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
    }

    #[test]
    fn opens_the_shared_vectors() {
        let file = vectors();
        let key = derive_seal_key(
            file["secret"].as_str().unwrap(),
            file["info"].as_str().unwrap(),
        );
        for case in file["open"].as_array().unwrap() {
            let sealed = case["sealed"].as_str().unwrap();
            let opened = unseal(&key, sealed).map(|bytes| String::from_utf8(bytes).unwrap());
            assert_eq!(opened.as_deref(), case["plaintext"].as_str(), "{sealed}");
        }
    }

    #[test]
    fn seals_values_the_other_direction_opens() {
        let key = derive_seal_key("secret", "info");
        let sealed = seal(&key, b"round trip");
        assert_eq!(unseal(&key, &sealed).unwrap(), b"round trip");
        assert_ne!(seal(&key, b"round trip"), sealed, "the IV is random");
        assert_eq!(unseal(&derive_seal_key("secret", "other"), &sealed), None);
        assert_eq!(
            unseal(&derive_seal_key(b"secret", "info"), &sealed).unwrap(),
            b"round trip"
        );
    }

    #[test]
    fn refuses_short_and_malformed_values_without_panicking() {
        let key = derive_seal_key("secret", "info");
        for len in 0..40 {
            let value = base64url_encode(&vec![7; len]);
            assert_eq!(unseal(&key, &value), None, "{len} bytes");
        }
        assert_eq!(unseal(&key, "***"), None);
    }

    #[test]
    fn seals_json() {
        let key = derive_seal_key("secret", "info");
        let sealed = seal_json(&key, &json!({ "sub": "user-1", "exp": 1_767_225_600 })).unwrap();
        let back: Value = unseal_json(&key, &sealed).unwrap();
        assert_eq!(back, json!({ "sub": "user-1", "exp": 1_767_225_600 }));
        assert_eq!(unseal_json::<u32>(&key, &sealed), None, "wrong type");
        assert_eq!(unseal_json::<Value>(&key, &seal(&key, b"not json")), None);
        assert_eq!(format!("{key:?}"), "SealKey([REDACTED])");
    }

    #[test]
    fn unseals_json_more_strictly_than_json_parse() {
        let key = derive_seal_key("secret", "info");
        let nested = |depth: usize| format!("{}{}", "[".repeat(depth), "]".repeat(depth));
        assert!(unseal_json::<Value>(&key, &seal(&key, nested(127).as_bytes())).is_some());
        for plaintext in [
            nested(129).into_bytes(),
            br#""\ud800""#.to_vec(),
            b"\xef\xbb\xbf{}".to_vec(),
            b"\"\xff\"".to_vec(),
        ] {
            assert_eq!(
                unseal_json::<Value>(&key, &seal(&key, &plaintext)),
                None,
                "{plaintext:?}"
            );
        }
    }
}
