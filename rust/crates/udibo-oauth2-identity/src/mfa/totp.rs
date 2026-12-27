//! TOTP (RFC 6238 over RFC 4226 HOTP): secrets, `otpauth://` URIs, codes and
//! constant-time verification.

use std::fmt;
use std::num::NonZeroU32;
use std::time::{SystemTime, UNIX_EPOCH};

use udibo_oauth2::crypto::{HashAlgorithm, constant_time_eq, fill_random, hmac};
use udibo_oauth2::secret::{SecretBytes, SecretString};

use crate::encoding::{
    decode_base32_unpadded, encode_base32_unpadded, encode_uri_component, is_js_whitespace,
};
use crate::error::IdentityError;

/// The HMAC hash a TOTP credential uses. [`Sha1`](Self::Sha1), the RFC
/// default, is what authenticator apps universally support; some apps ignore
/// the URI's `algorithm` and always use SHA-1, so another choice can produce
/// codes that never match.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TotpAlgorithm {
    /// HMAC-SHA-1.
    #[default]
    Sha1,
    /// HMAC-SHA-256.
    Sha256,
    /// HMAC-SHA-512.
    Sha512,
}

impl TotpAlgorithm {
    /// The `algorithm` value of an `otpauth://` URI: `SHA1`, `SHA256` or
    /// `SHA512`.
    pub fn uri_name(self) -> &'static str {
        match self {
            Self::Sha1 => "SHA1",
            Self::Sha256 => "SHA256",
            Self::Sha512 => "SHA512",
        }
    }

    fn hash(self) -> HashAlgorithm {
        match self {
            Self::Sha1 => HashAlgorithm::Sha1,
            Self::Sha256 => HashAlgorithm::Sha256,
            Self::Sha512 => HashAlgorithm::Sha512,
        }
    }
}

/// The shape of a TOTP code: its length, its time step and its hash. The
/// default is 6 digits every 30 seconds over SHA-1.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub struct TotpSettings {
    /// Code length.
    pub digits: NonZeroU32,
    /// Time-step length in seconds.
    pub period_seconds: NonZeroU32,
    /// HMAC hash.
    pub algorithm: TotpAlgorithm,
}

impl Default for TotpSettings {
    fn default() -> Self {
        Self {
            digits: NonZeroU32::new(6).unwrap_or(NonZeroU32::MIN),
            period_seconds: NonZeroU32::new(30).unwrap_or(NonZeroU32::MIN),
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

impl TotpSettings {
    /// Sets the code length.
    #[must_use]
    pub fn with_digits(mut self, digits: NonZeroU32) -> Self {
        self.digits = digits;
        self
    }

    /// Sets the time-step length in seconds.
    #[must_use]
    pub fn with_period_seconds(mut self, period_seconds: NonZeroU32) -> Self {
        self.period_seconds = period_seconds;
        self
    }

    /// Sets the HMAC hash.
    #[must_use]
    pub fn with_algorithm(mut self, algorithm: TotpAlgorithm) -> Self {
        self.algorithm = algorithm;
        self
    }
}

/// A TOTP key, as base32 or as raw bytes.
#[derive(Clone, Copy)]
pub enum TotpKey<'a> {
    /// RFC 4648 base32, read as [`decode_totp_secret`] reads it.
    Base32(&'a str),
    /// The raw key bytes.
    Bytes(&'a [u8]),
}

impl fmt::Debug for TotpKey<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TotpKey([redacted])")
    }
}

impl TotpKey<'_> {
    fn bytes(self) -> Result<Vec<u8>, IdentityError> {
        let key = match self {
            Self::Base32(base32) => decode_totp_secret(base32)?,
            Self::Bytes(bytes) => bytes.to_vec(),
        };
        if key.is_empty() {
            return Err(invalid("totp secret must not be empty"));
        }
        Ok(key)
    }
}

fn normalize_totp_secret(base32: &str) -> String {
    base32
        .to_uppercase()
        .chars()
        .filter(|&c| c != '=' && !is_js_whitespace(c))
        .collect()
}

fn invalid(message: &str) -> IdentityError {
    IdentityError::unexpected(message.to_owned()).with_message(message)
}

/// Decodes a base32 TOTP secret into key bytes. Lower case, whitespace and
/// missing `=` padding are accepted, as authenticator conventions vary.
///
/// # Errors
///
/// `Unexpected` when the value is not valid RFC 4648 base32.
///
/// ```
/// use udibo_oauth2_identity::mfa::decode_totp_secret;
///
/// assert_eq!(decode_totp_secret("mzxw 6yq=").unwrap(), b"foob".to_vec());
/// assert!(decode_totp_secret("not base32!").is_err());
/// ```
pub fn decode_totp_secret(base32: &str) -> Result<Vec<u8>, IdentityError> {
    decode_base32_unpadded(&normalize_totp_secret(base32))
        .ok_or_else(|| invalid("totp secret must be base32"))
}

/// A freshly generated TOTP secret. `Debug` redacts both forms.
#[derive(Clone)]
#[non_exhaustive]
pub struct GeneratedTotpSecret {
    /// The raw 20-byte (160-bit) key.
    pub secret: SecretBytes,
    /// The key as unpadded base32: what authenticator apps take for manual
    /// entry and what the `otpauth://` URI carries.
    pub base32: SecretString,
}

impl fmt::Debug for GeneratedTotpSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedTotpSecret")
            .field("secret", &"[redacted]")
            .field("base32", &self.base32)
            .finish()
    }
}

/// Generates a random 160-bit TOTP secret, the RFC 4226 recommended size.
/// Store it encrypted at rest: it is a symmetric key, and anyone who reads it
/// can mint codes.
///
/// ```
/// use udibo_oauth2_identity::mfa::generate_totp_secret;
///
/// let generated = generate_totp_secret();
/// assert_eq!(generated.secret.expose_secret().len(), 20);
/// assert_eq!(generated.base32.expose_secret().len(), 32);
/// ```
pub fn generate_totp_secret() -> GeneratedTotpSecret {
    let mut secret = vec![0u8; 20];
    fill_random(&mut secret);
    let base32 = SecretString::new(encode_base32_unpadded(&secret));
    GeneratedTotpSecret {
        secret: SecretBytes::new(secret),
        base32,
    }
}

/// Builds the `otpauth://totp/...` provisioning URI an enrollment screen
/// renders as a QR code. The issuer appears both as the label prefix
/// (`Issuer:account`) and as the `issuer` parameter, so apps reading either
/// convention group the entry.
///
/// # Errors
///
/// `Unexpected` when the secret has characters outside the base32 alphabet
/// once whitespace and `=` are stripped, so a corrupted value cannot inject
/// URI parameters. The secret's length is not checked.
///
/// ```
/// use udibo_oauth2_identity::mfa::{TotpSettings, build_otpauth_uri};
///
/// let uri = build_otpauth_uri("JBSWY3DPEHPK3PXP", "Example", "a@b.co", &TotpSettings::default())?;
/// assert_eq!(
///     uri,
///     "otpauth://totp/Example:a%40b.co?secret=JBSWY3DPEHPK3PXP&issuer=Example&algorithm=SHA1&digits=6&period=30"
/// );
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// ```
pub fn build_otpauth_uri(
    secret: &str,
    issuer: &str,
    account_name: &str,
    settings: &TotpSettings,
) -> Result<String, IdentityError> {
    let secret = normalize_totp_secret(secret);
    if secret.is_empty()
        || !secret
            .bytes()
            .all(|b| b.is_ascii_uppercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(invalid("otpauth secret must be base32"));
    }
    let issuer = encode_uri_component(issuer);
    Ok(format!(
        "otpauth://totp/{issuer}:{account}?secret={secret}&issuer={issuer}&algorithm={algorithm}&digits={digits}&period={period}",
        account = encode_uri_component(account_name),
        algorithm = settings.algorithm.uri_name(),
        digits = settings.digits,
        period = settings.period_seconds,
    ))
}

fn hotp(key: &[u8], counter: u64, settings: &TotpSettings) -> String {
    let mac = hmac(settings.algorithm.hash(), key, &counter.to_be_bytes());
    let offset = usize::from(mac.last().copied().unwrap_or(0) & 0x0f);
    let byte = |i: usize| u32::from(mac.get(offset + i).copied().unwrap_or(0));
    let binary = ((byte(0) & 0x7f) << 24) | (byte(1) << 16) | (byte(2) << 8) | byte(3);
    let digits = settings.digits.get();
    let value = match 10u32.checked_pow(digits) {
        Some(modulus) => binary % modulus,
        None => binary,
    };
    let value = value.to_string();
    let padding = (digits as usize).saturating_sub(value.len());
    let mut code = "0".repeat(padding);
    code.push_str(&value);
    code
}

/// The time-step counter for `at`: `floor(unix seconds / period)`, negative
/// before 1970.
fn time_step(at: SystemTime, period_seconds: NonZeroU32) -> i128 {
    let millis = match at.duration_since(UNIX_EPOCH) {
        Ok(since) => since.as_millis() as i128,
        Err(before) => -(before.duration().as_millis() as i128),
    };
    millis.div_euclid(1000 * i128::from(period_seconds.get()))
}

/// The code an authenticator app shows at `at`. For tests and tooling that
/// mint codes; verify with [`verify_totp_code`].
///
/// # Errors
///
/// `Unexpected` when the key is empty or not valid base32, or `at` falls in a
/// time step before 1970.
///
/// ```
/// use std::time::{Duration, UNIX_EPOCH};
/// use udibo_oauth2_identity::mfa::{TotpKey, TotpSettings, generate_totp_code};
///
/// let at = UNIX_EPOCH + Duration::from_secs(59);
/// let settings = TotpSettings::default().with_digits(8.try_into().unwrap());
/// let code = generate_totp_code(TotpKey::Bytes(b"12345678901234567890"), at, &settings)?;
/// assert_eq!(code, "94287082");
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// ```
pub fn generate_totp_code(
    key: TotpKey<'_>,
    at: SystemTime,
    settings: &TotpSettings,
) -> Result<String, IdentityError> {
    let key = key.bytes()?;
    let step = u64::try_from(time_step(at, settings.period_seconds))
        .map_err(|_| invalid("totp time step must not be negative"))?;
    Ok(hotp(&key, step, settings))
}

/// The outcome of [`verify_totp_code`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum TotpVerification {
    /// No candidate step produced the code.
    Invalid,
    /// The code matched. Persist the highest accepted step per user and
    /// refuse codes whose step is not above it: that makes each code
    /// single-use.
    Valid {
        /// The time-step counter the code matched.
        matched_step: u64,
    },
}

/// Verifies a submitted code, accepting `windows` steps of clock skew on
/// each side of the current one. Whitespace in `code` is ignored, so a code
/// pasted in spaced groups verifies. Every candidate is compared in constant
/// time, even after a match; when adjacent steps share a code the newest
/// step wins.
///
/// Replay protection is the caller's half: store the last accepted step and
/// refuse a `matched_step` at or below it (`MfaService` does this).
///
/// # Errors
///
/// `Unexpected` when the key is empty or not valid base32.
///
/// ```
/// use std::time::{Duration, UNIX_EPOCH};
/// use udibo_oauth2_identity::mfa::{
///     TotpKey, TotpSettings, TotpVerification, generate_totp_code, verify_totp_code,
/// };
///
/// let key = TotpKey::Base32("JBSWY3DPEHPK3PXP");
/// let settings = TotpSettings::default();
/// let at = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
/// let code = generate_totp_code(key, at, &settings)?;
/// assert_eq!(
///     verify_totp_code(key, &code, at, &settings, 1)?,
///     TotpVerification::Valid { matched_step: 56_666_666 }
/// );
/// # Ok::<(), udibo_oauth2_identity::error::IdentityError>(())
/// ```
pub fn verify_totp_code(
    key: TotpKey<'_>,
    code: &str,
    at: SystemTime,
    settings: &TotpSettings,
    windows: u32,
) -> Result<TotpVerification, IdentityError> {
    let code: String = code.chars().filter(|&c| !is_js_whitespace(c)).collect();
    if code.is_empty()
        || !code.bytes().all(|b| b.is_ascii_digit())
        || code.len() != settings.digits.get() as usize
    {
        return Ok(TotpVerification::Invalid);
    }
    let key = key.bytes()?;
    let step = time_step(at, settings.period_seconds);
    let windows = i128::from(windows);
    let mut matched = None;
    for offset in -windows..=windows {
        let Ok(candidate) = u64::try_from(step + offset) else {
            continue;
        };
        if constant_time_eq(hotp(&key, candidate, settings).as_bytes(), code.as_bytes()) {
            matched = Some(candidate);
        }
    }
    Ok(match matched {
        Some(matched_step) => TotpVerification::Valid { matched_step },
        None => TotpVerification::Invalid,
    })
}
