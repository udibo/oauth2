//! The relying-party side of WebAuthn Level 3 (sections 7.1 and 7.2), with
//! attestation never requested: client data, authenticator data, COSE keys
//! and the assertion signature. Each step matches what
//! `@simplewebauthn/server` 14.0.3 checks for the TypeScript service, except
//! where PORTING.md lists a stricter rule. Every failure is
//! [`Invalid`]: the service reports it without saying which step failed.

use serde::Deserialize;
use serde_json::{Map, Value, json};
use udibo_oauth2::crypto::{
    HashAlgorithm, PublicKeyAlgorithm, VerifyingKey, base64url_decode, base64url_encode,
    constant_time_eq, digest,
};

use super::PasskeyAlgorithm;
use crate::cbor::{self, Cbor, Encoding};

/// A response failed verification. Deliberately carries nothing: the
/// service answers `invalid` whatever the step.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Invalid;

impl From<cbor::CborError> for Invalid {
    fn from(_: cbor::CborError) -> Self {
        Self
    }
}

/// The longest base64url field read, in characters, before decoding. An
/// ML-DSA-87 key and signature need about 10 KB together.
pub(crate) const MAX_FIELD_CHARS: usize = 64 * 1024;
/// The longest credential id accepted at registration (WebAuthn L3 caps it).
pub(crate) const MAX_CREDENTIAL_ID_BYTES: usize = 1023;
/// The most transports stored, and the longest one.
pub(crate) const MAX_TRANSPORTS: usize = 8;
const MAX_TRANSPORT_BYTES: usize = 32;

const FLAG_UP: u8 = 1 << 0;
const FLAG_UV: u8 = 1 << 2;
const FLAG_BE: u8 = 1 << 3;
const FLAG_BS: u8 = 1 << 4;
const FLAG_AT: u8 = 1 << 6;
const FLAG_ED: u8 = 1 << 7;

/// What the ceremony expects of a response.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Expected<'a> {
    pub(crate) challenge: &'a str,
    pub(crate) origins: &'a [String],
    pub(crate) top_origins: &'a [String],
    pub(crate) rp_id: &'a str,
}

/// A registration that verified.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedRegistration {
    pub(crate) credential_id: String,
    pub(crate) public_key: Vec<u8>,
    pub(crate) sign_count: u32,
    pub(crate) transports: Vec<String>,
    pub(crate) aaguid: String,
    pub(crate) multi_device: bool,
    pub(crate) backed_up: bool,
    pub(crate) user_verified: bool,
}

/// An assertion that verified.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct VerifiedAssertion {
    pub(crate) sign_count: u32,
    pub(crate) multi_device: bool,
    pub(crate) backed_up: bool,
    pub(crate) user_verified: bool,
}

/// The credential data a registration's authenticator data carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AttestedCredential<'a> {
    pub(crate) aaguid: &'a [u8],
    pub(crate) credential_id: &'a [u8],
    pub(crate) public_key: &'a [u8],
}

/// Authenticator data, parsed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct AuthenticatorData<'a> {
    pub(crate) rp_id_hash: &'a [u8],
    pub(crate) flags: u8,
    pub(crate) sign_count: u32,
    pub(crate) attested: Option<AttestedCredential<'a>>,
}

impl AuthenticatorData<'_> {
    fn has(&self, flag: u8) -> bool {
        self.flags & flag != 0
    }

    /// `parseBackupFlags`: backed up but not backup-eligible is impossible.
    fn backup(&self) -> Result<(bool, bool), Invalid> {
        let (eligible, backed_up) = (self.has(FLAG_BE), self.has(FLAG_BS));
        if backed_up && !eligible {
            return Err(Invalid);
        }
        Ok((eligible, backed_up))
    }
}

/// Parses authenticator data the way SimpleWebAuthn's
/// `parseAuthenticatorData` does: the credential public key and the
/// extensions must be minimally encoded CBOR, so the bytes read are what
/// re-encoding gives, and nothing may follow them.
pub(crate) fn parse_authenticator_data(bytes: &[u8]) -> Result<AuthenticatorData<'_>, Invalid> {
    let rp_id_hash = bytes.get(..32).ok_or(Invalid)?;
    let flags = *bytes.get(32).ok_or(Invalid)?;
    let counter: [u8; 4] = bytes
        .get(33..37)
        .ok_or(Invalid)?
        .try_into()
        .map_err(|_| Invalid)?;
    let mut rest = bytes.get(37..).ok_or(Invalid)?;
    let mut attested = None;
    if flags & FLAG_AT != 0 {
        let aaguid = rest.get(..16).ok_or(Invalid)?;
        let length: [u8; 2] = rest
            .get(16..18)
            .ok_or(Invalid)?
            .try_into()
            .map_err(|_| Invalid)?;
        let length = usize::from(u16::from_be_bytes(length));
        let end = 18usize.checked_add(length).ok_or(Invalid)?;
        let credential_id = rest.get(18..end).ok_or(Invalid)?;
        let after_id = rest.get(end..).ok_or(Invalid)?;
        let (_, after_key) = cbor::decode_first(after_id, Encoding::Minimal)?;
        let key_len = after_id.len().checked_sub(after_key.len()).ok_or(Invalid)?;
        let public_key = after_id.get(..key_len).ok_or(Invalid)?;
        attested = Some(AttestedCredential {
            aaguid,
            credential_id,
            public_key,
        });
        rest = after_key;
    }
    if flags & FLAG_ED != 0 {
        let (extensions, after) = cbor::decode_first(rest, Encoding::Minimal)?;
        if !matches!(extensions, Cbor::Map(_)) {
            return Err(Invalid);
        }
        rest = after;
    }
    if !rest.is_empty() {
        return Err(Invalid);
    }
    Ok(AuthenticatorData {
        rp_id_hash,
        flags,
        sign_count: u32::from_be_bytes(counter),
        attested,
    })
}

fn decode_field(value: &str) -> Result<Vec<u8>, Invalid> {
    if value.len() > MAX_FIELD_CHARS {
        return Err(Invalid);
    }
    base64url_decode(value).map_err(|_| Invalid)
}

/// Whether `value` is canonical unpadded base64url: what decoding it and
/// encoding again gives back.
pub(crate) fn is_canonical_base64url(value: &str) -> bool {
    base64url_decode(value).is_ok_and(|bytes| base64url_encode(&bytes) == value)
}

/// JavaScript truthiness of a JSON value.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null | Value::Bool(false)) => false,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(_) => true,
    }
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: Option<Value>,
    challenge: Option<Value>,
    origin: Option<Value>,
    #[serde(rename = "tokenBinding")]
    token_binding: Option<Value>,
    #[serde(rename = "crossOrigin")]
    cross_origin: Option<Value>,
    #[serde(rename = "topOrigin")]
    top_origin: Option<Value>,
}

#[derive(Clone, Copy)]
enum Ceremony {
    Create,
    Get,
}

fn is_string(value: Option<&Value>, expected: &str) -> bool {
    matches!(value, Some(Value::String(text)) if text == expected)
}

/// Checks `clientDataJSON`, which must be a JSON object, and answers its raw
/// bytes for hashing. A repeated known member, a byte-order mark and invalid
/// UTF-8 are refused (stricter than `JSON.parse`).
fn check_client_data(
    encoded: &str,
    ceremony: Ceremony,
    expected: &Expected<'_>,
) -> Result<Vec<u8>, Invalid> {
    let bytes = decode_field(encoded)?;
    if bytes.starts_with(&[0xef, 0xbb, 0xbf]) || std::str::from_utf8(&bytes).is_err() {
        return Err(Invalid);
    }
    // The derived struct would also read a JSON array; `JSON.parse` gives
    // an array no `type`, so only an object may verify.
    serde_json::from_slice::<Map<String, Value>>(&bytes).map_err(|_| Invalid)?;
    let data: ClientData = serde_json::from_slice(&bytes).map_err(|_| Invalid)?;
    let (kind, statuses) = match ceremony {
        Ceremony::Create => ("webauthn.create", ["present", "supported", "not-supported"]),
        Ceremony::Get => ("webauthn.get", ["present", "supported", "notSupported"]),
    };
    if !is_string(data.kind.as_ref(), kind)
        || !is_string(data.challenge.as_ref(), expected.challenge)
    {
        return Err(Invalid);
    }
    if (truthy(data.cross_origin.as_ref()) || truthy(data.top_origin.as_ref()))
        && !(truthy(data.cross_origin.as_ref())
            && matches!(&data.top_origin, Some(Value::String(top)) if expected.top_origins.iter().any(|allowed| allowed == top)))
    {
        return Err(Invalid);
    }
    let origin_allowed = match &data.origin {
        Some(Value::String(origin)) => expected.origins.iter().any(|allowed| allowed == origin),
        _ => false,
    };
    if !origin_allowed {
        return Err(Invalid);
    }
    if truthy(data.token_binding.as_ref()) {
        let status = match &data.token_binding {
            Some(Value::Object(binding)) => binding.get("status"),
            _ => return Err(Invalid),
        };
        if !matches!(status, Some(Value::String(status)) if statuses.contains(&status.as_str())) {
            return Err(Invalid);
        }
    }
    Ok(bytes)
}

fn check_rp_id_hash(data: &AuthenticatorData<'_>, rp_id: &str) -> Result<(), Invalid> {
    let expected = digest(HashAlgorithm::Sha256, rp_id.as_bytes());
    if !constant_time_eq(data.rp_id_hash, &expected) {
        return Err(Invalid);
    }
    Ok(())
}

fn format_aaguid(bytes: &[u8]) -> String {
    let hex: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    [0..8, 8..12, 12..16, 16..20, 20..32]
        .into_iter()
        .filter_map(|range| hex.get(range))
        .collect::<Vec<_>>()
        .join("-")
}

fn credential_type_and_id(id: &str, raw_id: &str, kind: &str) -> Result<(), Invalid> {
    if id.is_empty() || id != raw_id || kind != "public-key" {
        return Err(Invalid);
    }
    Ok(())
}

/// The fields of a registration response the verifier reads.
pub(crate) struct RegistrationInput<'a> {
    pub(crate) id: &'a str,
    pub(crate) raw_id: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) client_data_json: &'a str,
    pub(crate) attestation_object: &'a str,
    pub(crate) transports: &'a [String],
}

/// Verifies a registration response (WebAuthn L3 7.1) with attestation
/// ignored, and the credential key's algorithm checked against `allowed`.
pub(crate) fn verify_registration(
    input: &RegistrationInput<'_>,
    expected: &Expected<'_>,
    allowed: &[PasskeyAlgorithm],
) -> Result<VerifiedRegistration, Invalid> {
    let attestation_bytes = decode_field(input.attestation_object)?;
    let attestation = cbor::decode(&attestation_bytes, Encoding::Lenient)?;
    let (Some(Cbor::Text(_)), Some(Cbor::Map(_)), Some(Cbor::Bytes(auth_data))) = (
        attestation.get_text("fmt"),
        attestation.get_text("attStmt"),
        attestation.get_text("authData"),
    ) else {
        return Err(Invalid);
    };
    credential_type_and_id(input.id, input.raw_id, input.kind)?;
    check_client_data(input.client_data_json, Ceremony::Create, expected)?;
    let data = parse_authenticator_data(auth_data)?;
    check_rp_id_hash(&data, expected.rp_id)?;
    if !data.has(FLAG_UP) {
        return Err(Invalid);
    }
    let attested = data.attested.ok_or(Invalid)?;
    if attested.credential_id.is_empty() || attested.credential_id.len() > MAX_CREDENTIAL_ID_BYTES {
        return Err(Invalid);
    }
    let credential_id = base64url_encode(attested.credential_id);
    if input.id != credential_id {
        return Err(Invalid);
    }
    let algorithm = read_cose_key(attested.public_key)?.0;
    if !allowed.contains(&algorithm) {
        return Err(Invalid);
    }
    let (multi_device, backed_up) = data.backup()?;
    Ok(VerifiedRegistration {
        credential_id,
        public_key: attested.public_key.to_vec(),
        sign_count: data.sign_count,
        transports: input
            .transports
            .iter()
            .filter(|transport| !transport.is_empty() && transport.len() <= MAX_TRANSPORT_BYTES)
            .take(MAX_TRANSPORTS)
            .cloned()
            .collect(),
        aaguid: format_aaguid(attested.aaguid),
        multi_device,
        backed_up,
        user_verified: data.has(FLAG_UV),
    })
}

/// The fields of an authentication response the verifier reads.
pub(crate) struct AssertionInput<'a> {
    pub(crate) id: &'a str,
    pub(crate) raw_id: &'a str,
    pub(crate) kind: &'a str,
    pub(crate) client_data_json: &'a str,
    pub(crate) authenticator_data: &'a str,
    pub(crate) signature: &'a str,
}

/// Verifies an assertion (WebAuthn L3 7.2) against a stored COSE key. The
/// sign count and backup-eligibility rules are the caller's.
pub(crate) fn verify_assertion(
    input: &AssertionInput<'_>,
    expected: &Expected<'_>,
    stored_public_key: &[u8],
) -> Result<VerifiedAssertion, Invalid> {
    credential_type_and_id(input.id, input.raw_id, input.kind)?;
    let client_data = check_client_data(input.client_data_json, Ceremony::Get, expected)?;
    let auth_data_bytes = decode_field(input.authenticator_data)?;
    let signature = decode_field(input.signature)?;
    let data = parse_authenticator_data(&auth_data_bytes)?;
    check_rp_id_hash(&data, expected.rp_id)?;
    if !data.has(FLAG_UP) {
        return Err(Invalid);
    }
    let (algorithm, key) = read_cose_key(stored_public_key)?;
    let (multi_device, backed_up) = data.backup()?;
    let signature = match algorithm {
        PasskeyAlgorithm::Es256 => der_signature_to_raw(&signature)?,
        _ => signature,
    };
    let mut signed = auth_data_bytes.clone();
    signed.extend_from_slice(&digest(HashAlgorithm::Sha256, &client_data));
    if !key.verify(&signed, &signature) {
        return Err(Invalid);
    }
    Ok(VerifiedAssertion {
        sign_count: data.sign_count,
        multi_device,
        backed_up,
        user_verified: data.has(FLAG_UV),
    })
}

fn exact_bytes<'a>(value: Option<&Cbor<'a>>, len: usize) -> Result<&'a [u8], Invalid> {
    match value {
        Some(Cbor::Bytes(bytes)) if bytes.len() == len => Ok(bytes),
        _ => Err(Invalid),
    }
}

fn any_bytes<'a>(value: Option<&Cbor<'a>>) -> Result<&'a [u8], Invalid> {
    match value {
        Some(Cbor::Bytes(bytes)) if !bytes.is_empty() => Ok(bytes),
        _ => Err(Invalid),
    }
}

fn int(value: Option<&Cbor<'_>>) -> Option<i64> {
    value.and_then(Cbor::as_i64)
}

fn object(value: Value) -> Map<String, Value> {
    match value {
        Value::Object(map) => map,
        _ => Map::new(),
    }
}

/// Reads a stored COSE key: minimally encoded, its `alg` one of the six
/// passkey algorithms, and its key type, curve and sizes those of that
/// algorithm (`keyMatchesItsAlgorithm`), as a [`VerifyingKey`].
pub(crate) fn read_cose_key(bytes: &[u8]) -> Result<(PasskeyAlgorithm, VerifyingKey), Invalid> {
    let key = cbor::decode(bytes, Encoding::Minimal)?;
    let algorithm = int(key.get_int(3))
        .and_then(PasskeyAlgorithm::from_cose)
        .ok_or(Invalid)?;
    let kty = int(key.get_int(1));
    let (jwk, public) = match algorithm {
        PasskeyAlgorithm::Es256 => {
            if kty != Some(2) || int(key.get_int(-1)) != Some(1) {
                return Err(Invalid);
            }
            let x = exact_bytes(key.get_int(-2), 32)?;
            let y = exact_bytes(key.get_int(-3), 32)?;
            (
                json!({ "kty": "EC", "crv": "P-256", "x": base64url_encode(x), "y": base64url_encode(y) }),
                PublicKeyAlgorithm::Es256,
            )
        }
        PasskeyAlgorithm::EdDsa => {
            if kty != Some(1) || int(key.get_int(-1)) != Some(6) {
                return Err(Invalid);
            }
            let x = exact_bytes(key.get_int(-2), 32)?;
            (
                json!({ "kty": "OKP", "crv": "Ed25519", "x": base64url_encode(x) }),
                PublicKeyAlgorithm::EdDsa,
            )
        }
        PasskeyAlgorithm::Rs256 => {
            if kty != Some(3) {
                return Err(Invalid);
            }
            let n = any_bytes(key.get_int(-1))?;
            let e = any_bytes(key.get_int(-2))?;
            (
                json!({ "kty": "RSA", "n": base64url_encode(n), "e": base64url_encode(e) }),
                PublicKeyAlgorithm::Rs256,
            )
        }
        PasskeyAlgorithm::MlDsa44 | PasskeyAlgorithm::MlDsa65 | PasskeyAlgorithm::MlDsa87 => {
            if kty != Some(7) {
                return Err(Invalid);
            }
            let (size, public) = match algorithm {
                PasskeyAlgorithm::MlDsa44 => (1312, PublicKeyAlgorithm::MlDsa44),
                PasskeyAlgorithm::MlDsa65 => (1952, PublicKeyAlgorithm::MlDsa65),
                _ => (2592, PublicKeyAlgorithm::MlDsa87),
            };
            let bytes = exact_bytes(key.get_int(-1), size)?;
            (
                json!({ "kty": "AKP", "alg": algorithm.as_str(), "pub": base64url_encode(bytes) }),
                public,
            )
        }
    };
    let key = VerifyingKey::from_jwk(public, &object(jwk)).map_err(|_| Invalid)?;
    Ok((algorithm, key))
}

/// Converts an ASN.1 DER ECDSA P-256 signature to `r || s`. Strict DER:
/// short-form lengths only (a P-256 signature never needs more), no
/// trailing bytes, positive minimal integers of at most 33 bytes.
pub(crate) fn der_signature_to_raw(der: &[u8]) -> Result<Vec<u8>, Invalid> {
    let (&tag, rest) = der.split_first().ok_or(Invalid)?;
    let (&length, body) = rest.split_first().ok_or(Invalid)?;
    if tag != 0x30 || length >= 0x80 || usize::from(length) != body.len() {
        return Err(Invalid);
    }
    let (r, rest) = der_integer(body)?;
    let (s, rest) = der_integer(rest)?;
    if !rest.is_empty() {
        return Err(Invalid);
    }
    let mut raw = vec![0; 64];
    let r_start = 32usize.checked_sub(r.len()).ok_or(Invalid)?;
    let s_start = 64usize.checked_sub(s.len()).ok_or(Invalid)?;
    raw.get_mut(r_start..32).ok_or(Invalid)?.copy_from_slice(r);
    raw.get_mut(s_start..64).ok_or(Invalid)?.copy_from_slice(s);
    Ok(raw)
}

fn der_integer(input: &[u8]) -> Result<(&[u8], &[u8]), Invalid> {
    let (&tag, rest) = input.split_first().ok_or(Invalid)?;
    let (&length, rest) = rest.split_first().ok_or(Invalid)?;
    let length = usize::from(length);
    if tag != 0x02 || length == 0 || length > 33 {
        return Err(Invalid);
    }
    let value = rest.get(..length).ok_or(Invalid)?;
    let rest = rest.get(length..).ok_or(Invalid)?;
    let first = *value.first().ok_or(Invalid)?;
    if first & 0x80 != 0 {
        return Err(Invalid);
    }
    let magnitude = if first == 0 {
        let tail = value.get(1..).ok_or(Invalid)?;
        match tail.first() {
            Some(next) if next & 0x80 != 0 => tail,
            Some(_) => return Err(Invalid),
            None => tail,
        }
    } else {
        value
    };
    if magnitude.len() > 32 {
        return Err(Invalid);
    }
    Ok((magnitude, rest))
}

#[cfg(test)]
mod tests;
