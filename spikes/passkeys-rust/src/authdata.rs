//! Reads the stored fields webauthn-rs-core does not hand back: the COSE key
//! exactly as the authenticator encoded it, and the AAGUID.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_cbor_2::Value;

pub struct AttestedCredential {
    pub aaguid: String,
    pub cose_public_key: Vec<u8>,
}

pub fn attested_credential(attestation_object_b64: &str) -> Option<AttestedCredential> {
    let bytes = URL_SAFE_NO_PAD.decode(attestation_object_b64).ok()?;
    let Value::Map(map) = serde_cbor_2::from_slice::<Value>(&bytes).ok()? else {
        return None;
    };
    let Value::Bytes(auth_data) = map.get(&Value::Text("authData".into()))? else {
        return None;
    };
    const HEADER: usize = 32 + 1 + 4;
    const ATTESTED_CREDENTIAL_DATA: u8 = 0x40;
    if auth_data.len() < HEADER + 18 || auth_data[32] & ATTESTED_CREDENTIAL_DATA == 0 {
        return None;
    }
    let aaguid = &auth_data[HEADER..HEADER + 16];
    let id_len = u16::from_be_bytes([auth_data[HEADER + 16], auth_data[HEADER + 17]]) as usize;
    let key_start = HEADER + 18 + id_len;
    let rest = auth_data.get(key_start..)?;
    let mut de = serde_cbor_2::Deserializer::from_slice(rest);
    Value::deserialize(&mut de).ok()?;
    let key_len = de.byte_offset();
    Some(AttestedCredential {
        aaguid: format_uuid(aaguid),
        cose_public_key: rest[..key_len].to_vec(),
    })
}

fn format_uuid(b: &[u8]) -> String {
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}
