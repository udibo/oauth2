//! The passkey store contract, field for field the TypeScript `Passkey`,
//! `PasskeyChallenge`, `PasskeyStore` and `PasskeyChallengeStore`.

use std::collections::HashMap;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// A stored passkey. Serializes to the same JSON the TypeScript fixtures use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Passkey {
    pub credential_id: String,
    pub user_id: String,
    pub rp_id: String,
    #[serde(with = "b64")]
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub transports: Vec<String>,
    pub aaguid: String,
    pub multi_device: bool,
    pub backed_up: bool,
    pub name: String,
    pub created_at: String,
    pub last_used_at: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Ceremony {
    Registration,
    Authentication,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PasskeyChallenge {
    pub challenge: String,
    pub ceremony: Ceremony,
    pub rp_id: String,
    pub user_id: Option<String>,
    pub expires_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddResult {
    Added,
    Duplicate,
    LimitReached,
}

#[derive(Clone, Debug)]
pub struct PasskeyUse {
    pub previous_sign_count: u32,
    pub sign_count: u32,
    pub backed_up: bool,
    pub used_at: String,
}

pub trait PasskeyStore {
    fn list_passkeys(&self, user_id: &str, rp_id: Option<&str>) -> Vec<Passkey>;
    fn find_passkey(&self, credential_id: &str) -> Option<Passkey>;
    fn add_passkey(&self, passkey: Passkey, limit: usize) -> AddResult;
    fn record_use(&self, credential_id: &str, use_: PasskeyUse) -> bool;
}

pub trait PasskeyChallengeStore {
    fn put(&self, ceremony_id: &str, challenge: PasskeyChallenge);
    fn take(&self, ceremony_id: &str) -> Option<PasskeyChallenge>;
}

#[derive(Default)]
pub struct MemoryPasskeyStore {
    passkeys: Mutex<Vec<Passkey>>,
}

impl MemoryPasskeyStore {
    pub fn with(passkeys: Vec<Passkey>) -> Self {
        Self { passkeys: Mutex::new(passkeys) }
    }
}

impl PasskeyStore for MemoryPasskeyStore {
    fn list_passkeys(&self, user_id: &str, rp_id: Option<&str>) -> Vec<Passkey> {
        let passkeys = self.passkeys.lock().unwrap();
        passkeys
            .iter()
            .filter(|p| p.user_id == user_id && rp_id.is_none_or(|rp| p.rp_id == rp))
            .cloned()
            .collect()
    }

    fn find_passkey(&self, credential_id: &str) -> Option<Passkey> {
        let passkeys = self.passkeys.lock().unwrap();
        passkeys.iter().find(|p| p.credential_id == credential_id).cloned()
    }

    fn add_passkey(&self, passkey: Passkey, limit: usize) -> AddResult {
        let mut passkeys = self.passkeys.lock().unwrap();
        if passkeys.iter().any(|p| p.credential_id == passkey.credential_id) {
            return AddResult::Duplicate;
        }
        if passkeys.iter().filter(|p| p.user_id == passkey.user_id).count() >= limit {
            return AddResult::LimitReached;
        }
        passkeys.push(passkey);
        AddResult::Added
    }

    fn record_use(&self, credential_id: &str, use_: PasskeyUse) -> bool {
        let mut passkeys = self.passkeys.lock().unwrap();
        match passkeys.iter_mut().find(|p| p.credential_id == credential_id) {
            Some(p) if p.sign_count == use_.previous_sign_count => {
                p.sign_count = use_.sign_count;
                p.backed_up = use_.backed_up;
                p.last_used_at = Some(use_.used_at);
                true
            }
            _ => false,
        }
    }
}

#[derive(Default)]
pub struct MemoryPasskeyChallengeStore {
    challenges: Mutex<HashMap<String, PasskeyChallenge>>,
}

impl PasskeyChallengeStore for MemoryPasskeyChallengeStore {
    fn put(&self, ceremony_id: &str, challenge: PasskeyChallenge) {
        self.challenges.lock().unwrap().insert(ceremony_id.to_owned(), challenge);
    }

    fn take(&self, ceremony_id: &str) -> Option<PasskeyChallenge> {
        self.challenges.lock().unwrap().remove(ceremony_id)
    }
}

pub(crate) mod b64 {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&URL_SAFE_NO_PAD.encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let s = String::deserialize(d)?;
        URL_SAFE_NO_PAD.decode(s).map_err(serde::de::Error::custom)
    }
}
