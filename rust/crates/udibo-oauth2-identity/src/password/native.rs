use std::sync::{Mutex, PoisonError};

use argon2::{Algorithm, Argon2, Params, Version};
use async_trait::async_trait;
use udibo_oauth2::crypto;

use super::{
    PBKDF2_SHA256, PasswordCredential, PasswordHashParams, PasswordHasher, PasswordIdentityService,
};
use crate::encoding::hex;

const SETTINGS: &str = "v=19,m=32768,p=1";

/// Argon2id v19. Reuse one instance to serialize memory-intensive work.
/// Like the PBKDF2 hasher this runs on the calling thread.
#[derive(Default, Debug)]
pub struct Argon2idPasswordHasher {
    slot: Mutex<()>,
}

impl Argon2idPasswordHasher {
    fn derive(&self, password: &str, salt: &[u8; 16], memory: u32) -> Option<String> {
        let params = Params::new(memory, 2, 1, Some(32)).ok()?;
        let _permit = self.slot.lock().unwrap_or_else(PoisonError::into_inner);
        let mut digest = [0; 32];
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(password.as_bytes(), salt, &mut digest)
            .ok()?;
        Some(hex(&digest))
    }

    fn profile(credential: &PasswordCredential) -> Option<([u8; 16], u32)> {
        let p = credential.params.as_ref()?;
        if p.algorithm != "argon2id"
            || p.iterations != 2
            || credential.salt.len() != 32
            || credential.hash.len() != 64
            || !credential
                .salt
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return None;
        }
        let memory = match p.settings.as_deref()? {
            SETTINGS => 32768,
            "v=19,m=19456,p=1" => 19456,
            "v=19,m=65536,p=1" => 65536,
            _ => return None,
        };
        let mut salt = [0; 16];
        for (byte, pair) in salt
            .iter_mut()
            .zip(credential.salt.as_bytes().as_chunks::<2>().0)
        {
            *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
        }
        Some((salt, memory))
    }
}

#[async_trait]
impl PasswordHasher for Argon2idPasswordHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        let mut salt = [0; 16];
        crypto::fill_random(&mut salt);
        let mut params = PasswordHashParams::new("argon2id", 2);
        params.settings = Some(SETTINGS.to_owned());
        let hash = self.derive(password, &salt, 32768).unwrap_or_default();
        PasswordCredential::new(hash, hex(&salt), Some(params))
    }

    async fn verify(&self, password: &str, c: &PasswordCredential) -> bool {
        let Some((salt, memory)) = Self::profile(c) else {
            self.hash(password).await;
            return false;
        };
        self.derive(password, &salt, memory)
            .is_some_and(|digest| crypto::timing_safe_equal_string(&digest, &c.hash))
    }

    fn needs_rehash(&self, c: &PasswordCredential) -> bool {
        c.params.as_ref().and_then(|p| p.settings.as_deref()) == Some("v=19,m=19456,p=1")
    }
}

#[derive(Default, Debug)]
enum Policy {
    #[default]
    ReadBoth,
    Argon2id,
    Reverse,
}

/// Read both formats. The default writes PBKDF2 without migrating Argon2id records.
#[derive(Default, Debug)]
pub struct MixedPasswordHasher {
    pb: PasswordIdentityService,
    argon: Argon2idPasswordHasher,
    policy: Policy,
}

impl MixedPasswordHasher {
    /// Retain a deployment's configured PBKDF2 work factor during migration.
    #[must_use]
    pub fn with_iterations(mut self, iterations: std::num::NonZeroU32) -> Self {
        self.pb = self.pb.with_iterations(iterations);
        self
    }

    /// Write Argon2id and migrate verified PBKDF2 credentials.
    pub fn write_argon2id() -> Self {
        Self {
            policy: Policy::Argon2id,
            ..Self::default()
        }
    }

    /// Deliberately convert verified Argon2id credentials back to PBKDF2.
    pub fn migrate_from_argon2id() -> Self {
        Self {
            policy: Policy::Reverse,
            ..Self::default()
        }
    }
}

#[async_trait]
impl PasswordHasher for MixedPasswordHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        match self.policy {
            Policy::Argon2id => self.argon.hash(password).await,
            _ => self.pb.hash(password).await,
        }
    }

    async fn verify(&self, password: &str, c: &PasswordCredential) -> bool {
        if c.params.as_ref().is_some_and(|p| p.algorithm == "argon2id") {
            self.argon.verify(password, c).await
        } else {
            self.pb.verify(password, c).await
        }
    }

    fn needs_rehash(&self, c: &PasswordCredential) -> bool {
        match c.params.as_ref().map(|p| p.algorithm.as_str()) {
            Some("argon2id") => {
                matches!(self.policy, Policy::Reverse)
                    || (matches!(self.policy, Policy::Argon2id) && self.argon.needs_rehash(c))
            }
            Some(PBKDF2_SHA256) | None => {
                matches!(self.policy, Policy::Argon2id) || self.pb.needs_rehash(c)
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_rollback_preserves_argon_until_explicit_migration() {
        futures_executor::block_on(async {
            let reader = MixedPasswordHasher::default();
            let forward = MixedPasswordHasher::write_argon2id();
            let reverse = MixedPasswordHasher::migrate_from_argon2id();
            let password = "owl bridge";
            let old = reader.hash(password).await;
            assert!(forward.verify(password, &old).await);
            assert!(forward.needs_rehash(&old));
            let mut argon = forward.hash(password).await;
            assert!(reader.verify(password, &argon).await);
            assert!(!reader.needs_rehash(&argon));
            assert!(!reverse.verify("wrong", &argon).await);
            assert!(reverse.needs_rehash(&argon));
            argon.params.as_mut().unwrap().settings = Some("v=19,m=99999999,p=1".into());
            assert!(!forward.verify(password, &argon).await);
        });
    }
}
