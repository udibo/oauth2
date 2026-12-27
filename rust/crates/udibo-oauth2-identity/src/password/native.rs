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
        #[cfg(test)]
        super::DERIVATIONS.with_borrow_mut(|calls| calls.push(("argon", memory)));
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
    /// Set the PBKDF2 work budget for verification and writing.
    ///
    /// # Panics
    /// Panics if the configured budget exceeds 10,000,000 iterations.
    #[must_use]
    pub fn with_iterations(mut self, iterations: std::num::NonZeroU32) -> Self {
        assert!(iterations.get() <= 10_000_000, "mixed PBKDF2 work limit");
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

    // The service hashes for unknown identifiers. Execute the same sequence on
    // that path and when checking a stored row, including all supported profiles.
    fn work(&self, password: &str, row: Option<&PasswordCredential>) -> (PasswordCredential, bool) {
        let mut salt = [0; 16];
        crypto::fill_random(&mut salt);
        let text = hex(&salt);
        let budget = self.pb.iterations();
        let pb = row.and_then(|c| {
            let n = match &c.params {
                Some(p) if p.algorithm == PBKDF2_SHA256 && p.settings.is_none() => p.iterations,
                None => super::LEGACY_PBKDF2_ITERATIONS,
                _ => return None,
            };
            (1..=budget).contains(&n).then_some((c.salt.as_str(), n))
        });
        let (pb_salt, n) = pb.unwrap_or((&text, budget));
        let mut digest = super::hash_password(password, pb_salt, n);
        self.pb.spend_remaining_work(password, n);
        let expected = row.map_or(
            "0000000000000000000000000000000000000000000000000000000000000000",
            |c| c.hash.as_str(),
        );
        let mut matched = crypto::timing_safe_equal_string(&digest, expected) && pb.is_some();
        let mut params = PasswordHashParams::new(PBKDF2_SHA256, budget);
        let (raw, selected) = row
            .and_then(Argon2idPasswordHasher::profile)
            .unwrap_or((salt, 0));
        for memory in [19456, 32768, 65536] {
            let value = self
                .argon
                .derive(password, &raw, memory)
                .unwrap_or_default();
            if crypto::timing_safe_equal_string(&value, expected) && selected == memory {
                matched = true;
            }
            if matches!(self.policy, Policy::Argon2id) && memory == 32768 {
                digest = value;
                params = PasswordHashParams::new("argon2id", 2);
                params.settings = Some(SETTINGS.to_owned());
            }
        }
        (PasswordCredential::new(digest, text, Some(params)), matched)
    }
}

#[async_trait]
impl PasswordHasher for MixedPasswordHasher {
    async fn hash(&self, password: &str) -> PasswordCredential {
        self.work(password, None).0
    }

    async fn verify(&self, password: &str, c: &PasswordCredential) -> bool {
        self.work(password, Some(c)).1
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
    fn native_credentials() {
        #[derive(serde::Deserialize)]
        struct Row {
            writer: String,
            password: String,
            credential: PasswordCredential,
        }
        #[derive(serde::Deserialize)]
        struct Cases {
            cases: Vec<Row>,
        }
        let vectors: Cases = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../conformance/vectors/password-credentials.json"
        )))
        .unwrap();
        let reader = MixedPasswordHasher::default();
        assert!(!vectors.cases.is_empty());
        for row in vectors.cases {
            assert!(
                futures_executor::block_on(reader.verify(&row.password, &row.credential)),
                "{}",
                row.writer
            );
        }
    }

    #[test]
    fn native_profiles_and_limits() {
        futures_executor::block_on(async {
            let n = std::num::NonZeroU32::new(8).unwrap();
            let forward = MixedPasswordHasher::write_argon2id().with_iterations(n);
            for (memory, digest) in [
                (
                    19456,
                    "794a6a97cb4276bbc583b3350b5e828d58b9422cf60d919f65960c202a162250",
                ),
                (
                    65536,
                    "2164bd90a0b24e5c4d0aa30035d9e48fb19f49707afd8c6809ac023674b55b0e",
                ),
            ] {
                let mut params = PasswordHashParams::new("argon2id", 2);
                params.settings = Some(format!("v=19,m={memory},p=1"));
                let c = PasswordCredential::new(
                    digest,
                    "00112233445566778899aabbccddeeff",
                    Some(params),
                );
                assert!(forward.verify("forest owl", &c).await);
                assert_eq!(forward.needs_rehash(&c), memory == 19456);
                let mut bad = c.clone();
                bad.hash.pop();
                assert!(!forward.argon.verify("forest owl", &bad).await);
                let mut bad = c.clone();
                bad.salt.make_ascii_uppercase();
                assert!(!forward.argon.verify("forest owl", &bad).await);
                let mut bad = c;
                bad.params.as_mut().unwrap().settings = None;
                assert!(!forward.argon.verify("forest owl", &bad).await);
            }
            let mut c = forward.pb.hash("example").await;
            c.params.as_mut().unwrap().settings = Some("extra".to_owned());
            assert!(!forward.pb.verify("example", &c).await);
            c.params = Some(PasswordHashParams::new(PBKDF2_SHA256, 10_000_001));
            super::super::DERIVATIONS.with_borrow_mut(Vec::clear);
            assert!(!forward.pb.verify("example", &c).await);
            super::super::DERIVATIONS.with_borrow(|calls| assert_eq!(calls, &[("pb", 8)]));
        });
    }

    #[test]
    #[should_panic(expected = "mixed PBKDF2 work limit")]
    fn bounds_the_mixed_budget() {
        let _ = MixedPasswordHasher::default()
            .with_iterations(std::num::NonZeroU32::new(10_000_001).unwrap());
    }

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
