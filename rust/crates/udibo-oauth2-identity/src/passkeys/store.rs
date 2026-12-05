//! The passkey records and the two application-owned stores
//! [`PasskeyService`](super::PasskeyService) runs over, with in-memory
//! implementations.

use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::SystemTime;

use async_trait::async_trait;
use udibo_oauth2::clock::{Clock, SystemClock};

use crate::error::IdentityError;

/// A stored passkey. Nothing here is secret.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Passkey {
    /// The credential id, base64url. The registering client chooses it, so
    /// it must be unique across every row
    /// [`PasskeyStore::find_passkey`] can return.
    pub credential_id: String,
    /// The account this passkey signs in to.
    pub user_id: String,
    /// The RP ID the passkey was created under; it works only there.
    pub rp_id: String,
    /// The COSE-encoded public key.
    pub public_key: Vec<u8>,
    /// The last signature counter seen. Synced passkeys always report `0`.
    pub sign_count: u32,
    /// Transport hints the browser reported (`internal`, `hybrid`, `usb`, ...).
    pub transports: Vec<String>,
    /// The authenticator model id the authenticator claims. Unattested, so a
    /// display hint only, never a security decision.
    pub aaguid: String,
    /// Whether the passkey may be synced between devices (the
    /// backup-eligible flag); `false` means bound to one device.
    pub multi_device: bool,
    /// Whether the passkey was synced or backed up when last seen.
    pub backed_up: bool,
    /// A label the person can recognize and change.
    pub name: String,
    /// When it was registered.
    pub created_at: SystemTime,
    /// When it last signed in, or `None` when never.
    pub last_used_at: Option<SystemTime>,
}

/// Which ceremony issued a challenge; a challenge never crosses ceremonies.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PasskeyCeremonyKind {
    /// `startRegistration`.
    Registration,
    /// `startAuthentication`.
    Authentication,
}

/// The server-side half of one ceremony, held in a [`PasskeyChallengeStore`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PasskeyChallenge {
    /// The base64url challenge the browser must sign.
    pub challenge: String,
    /// Which ceremony issued it.
    pub ceremony: PasskeyCeremonyKind,
    /// The RP ID the ceremony runs under.
    pub rp_id: String,
    /// The user the ceremony is bound to: always set for registration, set
    /// for authentication only when the user was already identified.
    pub user_id: Option<String>,
    /// When the challenge stops being accepted.
    pub expires_at: SystemTime,
}

/// App-owned, short-lived storage for ceremony challenges.
/// [`take`](Self::take) must be atomic (Redis `GETDEL`, `DELETE ...
/// RETURNING`): that is what makes each challenge single-use under
/// concurrent submission. Expire entries yourself at or after `expires_at`.
#[async_trait]
pub trait PasskeyChallengeStore: Send + Sync {
    /// Stores a challenge under an unguessable ceremony id.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn put(
        &self,
        ceremony_id: &str,
        challenge: &PasskeyChallenge,
    ) -> Result<(), IdentityError>;

    /// Atomically removes and returns the challenge, or `None` when absent.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn take(&self, ceremony_id: &str) -> Result<Option<PasskeyChallenge>, IdentityError>;
}

/// What [`PasskeyStore::add_passkey`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PasskeyAddResult {
    /// Inserted.
    Added,
    /// The credential id already exists.
    Duplicate,
    /// The user already holds `limit` passkeys.
    LimitReached,
}

/// A verified use of a passkey, for [`PasskeyStore::record_use`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PasskeyUse {
    /// The sign count read before verification: the compare-and-set guard.
    pub previous_sign_count: u32,
    /// The sign count the authenticator just reported.
    pub sign_count: u32,
    /// The backup state the authenticator just reported.
    pub backed_up: bool,
    /// When the passkey was used.
    pub used_at: SystemTime,
}

/// App-owned persistence for [`PasskeyService`](super::PasskeyService).
/// [`MemoryPasskeyStore`] ships for development and tests; check yours with
/// `udibo_oauth2_testing`'s `run_passkey_store_contract_tests!`. Public keys
/// are not secrets.
///
/// Two methods are concurrency guards and must be atomic:
/// [`add_passkey`](Self::add_passkey) (credential-id uniqueness and the
/// per-user cap in one statement or transaction) and
/// [`record_use`](Self::record_use) (a conditional update on the previous
/// sign count).
#[async_trait]
pub trait PasskeyStore: Send + Sync {
    /// The user's passkeys, oldest first; only those under `rp_id` when given.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn list_passkeys(
        &self,
        user_id: &str,
        rp_id: Option<&str>,
    ) -> Result<Vec<Passkey>, IdentityError>;

    /// The passkey with this credential id, or `None`. The uniqueness
    /// [`add_passkey`](Self::add_passkey) enforces must span everything this
    /// lookup searches, never narrower.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn find_passkey(&self, credential_id: &str) -> Result<Option<Passkey>, IdentityError>;

    /// Inserts the passkey unless its credential id already exists or the
    /// user already holds `limit` passkeys.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn add_passkey(
        &self,
        passkey: &Passkey,
        limit: u32,
    ) -> Result<PasskeyAddResult, IdentityError>;

    /// Records a sign-in (sign count, backup state, last-used time) only
    /// while the stored sign count still equals `use.previous_sign_count`.
    /// Answers whether the row changed: `false` when the passkey was removed
    /// meanwhile, so a removed passkey cannot finish one last sign-in.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn record_use(
        &self,
        credential_id: &str,
        passkey_use: &PasskeyUse,
    ) -> Result<bool, IdentityError>;

    /// Renames one of the user's passkeys; `false` when it is not theirs.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn rename_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
        name: &str,
    ) -> Result<bool, IdentityError>;

    /// Deletes one of the user's passkeys; `false` when it is not theirs.
    ///
    /// # Errors
    ///
    /// A store failure.
    async fn remove_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
    ) -> Result<bool, IdentityError>;
}

/// An in-memory [`PasskeyStore`] for development and tests; state is lost on
/// restart.
#[derive(Default)]
pub struct MemoryPasskeyStore {
    passkeys: Mutex<Vec<Passkey>>,
}

impl fmt::Debug for MemoryPasskeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryPasskeyStore").finish_non_exhaustive()
    }
}

impl MemoryPasskeyStore {
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    fn lock(&self) -> MutexGuard<'_, Vec<Passkey>> {
        self.passkeys.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl PasskeyStore for MemoryPasskeyStore {
    async fn list_passkeys(
        &self,
        user_id: &str,
        rp_id: Option<&str>,
    ) -> Result<Vec<Passkey>, IdentityError> {
        Ok(self
            .lock()
            .iter()
            .filter(|passkey| {
                passkey.user_id == user_id && rp_id.is_none_or(|rp_id| passkey.rp_id == rp_id)
            })
            .cloned()
            .collect())
    }

    async fn find_passkey(&self, credential_id: &str) -> Result<Option<Passkey>, IdentityError> {
        Ok(self
            .lock()
            .iter()
            .find(|passkey| passkey.credential_id == credential_id)
            .cloned())
    }

    async fn add_passkey(
        &self,
        passkey: &Passkey,
        limit: u32,
    ) -> Result<PasskeyAddResult, IdentityError> {
        let mut passkeys = self.lock();
        if passkeys
            .iter()
            .any(|existing| existing.credential_id == passkey.credential_id)
        {
            return Ok(PasskeyAddResult::Duplicate);
        }
        let held = passkeys
            .iter()
            .filter(|existing| existing.user_id == passkey.user_id)
            .count();
        if held >= limit as usize {
            return Ok(PasskeyAddResult::LimitReached);
        }
        passkeys.push(passkey.clone());
        Ok(PasskeyAddResult::Added)
    }

    async fn record_use(
        &self,
        credential_id: &str,
        passkey_use: &PasskeyUse,
    ) -> Result<bool, IdentityError> {
        let mut passkeys = self.lock();
        let Some(passkey) = passkeys
            .iter_mut()
            .find(|passkey| passkey.credential_id == credential_id)
        else {
            return Ok(false);
        };
        if passkey.sign_count != passkey_use.previous_sign_count {
            return Ok(false);
        }
        passkey.sign_count = passkey_use.sign_count;
        passkey.backed_up = passkey_use.backed_up;
        passkey.last_used_at = Some(passkey_use.used_at);
        Ok(true)
    }

    async fn rename_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
        name: &str,
    ) -> Result<bool, IdentityError> {
        let mut passkeys = self.lock();
        match passkeys
            .iter_mut()
            .find(|passkey| passkey.credential_id == credential_id && passkey.user_id == user_id)
        {
            Some(passkey) => {
                name.clone_into(&mut passkey.name);
                Ok(true)
            }
            None => Ok(false),
        }
    }

    async fn remove_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
    ) -> Result<bool, IdentityError> {
        let mut passkeys = self.lock();
        let before = passkeys.len();
        passkeys.retain(|passkey| {
            !(passkey.credential_id == credential_id && passkey.user_id == user_id)
        });
        Ok(passkeys.len() != before)
    }
}

/// An in-memory [`PasskeyChallengeStore`] for development and tests.
/// Expired entries are dropped as new ones arrive.
pub struct MemoryPasskeyChallengeStore {
    challenges: Mutex<Vec<(String, PasskeyChallenge)>>,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for MemoryPasskeyChallengeStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryPasskeyChallengeStore")
            .finish_non_exhaustive()
    }
}

impl Default for MemoryPasskeyChallengeStore {
    fn default() -> Self {
        Self::new()
    }
}

impl MemoryPasskeyChallengeStore {
    /// An empty store on the system clock.
    pub fn new() -> Self {
        Self {
            challenges: Mutex::new(Vec::new()),
            clock: Arc::new(SystemClock),
        }
    }

    /// The clock that decides when stored challenges expire.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    fn lock(&self) -> MutexGuard<'_, Vec<(String, PasskeyChallenge)>> {
        self.challenges
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

#[async_trait]
impl PasskeyChallengeStore for MemoryPasskeyChallengeStore {
    async fn put(
        &self,
        ceremony_id: &str,
        challenge: &PasskeyChallenge,
    ) -> Result<(), IdentityError> {
        let now = self.clock.now();
        let mut challenges = self.lock();
        challenges.retain(|(id, stored)| stored.expires_at > now && id != ceremony_id);
        challenges.push((ceremony_id.to_owned(), challenge.clone()));
        Ok(())
    }

    async fn take(&self, ceremony_id: &str) -> Result<Option<PasskeyChallenge>, IdentityError> {
        let mut challenges = self.lock();
        let index = challenges.iter().position(|(id, _)| id == ceremony_id);
        Ok(index.map(|index| challenges.swap_remove(index).1))
    }
}
