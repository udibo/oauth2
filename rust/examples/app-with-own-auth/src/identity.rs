//! The identity provider's own account flows (sign-up, sign-in, password
//! reset and email verification) through `udibo_oauth2_identity`'s
//! [`IdentityService`](udibo_oauth2_identity::service::IdentityService).
//!
//! [`DemoUsers`] is the application's user store: the user records live in
//! the authorization server's [`MemoryUserService`], and the password
//! credentials, the email index and the verified flags beside them. Tokens
//! are single use and hashed at rest in a [`MemoryTokenFlowStore`]; a
//! completed reset ends every session the user had, through
//! [`AppSessions`].
//!
//! The example has no mailer: [`Mailbox`] prints each link to the console
//! (and keeps it, for the tests). A real app sends mail there instead;
//! everything else stays the same. A password-reset request answers the
//! same whether or not the address has an account.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use serde::Deserialize;
use udibo_oauth2::bff::{LogoutCriteria, SessionStore};
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::services::{TokenStore as _, UserService as _};
use udibo_oauth2_identity::delivery::{DeliveryHook, DeliveryMessage};
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::password::PasswordCredential;
use udibo_oauth2_identity::service::{IdentityUserStore, ReplaceCredentialBinding};
use udibo_oauth2_identity::session::RevocableSessionService;
use udibo_oauth2_identity::token_flow::MemoryTokenFlowStore;
use udibo_oauth2_testing::{MemoryTokenStore, MemoryUserService};

use crate::server::{Demo, DemoUser, SessionBoundCodes, SessionBoundDevices};
use crate::sessions::IdpSessions;

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn email_key(email: &str) -> String {
    email.trim().to_lowercase()
}

fn unexpected(error: impl std::fmt::Display) -> IdentityError {
    IdentityError::unexpected(error.to_string())
}

/// The sign-up form's fields.
#[derive(Clone, Debug, Deserialize)]
pub struct SignUpProfile {
    /// The sign-in name.
    pub username: String,
    /// The display name; the username when empty.
    #[serde(default)]
    pub name: String,
    /// The recovery address, if given.
    #[serde(default)]
    pub email: Option<String>,
}

/// The application's user store for the identity flows.
///
/// Two demo shortcuts a real store should not copy: `create` registers the
/// user with the authorization server's store under a throwaway password
/// (the credential that counts is the one kept here), and the email index
/// enforces no uniqueness, so signing up with an address already indexed
/// points later resets at the newest account. A real store writes one row
/// and constrains the address.
pub struct DemoUsers {
    users: Arc<MemoryUserService<Demo>>,
    credentials: Mutex<HashMap<String, PasswordCredential>>,
    by_email: Mutex<HashMap<String, DemoUser>>,
    verified: Mutex<HashSet<String>>,
    sessions: Arc<AppSessions>,
}

impl DemoUsers {
    /// A store over `users`, ending sessions through `sessions` on a reset.
    pub fn new(users: Arc<MemoryUserService<Demo>>, sessions: Arc<AppSessions>) -> Self {
        Self {
            users,
            credentials: Mutex::new(HashMap::new()),
            by_email: Mutex::new(HashMap::new()),
            verified: Mutex::new(HashSet::new()),
            sessions,
        }
    }

    /// Adds a seeded user whose email is already verified, with `credential`.
    ///
    /// # Errors
    ///
    /// When the user exists.
    pub fn seed(
        &self,
        user: DemoUser,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        self.users
            .add(user.clone(), &random_token(16))
            .map_err(unexpected)?;
        lock(&self.credentials).insert(user.id.clone(), credential);
        lock(&self.verified).insert(user.id.clone());
        if let Some(email) = &user.email {
            lock(&self.by_email).insert(email_key(email), user);
        }
        Ok(())
    }

    /// The user with id `user_id`.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn user(
        &self,
        user_id: &str,
    ) -> Result<Option<DemoUser>, udibo_oauth2::error::ServiceError> {
        self.users.get(user_id).await
    }

    /// The user named `username`.
    pub fn find_by_username(&self, username: &str) -> Option<DemoUser> {
        self.users.find_by_username(username)
    }

    /// Whether the user's email address is verified.
    pub fn is_email_verified(&self, user_id: &str) -> bool {
        lock(&self.verified).contains(user_id)
    }
}

#[async_trait]
impl IdentityUserStore for DemoUsers {
    type User = DemoUser;
    type Profile = SignUpProfile;

    async fn create(
        &self,
        profile: SignUpProfile,
        credential: PasswordCredential,
    ) -> Result<DemoUser, IdentityError> {
        let name = if profile.name.is_empty() {
            profile.username.clone()
        } else {
            profile.name
        };
        let user = DemoUser {
            id: format!("user-{}", random_token(16)),
            username: profile.username,
            name,
            max_scope: "read write".to_owned(),
            email: profile.email.filter(|email| !email.is_empty()),
        };
        self.users
            .add(user.clone(), &random_token(16))
            .map_err(unexpected)?;
        lock(&self.credentials).insert(user.id.clone(), credential);
        if let Some(email) = &user.email {
            lock(&self.by_email).insert(email_key(email), user.clone());
        }
        Ok(user)
    }

    async fn find_by_identifier(
        &self,
        identifier: &str,
    ) -> Result<Option<DemoUser>, IdentityError> {
        Ok(self.users.find_by_username(identifier))
    }

    async fn find_by_email(&self, email: &str) -> Result<Option<DemoUser>, IdentityError> {
        Ok(lock(&self.by_email).get(&email_key(email)).cloned())
    }

    async fn email_of(&self, user: &DemoUser) -> Result<Option<String>, IdentityError> {
        Ok(user.email.clone())
    }

    async fn get_credential(
        &self,
        user_id: &str,
    ) -> Result<Option<PasswordCredential>, IdentityError> {
        Ok(lock(&self.credentials).get(user_id).cloned())
    }

    async fn set_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<(), IdentityError> {
        lock(&self.credentials).insert(user_id.to_owned(), credential);
        Ok(())
    }

    async fn reset_credential(
        &self,
        user_id: &str,
        credential: PasswordCredential,
    ) -> Result<u64, IdentityError> {
        lock(&self.credentials).insert(user_id.to_owned(), credential);
        self.sessions.revoke_all_by_user(user_id).await
    }

    async fn replace_credential(
        &self,
        user_id: &str,
        expected: Option<&PasswordCredential>,
        credential: PasswordCredential,
        _binding: ReplaceCredentialBinding,
    ) -> Result<bool, IdentityError> {
        let mut credentials = lock(&self.credentials);
        if credentials.get(user_id) != expected {
            return Ok(false);
        }
        credentials.insert(user_id.to_owned(), credential);
        Ok(true)
    }

    async fn mark_email_verified(
        &self,
        user_id: &str,
        email: Option<&str>,
    ) -> Result<(), IdentityError> {
        let Some(user) = self.users.get(user_id).await.map_err(unexpected)? else {
            return Ok(());
        };
        if let Some(email) = email
            && email_key(user.email.as_deref().unwrap_or_default()) != email_key(email)
        {
            return Ok(());
        }
        lock(&self.verified).insert(user_id.to_owned());
        Ok(())
    }
}

/// Ends a user's sessions when their password changes: the IDP sign-in
/// sessions, the BFF sessions, and every code, device approval and token
/// issued to them, whichever client holds it.
pub struct AppSessions {
    idp: Arc<IdpSessions>,
    codes: Arc<SessionBoundCodes>,
    devices: Arc<SessionBoundDevices>,
    tokens: Arc<MemoryTokenStore<Demo>>,
    bff_sessions: Arc<dyn SessionStore>,
}

impl AppSessions {
    /// Sessions over the app's stores.
    pub fn new(
        idp: Arc<IdpSessions>,
        codes: Arc<SessionBoundCodes>,
        devices: Arc<SessionBoundDevices>,
        tokens: Arc<MemoryTokenStore<Demo>>,
        bff_sessions: Arc<dyn SessionStore>,
    ) -> Self {
        Self {
            idp,
            codes,
            devices,
            tokens,
            bff_sessions,
        }
    }

    /// Signs `user_id` out of the app everywhere but their IDP sessions and
    /// answers how many BFF sessions ended. Codes and approvals go first:
    /// an exchange claims one and saves its tokens in one step, so it
    /// either loses its claim or has saved its tokens before they are
    /// revoked.
    ///
    /// # Errors
    ///
    /// A store failure.
    pub async fn end_app_sessions(&self, user_id: &str) -> Result<u64, IdentityError> {
        self.codes
            .revoke_all_by_user(user_id)
            .await
            .map_err(unexpected)?;
        self.devices
            .revoke_all_by_user(user_id)
            .await
            .map_err(unexpected)?;
        self.tokens
            .revoke_by_user(user_id)
            .await
            .map_err(unexpected)?;
        let Some(logout) = self.bff_sessions.backchannel_logout() else {
            return Ok(0);
        };
        logout
            .destroy_by_logout(&LogoutCriteria::new(Some(user_id.to_owned()), None))
            .await
            .map_err(unexpected)
    }
}

#[async_trait]
impl RevocableSessionService for AppSessions {
    async fn revoke_all_by_user(&self, user_id: &str) -> Result<u64, IdentityError> {
        let idp = self.idp.revoke_user(user_id, None);
        Ok(idp + self.end_app_sessions(user_id).await?)
    }

    async fn revoke_others(
        &self,
        user_id: &str,
        keep_session_id: &str,
    ) -> Result<u64, IdentityError> {
        let idp = self.idp.revoke_user(user_id, Some(keep_session_id));
        Ok(idp + self.end_app_sessions(user_id).await?)
    }
}

/// A link the identity service sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SentLink {
    /// `password-reset` or `email-verification`.
    pub kind: &'static str,
    /// The recipient.
    pub to: String,
    /// The link.
    pub url: String,
    /// The raw token in it.
    pub token: String,
}

/// The console "mailer": prints each link and keeps it.
#[derive(Debug, Default)]
pub struct Mailbox {
    sent: Mutex<Vec<SentLink>>,
}

impl Mailbox {
    /// Every link sent so far.
    pub fn sent(&self) -> Vec<SentLink> {
        lock(&self.sent).clone()
    }

    /// A delivery hook recording `kind`.
    pub fn hook(self: &Arc<Self>, kind: &'static str) -> Arc<dyn DeliveryHook> {
        Arc::new(MailboxHook {
            mailbox: Arc::clone(self),
            kind,
        })
    }
}

struct MailboxHook {
    mailbox: Arc<Mailbox>,
    kind: &'static str,
}

#[async_trait]
impl DeliveryHook for MailboxHook {
    async fn deliver(&self, message: &DeliveryMessage) -> Result<(), IdentityError> {
        let url = message.url.clone().unwrap_or_default();
        tracing_print(self.kind, &message.to, &url);
        lock(&self.mailbox.sent).push(SentLink {
            kind: self.kind,
            to: message.to.clone(),
            url,
            token: message.token.expose_secret().to_owned(),
        });
        Ok(())
    }
}

#[allow(clippy::print_stdout, reason = "the example's mailer is the console")]
fn tracing_print(kind: &str, to: &str, url: &str) {
    println!("[{kind}] link for {to}:\n  {url}");
}

/// A token flow store, for building the service and validating links.
pub fn token_flow_store() -> Arc<MemoryTokenFlowStore> {
    Arc::new(MemoryTokenFlowStore::new())
}
