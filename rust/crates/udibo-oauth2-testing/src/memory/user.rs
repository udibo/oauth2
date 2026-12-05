use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::crypto::{random_token, sha256_hash, timing_safe_equal_string};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::User as _;
use udibo_oauth2::services::{UserService, async_trait};

use super::{lock, refused};

/// A user the in-memory stores can hold: every [`User`](udibo_oauth2::models::User).
/// They index users by [`User::id`](udibo_oauth2::models::User::id) and, for
/// the password grant, by [`User::username`](udibo_oauth2::models::User::username),
/// which [`MemoryUserService::add`] requires.
pub trait MemoryUserShape: udibo_oauth2::models::User {}

impl<U: udibo_oauth2::models::User + ?Sized> MemoryUserShape for U {}

struct Entry<U> {
    user: U,
    salt: String,
    password_hash: String,
}

struct Users<U> {
    by_id: HashMap<String, Entry<U>>,
    id_by_username: HashMap<String, String>,
}

/// An in-memory [`UserService`].
///
/// Passwords are kept as salted SHA-256, which is fast and fine for a test
/// store that dies with the process; never use it to store real passwords.
pub struct MemoryUserService<T: OAuth2Types> {
    users: Mutex<Users<T::User>>,
}

impl<T: OAuth2Types> fmt::Debug for MemoryUserService<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryUserService").finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> Default for MemoryUserService<T> {
    fn default() -> Self {
        Self {
            users: Mutex::new(Users {
                by_id: HashMap::new(),
                id_by_username: HashMap::new(),
            }),
        }
    }
}

fn password_hash(salt: &str, password: &str) -> String {
    sha256_hash(&format!("{salt}:{password}"))
}

impl<T: OAuth2Types> MemoryUserService<T>
where
    T::User: MemoryUserShape,
{
    /// An empty store.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `user` with `password`.
    ///
    /// # Errors
    ///
    /// When `user` has no username, or a user with the same id or username
    /// exists.
    pub fn add(&self, user: T::User, password: &str) -> Result<(), OAuth2Error> {
        let username = user
            .username()
            .filter(|username| !username.is_empty())
            .ok_or_else(|| refused("a user needs a username"))?
            .into_owned();
        let mut users = lock(&self.users);
        if users.by_id.contains_key(user.id().as_ref()) {
            return Err(refused("a user with this id already exists"));
        }
        if users.id_by_username.contains_key(&username) {
            return Err(refused("a user with this username already exists"));
        }
        let salt = random_token(16);
        let password_hash = password_hash(&salt, password);
        users
            .id_by_username
            .insert(username, user.id().into_owned());
        users.by_id.insert(
            user.id().into_owned(),
            Entry {
                user,
                salt,
                password_hash,
            },
        );
        Ok(())
    }

    /// The user with `username`, or `None`.
    pub fn find_by_username(&self, username: &str) -> Option<T::User> {
        let users = lock(&self.users);
        let id = users.id_by_username.get(username)?;
        users.by_id.get(id).map(|entry| entry.user.clone())
    }
}

#[async_trait]
impl<T: OAuth2Types> UserService<T> for MemoryUserService<T>
where
    T::User: MemoryUserShape,
{
    async fn get(&self, id: &str) -> Result<Option<T::User>, ServiceError> {
        Ok(lock(&self.users)
            .by_id
            .get(id)
            .map(|entry| entry.user.clone()))
    }

    async fn get_authenticated(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<T::User>, ServiceError> {
        let users = lock(&self.users);
        let Some(entry) = users
            .id_by_username
            .get(username)
            .and_then(|id| users.by_id.get(id))
        else {
            return Ok(None);
        };
        let presented = password_hash(&entry.salt, password);
        Ok(timing_safe_equal_string(&presented, &entry.password_hash).then(|| entry.user.clone()))
    }
}
