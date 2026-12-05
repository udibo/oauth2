use async_trait::async_trait;

use crate::OAuth2Types;
use crate::error::ServiceError;

/// Looks up and authenticates users.
#[async_trait]
pub trait UserService<T: OAuth2Types>: Send + Sync {
    /// The user with `id`, or `None`.
    async fn get(&self, id: &str) -> Result<Option<T::User>, ServiceError>;

    /// The user whose `username` and `password` match, or `None`.
    ///
    /// Only the password grant calls this, and it issues tokens for whatever
    /// user this returns with no second-factor check of its own: this method
    /// is the only place to enforce an MFA policy on that flow. An
    /// [`OAuth2Error`](crate::error::OAuth2Error) returned here, such as
    /// `invalid_grant`, becomes the token response.
    async fn get_authenticated(
        &self,
        username: &str,
        password: &str,
    ) -> Result<Option<T::User>, ServiceError>;
}
