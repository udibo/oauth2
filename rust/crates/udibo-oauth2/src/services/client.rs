use async_trait::async_trait;

use crate::OAuth2Types;
use crate::error::ServiceError;

/// Looks up and authenticates OAuth 2.0 clients.
#[async_trait]
pub trait ClientService<T: OAuth2Types>: Send + Sync {
    /// The client with `id`, or `None`.
    async fn get(&self, id: &str) -> Result<Option<T::Client>, ServiceError>;

    /// Authenticates a client from the credentials a request presented: the
    /// client on success, `None` on failure, which the server answers with
    /// `invalid_client`.
    ///
    /// A client registered with a secret is confidential; one registered
    /// without a secret is public:
    ///
    /// - A **public** client resolves when `secret` is `None`. The server
    ///   always advertises `none` in `token_endpoint_auth_methods_supported`.
    /// - A **public** client resolves `None` when a non-empty `secret` is
    ///   presented: it was issued no secret, so the request is misconfigured.
    ///   An empty `secret`, which a Basic header of `client_id:` decodes to,
    ///   counts as presenting none.
    /// - A **confidential** client resolves only with its correct `secret`.
    ///
    /// `id` and `secret` are unauthenticated input; compare secrets in
    /// constant time.
    async fn get_authenticated(
        &self,
        id: &str,
        secret: Option<&str>,
    ) -> Result<Option<T::Client>, ServiceError>;

    /// The user a client-credentials token acts for. `None` is the
    /// conformant case and yields a user-less machine token; resolve a user
    /// only when it is a principal of its own, such as a service account,
    /// never a human owner (RFC 9700 section 4.15).
    async fn get_user(&self, client: &T::Client) -> Result<Option<T::User>, ServiceError>;
}
