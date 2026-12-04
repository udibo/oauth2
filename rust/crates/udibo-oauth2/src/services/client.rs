use async_trait::async_trait;

use crate::OAuth2Types;
use crate::error::OAuth2Error;
use crate::models::Client as _;

/// A client, or only its id: what [`ClientService::get_user`] accepts.
#[derive(Debug)]
pub enum ClientRef<'a, T: OAuth2Types> {
    /// A client the caller already holds.
    Client(&'a T::Client),
    /// A client id.
    Id(&'a str),
}

impl<T: OAuth2Types> ClientRef<'_, T> {
    /// The client id.
    pub fn id(&self) -> &str {
        match self {
            Self::Client(client) => client.id(),
            Self::Id(id) => id,
        }
    }
}

impl<T: OAuth2Types> Clone for ClientRef<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T: OAuth2Types> Copy for ClientRef<'_, T> {}

/// Looks up and authenticates OAuth 2.0 clients.
#[async_trait]
pub trait ClientService<T: OAuth2Types>: Send + Sync {
    /// The client with `id`, or `None`.
    async fn get(&self, id: &str) -> Result<Option<T::Client>, OAuth2Error>;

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
    ) -> Result<Option<T::Client>, OAuth2Error>;

    /// The user a client-credentials token acts for. `None` is the
    /// conformant case and yields a user-less machine token; resolve a user
    /// only when it is a principal of its own, such as a service account,
    /// never a human owner (RFC 9700 section 4.15).
    async fn get_user(&self, client: ClientRef<'_, T>) -> Result<Option<T::User>, OAuth2Error>;
}
