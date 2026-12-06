use std::fmt;
use std::sync::Arc;

use async_trait::async_trait;

use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, generate_token, parse_scope,
    save_issued_token,
};
use super::resource_indicator::resource_indicator_of;
use crate::OAuth2Types;
use crate::authorization::{
    AuthenticatedClient, ServerContext, authenticate_client_credentials, extract_client_credentials,
};
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::GrantType;
use crate::secret::SecretString;
use crate::services::{ResourcePolicy, ResourcePolicyContext};

/// The client credentials grant (RFC 6749 section 4.4): a confidential
/// client acting as its own resource owner gets an access token, never a
/// refresh token.
///
/// **Only confidential clients may use it.** A request that presents no
/// non-empty client secret is refused with 401 `invalid_client`, so register
/// a machine client with a secret and send it with HTTP Basic or as
/// `client_secret` in the body. The grant relies on
/// [`ClientService::get_authenticated`](crate::services::ClientService::get_authenticated)
/// refusing a public client that presents a secret, which the client service
/// contract suite checks.
///
/// **The token need not carry a user.** The token's user is whatever
/// [`ClientService::get_user`](crate::services::ClientService::get_user)
/// resolves for the client, and stays `None` when it resolves none: that is
/// the conformant case. Resolving a human owner instead makes the machine
/// indistinguishable from that person (RFC 9700 section 4.15), so map a client
/// to a user only when the user is a principal of its own, such as a service
/// account.
///
/// ```
/// use udibo_oauth2::OAuth2Types;
/// use udibo_oauth2::authorization::AuthorizationServer;
/// use udibo_oauth2::authorization::grants::ClientCredentialsGrant;
/// use udibo_oauth2::services::Resolver;
///
/// fn server<T: OAuth2Types, R: Resolver<T>>(resolver: R) -> AuthorizationServer<T, R>
/// where
///     R::Context: udibo_oauth2::authorization::ServerContext<T>,
/// {
///     AuthorizationServer::builder(resolver)
///         .client_credentials(ClientCredentialsGrant::new())
///         .build()
///         .unwrap()
/// }
/// ```
pub struct ClientCredentialsGrant<T: OAuth2Types> {
    resource_policy: Option<Arc<dyn ResourcePolicy<T>>>,
}

impl<T: OAuth2Types> fmt::Debug for ClientCredentialsGrant<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientCredentialsGrant")
            .field("resource_indicators", &self.resource_policy.is_some())
            .finish()
    }
}

impl<T: OAuth2Types> Default for ClientCredentialsGrant<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OAuth2Types> ClientCredentialsGrant<T> {
    /// The grant, ignoring any `resource` parameter.
    pub fn new() -> Self {
        Self {
            resource_policy: None,
        }
    }

    /// Opts issuance into single-resource indicators (RFC 8707): the request
    /// may name one absolute `resource` URI, `policy` must accept it (or its
    /// absence), and the token is bound to it.
    #[must_use]
    pub fn with_resource_indicators(mut self, policy: impl ResourcePolicy<T> + 'static) -> Self {
        self.resource_policy = Some(Arc::new(policy));
        self
    }
}

#[async_trait]
impl<T: OAuth2Types, C: ServerContext<T>> Grant<T, C> for ClientCredentialsGrant<T> {
    fn grant_type(&self) -> &GrantType {
        &GrantType::ClientCredentials
    }

    fn issues_id_token(&self) -> bool {
        false
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["scope"]
    }

    /// Authenticates a client that must present a non-empty client secret,
    /// by HTTP Basic or in the body. An override that authenticates clients
    /// by other means, such as a signed client assertion, must itself admit
    /// only confidential clients.
    async fn authenticate_client(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
    ) -> Result<AuthenticatedClient<T>, OAuth2Error> {
        let presented = extract_client_credentials(request.headers(), request.form)?;
        if presented
            .credentials
            .client_secret
            .as_ref()
            .is_none_or(SecretString::is_empty)
        {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidClient,
                "client authentication failed",
            ));
        }
        authenticate_client_credentials(&presented, context.client_service()).await
    }

    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        let client = &client.client;
        let requested = parse_scope(request.form.get("scope"))?;
        let user = context.client_service().get_user(client).await?;
        let scope = accept_scope(context.token_policy(), client, user.as_ref(), requested).await?;

        let mut resource = None;
        if let Some(policy) = &self.resource_policy {
            resource = resource_indicator_of(request.form)?;
            let accepted = policy
                .accepted_resource(
                    client,
                    user.as_ref(),
                    resource.as_deref(),
                    scope.as_ref(),
                    &ResourcePolicyContext::new(GrantType::ClientCredentials),
                )
                .await?;
            if !accepted {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidTarget,
                    "invalid resource",
                ));
            }
        }

        let mut generate = GenerateTokenRequest::new(client);
        generate.user = user.as_ref();
        generate.scope = scope;
        generate.resource = resource.as_deref();
        generate.extensions = binding_extensions(binding);
        let issued = generate_token(
            context.token_policy(),
            context.token_generator(),
            generate,
            None,
        )
        .await?;
        request.prepare_response(issued.token()).await?;
        let saved = save_issued_token(context.token_store(), issued).await?;
        if self.resource_policy.is_some() && saved.token().resource != resource {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "token storage did not preserve resource",
            ));
        }
        Ok(saved)
    }
}
