//! The [`Grant`] contract the token endpoint dispatches through.

use async_trait::async_trait;
use http::HeaderMap;

use crate::authorization::ServerContext;
use crate::authorization::{
    AuthenticatedClient, Form, authenticate_client_credentials, extract_client_credentials,
};
use crate::error::OAuth2Error;
use crate::models::{GrantType, RefreshToken, Token, TokenConfirmation};
use crate::{OAuth2Types, Request};

/// A token request as a grant reads it: the request, and its form body
/// parsed once by the token endpoint.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct TokenRequest<'a> {
    /// The HTTP request.
    pub request: &'a Request,
    /// Its form body.
    pub form: &'a Form,
    prepare: Option<&'a (dyn PrepareResponse + 'a)>,
}

impl std::fmt::Debug for TokenRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenRequest")
            .field("request", &self.request)
            .field("form", &self.form)
            .field("prepares_response", &self.prepare.is_some())
            .finish()
    }
}

impl<'a> TokenRequest<'a> {
    /// The token request `request` makes with the form body `form`.
    pub fn new(request: &'a Request, form: &'a Form) -> Self {
        Self {
            request,
            form,
            prepare: None,
        }
    }

    pub(crate) fn with_prepare(mut self, prepare: &'a (dyn PrepareResponse + 'a)) -> Self {
        self.prepare = Some(prepare);
        self
    }

    pub(super) fn can_issue_id_token(&self) -> bool {
        self.prepare
            .is_some_and(PrepareResponse::can_issue_id_token)
    }

    /// The request's headers.
    pub fn headers(&self) -> &'a HeaderMap {
        self.request.headers()
    }

    /// Builds the parts of the token response that can fail, such as the ID
    /// token, from the token about to be saved. A grant calls it after it
    /// builds the token and before the store call that commits it (the code
    /// exchange, the refresh rotation or the save), so a failure there saves
    /// nothing and leaves the code or refresh token usable. Pass the token as
    /// it will be answered, with the authorization request's `nonce` set on
    /// it for the code grant. Does nothing outside the server's token
    /// endpoint; a grant that never calls it gets its ID token built after
    /// the save instead. The last call counts, and its result is used only
    /// when the token the grant returns has the same client, user, scope,
    /// nonce and authentication context; otherwise the server rebuilds from
    /// the returned token.
    ///
    /// # Errors
    ///
    /// Whatever building the response returns, such as an error from the
    /// user-claims hook.
    pub async fn prepare_response<T: OAuth2Types>(
        &self,
        token: &Token<T>,
    ) -> Result<(), OAuth2Error> {
        match self.prepare {
            Some(prepare) => prepare.prepare(token).await,
            None => Ok(()),
        }
    }
}

#[async_trait]
pub(crate) trait PrepareResponse: Send + Sync {
    fn can_issue_id_token(&self) -> bool;

    async fn prepare(&self, token: &(dyn std::any::Any + Send + Sync)) -> Result<(), OAuth2Error>;
}

/// What the token endpoint verified about a token request beyond its form
/// body.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct TokenBinding {
    /// The key of the request's valid DPoP proof (RFC 9449). A grant that
    /// receives it binds the tokens it issues to that key; the token
    /// endpoint refuses a token a client with
    /// [`dpop_bound_access_tokens`](crate::models::Client::dpop_bound_access_tokens)
    /// receives unbound.
    pub confirmation: Option<TokenConfirmation>,
}

impl TokenBinding {
    /// A binding to the DPoP key `confirmation` names.
    pub fn new(confirmation: TokenConfirmation) -> Self {
        Self {
            confirmation: Some(confirmation),
        }
    }
}

/// The token a grant issued.
#[derive(Clone, Debug)]
pub enum IssuedToken<T: OAuth2Types> {
    /// An access token alone.
    Access(Token<T>),
    /// An access token with a refresh token.
    WithRefresh(RefreshToken<T>),
}

impl<T: OAuth2Types> IssuedToken<T> {
    /// The access token.
    pub fn token(&self) -> &Token<T> {
        match self {
            Self::Access(token) => token,
            Self::WithRefresh(refresh) => &refresh.token,
        }
    }

    /// The access token, to change before it is saved.
    pub fn token_mut(&mut self) -> &mut Token<T> {
        match self {
            Self::Access(token) => token,
            Self::WithRefresh(refresh) => &mut refresh.token,
        }
    }

    /// The access token, dropping any refresh token.
    pub fn into_token(self) -> Token<T> {
        match self {
            Self::Access(token) => token,
            Self::WithRefresh(refresh) => refresh.token,
        }
    }

    /// The refresh token record, when one was issued.
    pub fn refresh_token(&self) -> Option<&RefreshToken<T>> {
        match self {
            Self::Access(_) => None,
            Self::WithRefresh(refresh) => Some(refresh),
        }
    }
}

/// A grant type the token endpoint serves (RFC 6749 section 4). Implement it
/// to add a grant, and register it with
/// [`AuthorizationServerBuilder::grant`](crate::authorization::AuthorizationServerBuilder::grant).
///
/// A grant holds no storage: it reads the stores from the request's context
/// `C`, resolved once by the server, and names the capabilities it needs in
/// its bounds on `C`.
#[async_trait]
pub trait Grant<T: OAuth2Types, C: ServerContext<T>>: Send + Sync {
    /// The grant type this grant handles. A custom grant returns a
    /// [`GrantType::Extension`] it parsed when it was built.
    fn grant_type(&self) -> &GrantType;

    /// Whether this grant's tokens stand for an end-user authentication,
    /// which makes them eligible for an ID token. `false` for grants with no
    /// authentication event, such as client credentials.
    fn issues_id_token(&self) -> bool;

    /// The `issued_token_type` the token response states (RFC 8693 section
    /// 2.2.1). Defaults to `None`.
    fn issued_token_type(&self) -> Option<&str> {
        None
    }

    /// Form parameters that must not be repeated in this grant's requests.
    /// The server refuses a repeat with `invalid_request` before it resolves
    /// the context. Defaults to none.
    fn singleton_parameters(&self) -> &[&str] {
        &[]
    }

    /// Authenticates the client presenting the request. Defaults to the
    /// shared client authentication (RFC 6749 section 2.3) through the
    /// context's client service.
    ///
    /// # Errors
    ///
    /// `invalid_request` for credentials sent more than one way;
    /// `invalid_client` when authentication fails.
    async fn authenticate_client(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
    ) -> Result<AuthenticatedClient<T>, OAuth2Error> {
        let presented = extract_client_credentials(request.headers(), request.form)?;
        authenticate_client_credentials(&presented, context.client_service()).await
    }

    /// Exchanges the request for a token. `binding` carries the request's
    /// verified DPoP key, when it had one. Call
    /// [`TokenRequest::prepare_response`] with the token before the store call
    /// that saves it.
    ///
    /// # Errors
    ///
    /// The grant's OAuth 2.0 error for a request it refuses, or any error
    /// the context's stores return.
    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error>;
}

#[async_trait]
impl<T: OAuth2Types, C: ServerContext<T>, G: Grant<T, C> + ?Sized> Grant<T, C>
    for std::sync::Arc<G>
{
    fn grant_type(&self) -> &GrantType {
        (**self).grant_type()
    }

    fn issues_id_token(&self) -> bool {
        (**self).issues_id_token()
    }

    fn issued_token_type(&self) -> Option<&str> {
        (**self).issued_token_type()
    }

    fn singleton_parameters(&self) -> &[&str] {
        (**self).singleton_parameters()
    }

    async fn authenticate_client(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
    ) -> Result<AuthenticatedClient<T>, OAuth2Error> {
        (**self).authenticate_client(request, context).await
    }

    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        (**self).token(request, context, client, binding).await
    }
}
