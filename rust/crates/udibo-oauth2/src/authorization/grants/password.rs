use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;

use async_trait::async_trait;

use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, generate_token, parse_scope,
    save_issued_token,
};
use crate::OAuth2Types;
use crate::authorization::{AuthenticatedClient, PasswordContext};
use crate::clock::{Clock, SystemClock};
use crate::error::{ErrorCode, OAuth2Error};
use crate::models::GrantType;

/// The resource owner password credentials grant (RFC 6749 section 4.3): a
/// client exchanges the user's username and password for tokens.
///
/// **Not recommended, and removed in OAuth 2.1.** It hands the user's
/// credentials to the client and has no interactive step, so it cannot
/// support multi-factor authentication or a consent screen. Prefer the
/// authorization code grant with PKCE; keep this for migrating a legacy
/// system or a first-party client with no alternative.
///
/// **No second factor is checked.** The grant issues tokens for whatever
/// user [`UserService::get_authenticated`](crate::services::UserService::get_authenticated)
/// returns, so enforce any MFA policy there: refuse users enrolled in MFA
/// (fail closed), or accept that their password alone yields tokens.
///
/// ```
/// use udibo_oauth2::OAuth2Types;
/// use udibo_oauth2::authorization::{AuthorizationServer, PasswordContext};
/// use udibo_oauth2::authorization::grants::PasswordGrant;
/// use udibo_oauth2::services::Resolver;
///
/// fn server<T: OAuth2Types, R: Resolver<T>>(resolver: R) -> AuthorizationServer<T, R>
/// where
///     R::Context: PasswordContext<T> + 'static,
/// {
///     AuthorizationServer::builder(resolver)
///         .password(PasswordGrant::new().with_refresh_token(false))
///         .build()
///         .unwrap()
/// }
/// ```
pub struct PasswordGrant<T: OAuth2Types> {
    allow_refresh_token: bool,
    clock: Arc<dyn Clock>,
    types: PhantomData<fn() -> T>,
}

impl<T: OAuth2Types> fmt::Debug for PasswordGrant<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PasswordGrant")
            .field("allow_refresh_token", &self.allow_refresh_token)
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> Default for PasswordGrant<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OAuth2Types> PasswordGrant<T> {
    /// The grant issuing refresh tokens, on the system clock.
    pub fn new() -> Self {
        Self {
            allow_refresh_token: true,
            clock: Arc::new(SystemClock),
            types: PhantomData,
        }
    }

    /// Whether tokens are issued with a refresh token. Defaults to `true`.
    #[must_use]
    pub fn with_refresh_token(mut self, allow: bool) -> Self {
        self.allow_refresh_token = allow;
        self
    }

    /// Sets the time source that anchors new refresh token families.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }
}

#[async_trait]
impl<T: OAuth2Types, C: PasswordContext<T>> Grant<T, C> for PasswordGrant<T> {
    fn grant_type(&self) -> &GrantType {
        &GrantType::Password
    }

    fn issues_id_token(&self) -> bool {
        true
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["username", "password", "scope"]
    }

    /// Checks the username and password and issues tokens for the user
    /// [`get_authenticated`](crate::services::UserService::get_authenticated)
    /// returns; its errors become the token response unchanged.
    ///
    /// # Errors
    ///
    /// `invalid_request` when `username` or `password` is missing or empty;
    /// `invalid_grant` when no user matches; `invalid_scope` when the scope
    /// is malformed or the token policy refuses it; any store error.
    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        let client = &client.client;
        let requested = parse_scope(request.form.get("scope"))?;
        let required = |name: &str| {
            request
                .form
                .get(name)
                .filter(|value| !value.is_empty())
                .ok_or_else(|| {
                    OAuth2Error::new(
                        ErrorCode::InvalidRequest,
                        format!("{name} parameter required"),
                    )
                })
        };
        let username = required("username")?;
        let password = required("password")?;
        let user = context
            .user_service()
            .get_authenticated(username, password)
            .await?
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::InvalidGrant, "user authentication failed")
            })?;
        let scope = accept_scope(context.token_policy(), client, Some(&user), requested).await?;

        let mut generate = GenerateTokenRequest::new(client);
        generate.user = Some(&user);
        generate.scope = scope;
        generate.extensions = binding_extensions(binding);
        let issued = generate_token(
            context.token_policy(),
            context.token_generator(),
            generate,
            self.allow_refresh_token.then_some(&*self.clock),
        )
        .await?;
        request.prepare_response(issued.token()).await?;
        Ok(save_issued_token(context.token_store(), issued).await?)
    }
}
