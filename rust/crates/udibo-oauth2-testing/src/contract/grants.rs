//! Drives the built-in grants over a fixture's stores: [`RefreshTokenGrant`]
//! for the `token-rotation` cases that check the grant's answer to a refresh
//! racing a rotation, and [`AuthorizationCodeGrant`] for the `code-exchange`
//! cases that replay a code through the grant.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, CodeReuseEvent, OnCodeReuse, OnTokenReuse, RefreshTokenGrant,
    TokenReuseEvent,
};
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationCodeContext, ClientAuthMethod, Form, Grant, IssuedToken,
    ServerContext, TokenRequest,
};
use udibo_oauth2::error::{OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthorizationCode, RefreshToken, Token};
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenRequest, AuthorizationCodeService, AuthorizationCodeTokenStore, ClientService,
    CodeExchange, DefaultTokenPolicy, OpaqueTokenGenerator, RefreshTokenRequest, RefreshTokenStore,
    ResourceContext, TokenGenerator, TokenPolicy, TokenReader, TokenStore, TokenTypeHint,
    async_trait,
};
use udibo_oauth2::{OAuth2Types, Request};

use super::{AuthorizationCodeFixture, ClaimBarrier, ContractTokenStore, TokenStoreFixture, guard};

/// The fixture's token store, with an optional barrier every
/// [`rotate`](RefreshTokenStore::rotate) awaits before it reaches the store.
pub(crate) struct Observed<'a, T: OAuth2Types> {
    inner: &'a dyn ContractTokenStore<T>,
    before_rotate: Option<ClaimBarrier>,
}

#[async_trait]
impl<T: OAuth2Types> TokenReader<T> for Observed<'_, T> {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<T>>, ServiceError> {
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl<T: OAuth2Types> TokenStore<T> for Observed<'_, T> {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, ServiceError> {
        self.inner.get_refresh_token(refresh_token).await
    }

    async fn save(&self, token: Token<T>) -> Result<Token<T>, ServiceError> {
        self.inner.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<T>,
    ) -> Result<RefreshToken<T>, ServiceError> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<T>>, ServiceError> {
        self.inner.get_revoked_refresh_token(refresh_token).await
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_family(family_id).await
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_by_user(user_id).await
    }
}

#[async_trait]
impl<T: OAuth2Types> RefreshTokenStore<T> for Observed<'_, T> {
    async fn rotate(
        &self,
        current: &RefreshToken<T>,
        next: RefreshToken<T>,
    ) -> Result<Option<RefreshToken<T>>, ServiceError> {
        if let Some(barrier) = &self.before_rotate {
            barrier.after_claim().await?;
        }
        self.inner.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<T>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        self.inner.is_within_replay_grace(tombstone, grace).await
    }
}

#[async_trait]
impl<T: OAuth2Types> AuthorizationCodeTokenStore<T> for Observed<'_, T> {
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<T>,
        token: IssuedToken<T>,
    ) -> Result<CodeExchange<T>, ServiceError> {
        self.inner
            .exchange_code(code, authorization_code, token)
            .await
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&T::Client>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        self.inner
            .revoke_code(code, client, code_verifier_hash)
            .await
    }
}

/// Opaque tokens, recording every refresh token value it issues.
#[derive(Default)]
struct Issuing(Mutex<Vec<String>>);

#[async_trait]
impl<T: OAuth2Types> TokenGenerator<T> for Issuing {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError> {
        OpaqueTokenGenerator.generate_access_token(request).await
    }

    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, T>,
    ) -> Result<SecretString, ServiceError> {
        let value = OpaqueTokenGenerator.generate_refresh_token(request).await?;
        guard(&self.0).push(value.expose_secret().to_owned());
        Ok(value)
    }
}

/// The context a refresh runs in: the fixture's client service and token
/// store, the default policy and an [`Issuing`] generator.
pub(crate) struct GrantContext<'a, F: TokenStoreFixture> {
    fixture: &'a F,
    store: Observed<'a, F::Types>,
    policy: DefaultTokenPolicy,
    generator: Issuing,
}

impl<'a, F: TokenStoreFixture> GrantContext<'a, F> {
    /// A context over `fixture`'s stores; a `before_rotate` barrier holds the
    /// grant's rotations before they reach the store when armed.
    pub(crate) fn new(fixture: &'a F, before_rotate: Option<ClaimBarrier>) -> Self {
        Self {
            fixture,
            store: Observed {
                inner: fixture.token_store(),
                before_rotate,
            },
            policy: DefaultTokenPolicy::new(),
            generator: Issuing::default(),
        }
    }

    /// Every refresh token value issued through this context.
    pub(crate) fn issued(&self) -> Vec<String> {
        guard(&self.generator.0).clone()
    }
}

impl<'a, F: TokenStoreFixture> ResourceContext<F::Types> for GrantContext<'a, F> {
    type TokenReader = Observed<'a, F::Types>;

    fn token_reader(&self) -> &Self::TokenReader {
        &self.store
    }
}

impl<'a, F: TokenStoreFixture> ServerContext<F::Types> for GrantContext<'a, F> {
    type TokenStore = Observed<'a, F::Types>;

    fn issuer(&self) -> Option<&str> {
        None
    }

    fn client_service(&self) -> &dyn ClientService<F::Types> {
        self.fixture.client_service()
    }

    fn token_store(&self) -> &Self::TokenStore {
        &self.store
    }

    fn token_policy(&self) -> &dyn TokenPolicy<F::Types> {
        &self.policy
    }

    fn token_generator(&self) -> &dyn TokenGenerator<F::Types> {
        &self.generator
    }
}

impl<'a, F: TokenStoreFixture + AuthorizationCodeFixture> AuthorizationCodeContext<F::Types>
    for GrantContext<'a, F>
{
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<F::Types> {
        self.fixture.authorization_code_service()
    }
}

/// The family ids the grant reported reuse in.
#[derive(Clone, Default)]
pub(crate) struct Reuses(Arc<Mutex<Vec<String>>>);

impl Reuses {
    pub(crate) fn families(&self) -> Vec<String> {
        guard(&self.0).clone()
    }
}

#[async_trait]
impl<T: OAuth2Types, C: Sync> OnTokenReuse<T, C> for Reuses {
    async fn on_token_reuse(
        &self,
        event: &TokenReuseEvent<T>,
        _context: &C,
    ) -> Result<(), ServiceError> {
        guard(&self.0).push(event.family_id.clone());
        Ok(())
    }
}

/// The refresh token grant, reporting reuse to `reuses`.
pub(crate) fn refresh_grant<'a, F: TokenStoreFixture>(
    reuses: &Reuses,
) -> RefreshTokenGrant<F::Types, GrantContext<'a, F>> {
    RefreshTokenGrant::new().on_token_reuse(reuses.clone())
}

/// Presents `refresh_token` to `grant` for `client`, authenticated with no
/// secret.
pub(crate) async fn refresh<'a, F: TokenStoreFixture>(
    grant: &RefreshTokenGrant<F::Types, GrantContext<'a, F>>,
    context: &GrantContext<'a, F>,
    client: &<F::Types as OAuth2Types>::Client,
    refresh_token: &str,
) -> Result<RefreshToken<F::Types>, OAuth2Error> {
    let request = Request::default();
    let form =
        Form::parse(format!("grant_type=refresh_token&refresh_token={refresh_token}").as_bytes());
    let issued = grant
        .token(
            &TokenRequest::new(&request, &form),
            context,
            &AuthenticatedClient::new(client.clone(), ClientAuthMethod::None),
            None,
        )
        .await?;
    issued
        .refresh_token()
        .cloned()
        .ok_or_else(|| OAuth2Error::new(udibo_oauth2::error::ErrorCode::Server, "no refresh token"))
}

/// How many code replays the grant reported.
#[derive(Clone, Default)]
pub(crate) struct CodeReuses(Arc<Mutex<usize>>);

impl CodeReuses {
    pub(crate) fn count(&self) -> usize {
        *guard(&self.0)
    }
}

#[async_trait]
impl<T: OAuth2Types, C: Sync> OnCodeReuse<T, C> for CodeReuses {
    async fn on_code_reuse(
        &self,
        _event: &CodeReuseEvent<T>,
        _context: &C,
    ) -> Result<(), ServiceError> {
        *guard(&self.0) += 1;
        Ok(())
    }
}

/// The authorization code grant without required PKCE, reporting replays
/// to `reuses`.
pub(crate) fn code_grant<'a, F: TokenStoreFixture + AuthorizationCodeFixture>(
    reuses: &CodeReuses,
) -> AuthorizationCodeGrant<F::Types, GrantContext<'a, F>> {
    AuthorizationCodeGrant::new()
        .with_require_pkce(false)
        .on_code_reuse(reuses.clone())
}

/// Presents `code` with `code_verifier` to `grant` for `client`,
/// authenticated with no secret.
pub(crate) async fn redeem<'a, F: TokenStoreFixture + AuthorizationCodeFixture>(
    grant: &AuthorizationCodeGrant<F::Types, GrantContext<'a, F>>,
    context: &GrantContext<'a, F>,
    client: &<F::Types as OAuth2Types>::Client,
    code: &str,
    code_verifier: &str,
) -> Result<Token<F::Types>, OAuth2Error> {
    let request = Request::default();
    let form = Form::parse(
        format!("grant_type=authorization_code&code={code}&code_verifier={code_verifier}")
            .as_bytes(),
    );
    let issued = grant
        .token(
            &TokenRequest::new(&request, &form),
            context,
            &AuthenticatedClient::new(client.clone(), ClientAuthMethod::None),
            None,
        )
        .await?;
    Ok(issued.into_token())
}
