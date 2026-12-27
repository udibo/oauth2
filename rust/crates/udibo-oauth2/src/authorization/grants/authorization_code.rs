use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;

use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, generate_token, invalid_grant,
    settle_code_exchange,
};
use super::resource_indicator::{assert_stored_resource, resource_indicator_of};
use crate::OAuth2Types;
use crate::authorization::client_authentication::fixed_answer;
use crate::authorization::{
    AuthenticatedClient, AuthorizationCodeContext, ClientAuthMethod,
    authenticate_client_credentials, extract_client_credentials,
};
use crate::clock::{Clock, SystemClock, is_stored_expired};
use crate::crypto::{constant_time_eq, sha256_hash};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::GrantType;
use crate::models::{ActorClaim, AuthenticationContext, AuthorizationCode, Client};
use crate::pkce::{ChallengeMethods, validate_code_challenge, validate_code_verifier};
use crate::scope::Scope;
use crate::services::{
    AuthorizationCodeService, AuthorizationCodeTokenStore, CodeExchange, ResourcePolicy,
    TokenStore, TokenTypeHint,
};

/// A code that already issued tokens, presented again, whose tokens
/// [`revoke_code`](AuthorizationCodeTokenStore::revoke_code) revoked
/// (RFC 6819 section 4.4.1.1).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct CodeReuseEvent<T: OAuth2Types> {
    /// The replayed code's SHA-256 digest as lowercase hex, the value a store
    /// that hashes codes keys them on, so it correlates without recording the
    /// code.
    pub code_hash: String,
    /// The client that presented the code. It is the code's own client when
    /// the store's `revoke_code` honors its `client` argument; a client that
    /// did not authenticate with a secret reaches this event only by
    /// presenting the `code_verifier` that redeemed the code.
    pub client: T::Client,
}

/// Told each time a replayed code revokes the tokens issued from it, for
/// audit logs or alerts. An error it returns is logged, never answered: the
/// replay is always answered `invalid_grant`.
#[async_trait]
pub trait OnCodeReuse<T: OAuth2Types, C>: Send + Sync {
    /// Called after the code's tokens were revoked.
    async fn on_code_reuse(
        &self,
        event: &CodeReuseEvent<T>,
        context: &C,
    ) -> Result<(), ServiceError>;
}

/// What [`AuthorizationCodeGrant::generate_authorization_code`] binds to a
/// new code.
#[derive(Debug)]
#[non_exhaustive]
pub struct GenerateAuthorizationCode<'a, T: OAuth2Types> {
    /// The client the code is issued to.
    pub client: &'a T::Client,
    /// The resource owner the code authorizes.
    pub user: &'a T::User,
    /// The scope the code grants.
    pub scope: Option<Scope>,
    /// The redirect URI the token request must repeat.
    pub redirect_uri: Option<&'a str>,
    /// The PKCE `code_challenge` (RFC 7636).
    pub challenge: Option<&'a str>,
    /// The PKCE `code_challenge_method`; `None` means `S256`.
    pub challenge_method: Option<&'a str>,
    /// The OpenID Connect nonce the ID token echoes.
    pub nonce: Option<&'a str>,
    /// The verified authentication event the tokens carry.
    pub authentication_context: Option<&'a AuthenticationContext>,
    /// The exact resource URI (RFC 8707) the resource policy accepted. Only a
    /// grant built [`with_resource_indicators`](AuthorizationCodeGrant::with_resource_indicators)
    /// accepts one.
    pub resource: Option<&'a str>,
    /// RFC 9449 section 10 thumbprint. Stores must preserve it through save and lookup.
    pub dpop_jkt: Option<&'a str>,
    /// The RFC 8693 actor acting for `user`, recorded on the code and named
    /// in the access token's `act`. A token with an actor gets no refresh
    /// token.
    pub actor: Option<&'a ActorClaim>,
}

impl<'a, T: OAuth2Types> GenerateAuthorizationCode<'a, T> {
    /// A code for `client` and `user` with every other field empty.
    pub fn new(client: &'a T::Client, user: &'a T::User) -> Self {
        Self {
            client,
            user,
            scope: None,
            redirect_uri: None,
            challenge: None,
            challenge_method: None,
            nonce: None,
            authentication_context: None,
            resource: None,
            dpop_jkt: None,
            actor: None,
        }
    }
}

/// The authorization code grant (RFC 6749 section 4.1) with PKCE (RFC 7636).
///
/// PKCE is required for every client by default, confidential ones
/// included, as OAuth 2.1 requires;
/// [`with_require_pkce(false)`](Self::with_require_pkce) allows only confidential
/// OpenID clients to omit the challenge. Such a client must authenticate and
/// verify the nonce in the signed ID token before using any returned token.
///
/// The grant claims the code and saves its tokens in one call to
/// [`exchange_code`](AuthorizationCodeTokenStore::exchange_code), and acts on
/// each [`CodeExchange`] outcome as `spec/exchange.yaml` states. A failed
/// exchange still spends the code. A code presented after it was claimed
/// revokes the tokens issued from it, when the presenting client proves it
/// could have redeemed the code, and is answered `invalid_grant`.
///
/// Register it with
/// [`AuthorizationServerBuilder::authorization_code`](crate::authorization::AuthorizationServerBuilder::authorization_code);
/// the context must be an [`AuthorizationCodeContext`] whose token store is
/// an [`AuthorizationCodeTokenStore`].
pub struct AuthorizationCodeGrant<T: OAuth2Types, C> {
    allow_refresh_token: bool,
    challenge_methods: ChallengeMethods,
    require_pkce: bool,
    require_client_authentication: bool,
    resource_policy: Option<Arc<dyn ResourcePolicy<T>>>,
    clock: Arc<dyn Clock>,
    on_code_reuse: Option<Box<dyn OnCodeReuse<T, C>>>,
    context: PhantomData<fn(&C)>,
}

impl<T: OAuth2Types, C> fmt::Debug for AuthorizationCodeGrant<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AuthorizationCodeGrant")
            .field("allow_refresh_token", &self.allow_refresh_token)
            .field("challenge_methods", &self.challenge_methods)
            .field("require_pkce", &self.require_pkce)
            .field(
                "require_client_authentication",
                &self.require_client_authentication,
            )
            .field("resource_indicators", &self.resource_policy.is_some())
            .field("on_code_reuse", &self.on_code_reuse.is_some())
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, C> Default for AuthorizationCodeGrant<T, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OAuth2Types, C> AuthorizationCodeGrant<T, C> {
    /// The grant issuing refresh tokens, requiring PKCE with `S256` and
    /// client authentication, with resource indicators off, on the system
    /// clock.
    pub fn new() -> Self {
        Self {
            allow_refresh_token: true,
            challenge_methods: ChallengeMethods::default(),
            require_pkce: true,
            require_client_authentication: true,
            resource_policy: None,
            clock: Arc::new(SystemClock),
            on_code_reuse: None,
            context: PhantomData,
        }
    }

    /// Whether tokens are issued with a refresh token. Defaults to `true`.
    #[must_use]
    pub fn with_refresh_token(mut self, allow: bool) -> Self {
        self.allow_refresh_token = allow;
        self
    }

    /// The PKCE challenge methods codes may name. Defaults to `S256` only.
    #[must_use]
    pub fn with_challenge_methods(mut self, methods: ChallengeMethods) -> Self {
        self.challenge_methods = methods;
        self
    }

    // Keep the endpoint and custom authorization pages on the same method registry.
    pub(crate) fn validate_challenge(
        &self,
        challenge: &str,
        method: Option<&str>,
    ) -> Result<(), OAuth2Error> {
        if self.challenge_methods.get(method).is_none() {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                "unsupported code_challenge_method",
            ));
        }
        if !validate_code_challenge(challenge, method) {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
            ));
        }
        Ok(())
    }

    /// Whether every code needs a PKCE challenge. Defaults to `true`; turn it
    /// off only for confidential OpenID clients that verify their nonce.
    #[must_use]
    pub fn with_require_pkce(mut self, require: bool) -> Self {
        self.require_pkce = require;
        self
    }

    /// Whether a client that presents a `code_verifier` must still
    /// authenticate with its credentials. Defaults to `true`, as OAuth 2.1
    /// and RFC 7636 treat PKCE as additional to client authentication.
    /// `false` looks such a client up by `client_id` without checking any
    /// secret it sends; use it only for an integration that needs it.
    #[must_use]
    pub fn with_require_client_authentication(mut self, require: bool) -> Self {
        self.require_client_authentication = require;
        self
    }

    /// Opts the grant into single-resource indicators (RFC 8707), each
    /// decided by `policy` at the authorization endpoint. A code stores the
    /// accepted resource; its token request may repeat that exact value or
    /// omit it, and any other is `invalid_target`. The tokens issued are
    /// bound to it. Enable resource indicators on the refresh token grant
    /// too, or refreshing a bound token is refused.
    #[must_use]
    pub fn with_resource_indicators(mut self, policy: impl ResourcePolicy<T> + 'static) -> Self {
        self.resource_policy = Some(Arc::new(policy));
        self
    }

    /// Sets the time source for code expiry and new refresh families.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the hook told when a replayed code revokes its tokens.
    #[must_use]
    pub fn on_code_reuse(mut self, hook: impl OnCodeReuse<T, C> + 'static) -> Self {
        self.on_code_reuse = Some(Box::new(hook));
        self
    }

    /// The PKCE challenge methods codes may name.
    pub fn challenge_methods(&self) -> &ChallengeMethods {
        &self.challenge_methods
    }

    /// Whether every code needs a PKCE challenge.
    pub fn requires_pkce(&self) -> bool {
        self.require_pkce
    }

    /// The policy deciding each code's resource, when resource indicators are
    /// on.
    pub fn resource_policy(&self) -> Option<&dyn ResourcePolicy<T>> {
        self.resource_policy.as_deref()
    }

    /// Whether `verifier` matches `code`'s PKCE challenge (RFC 7636 section
    /// 4.6). A code without a challenge matches nothing.
    ///
    /// # Errors
    ///
    /// `server_error` when the code names a challenge method this grant does
    /// not allow.
    pub fn verify_code(
        &self,
        code: &AuthorizationCode<T>,
        verifier: &str,
    ) -> Result<bool, OAuth2Error> {
        let Some(challenge) = code.challenge.as_deref() else {
            return Ok(false);
        };
        let method = self
            .challenge_methods
            .get(code.challenge_method.as_deref())
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::Server, "code_challenge_method not implemented")
            })?;
        Ok(constant_time_eq(
            method.challenge(verifier).as_bytes(),
            challenge.as_bytes(),
        ))
    }
}

impl<T: OAuth2Types, C: AuthorizationCodeContext<T>> AuthorizationCodeGrant<T, C>
where
    C::TokenStore: AuthorizationCodeTokenStore<T>,
{
    /// The scope the authorization endpoint grants, decided by the context's
    /// token policy, so the authorization and token requests apply one
    /// policy.
    ///
    /// # Errors
    ///
    /// `invalid_scope` when the policy rejects it.
    pub async fn accept_scope(
        &self,
        client: &T::Client,
        user: &T::User,
        scope: Option<Scope>,
        context: &C,
    ) -> Result<Option<Scope>, OAuth2Error> {
        accept_scope(context.token_policy(), client, Some(user), scope).await
    }

    // Run before user interaction, and again on the effective scope for callers
    // that generate codes directly. A failed lookup never authorizes omission.
    pub(crate) async fn validate_nonce_grant(
        &self,
        client: &T::Client,
        scope: Option<&Scope>,
        nonce: Option<&str>,
        context: &C,
    ) -> Result<(), OAuth2Error> {
        if self.require_pkce
            || nonce.is_none_or(str::is_empty)
            || !scope.is_some_and(|scope| scope.contains("openid"))
            || context.issuer().is_none_or(str::is_empty)
            || !matches!(
                fixed_answer(context.client_service().get(client.id()).await)?,
                Some(Some(registered)) if registered.id() == client.id()
            )
            || !matches!(
                fixed_answer(
                    context
                        .client_service()
                        .get_authenticated(client.id(), None)
                        .await
                )?,
                Some(None)
            )
        {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                "code_challenge required without a confidential OpenID client and nonce",
            ));
        }
        Ok(())
    }

    /// Generates and saves an authorization code through the context's code
    /// service. With an actor, `offline_access` is dropped from the code's
    /// scope: a token with an actor never gets a refresh token. A code bound to a DPoP key, resource or actor is read back after
    /// saving; when the store did not keep the exact value, the code is
    /// revoked and never returned.
    ///
    /// # Errors
    ///
    /// `invalid_request` for a malformed challenge, an unsupported method or
    /// a missing challenge unless PKCE is optional and a registered
    /// confidential OpenID client supplies a nonce.
    /// `server_error` when a resource is given to a grant without resource
    /// indicators, the actor is malformed (a level with an empty `sub` or
    /// `client_id`, or deeper than 8 levels), or the store does not keep
    /// either; any error the code service returns.
    pub async fn generate_authorization_code(
        &self,
        options: GenerateAuthorizationCode<'_, T>,
        context: &C,
    ) -> Result<AuthorizationCode<T>, OAuth2Error> {
        let GenerateAuthorizationCode {
            client,
            user,
            scope,
            redirect_uri,
            challenge,
            challenge_method,
            nonce,
            authentication_context,
            resource,
            dpop_jkt,
            actor,
        } = options;
        if resource.is_some() && self.resource_policy.is_none() {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "resource requires resource indicators",
            ));
        }
        if actor.is_some_and(|actor| !well_formed_actor(actor, 1)) {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "authorization code actor is malformed",
            ));
        }
        let scope = match scope {
            Some(scope) if actor.is_some() && scope.contains("offline_access") => {
                Some(scope.difference(&"offline_access".parse()?))
            }
            scope => scope,
        };
        if let Some(challenge) = challenge {
            if challenge.is_empty() {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidRequest,
                    "code_challenge cannot be empty",
                ));
            }
            self.validate_challenge(
                challenge,
                challenge_method.filter(|method| !method.is_empty()),
            )?;
        } else {
            if challenge_method.is_some() {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidRequest,
                    "code_challenge required when code_challenge_method is set",
                ));
            }
            self.validate_nonce_grant(client, scope.as_ref(), nonce, context)
                .await?;
        }
        let codes = context.authorization_code_service();
        let mut code = AuthorizationCode::new(
            codes.generate_code(client, user, scope.as_ref()).await?,
            codes.expires_at(client, user, scope.as_ref()).await?,
            client.clone(),
            user.clone(),
        );
        code.scope = scope;
        code.redirect_uri = non_empty(redirect_uri);
        code.challenge = non_empty(challenge);
        code.challenge_method = non_empty(challenge_method);
        code.nonce = non_empty(nonce);
        code.authentication_context = authentication_context.cloned();
        code.resource = resource.map(str::to_owned);
        code.dpop_jkt = dpop_jkt.map(str::to_owned);
        code.actor = actor.cloned();
        let value = code.code.clone();

        let saved = codes.save(code).await?;
        if let Some(expected) = dpop_jkt
            && (saved.dpop_jkt.as_deref() != Some(expected)
                || codes
                    .get(value.expose_secret())
                    .await?
                    .is_none_or(|stored| stored.dpop_jkt.as_deref() != Some(expected)))
        {
            if let Err(error) = codes.revoke(value.expose_secret()).await {
                tracing::error!(%error, "could not revoke a code whose store lost its DPoP binding");
            }
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "authorization code storage did not preserve dpop_jkt",
            ));
        }
        if let Some(actor) = actor
            && !keeps_actor(codes, &saved, value.expose_secret(), actor).await?
        {
            if let Err(error) = codes.revoke(value.expose_secret()).await {
                tracing::error!(%error, "could not revoke a code whose store dropped its actor");
            }
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "authorization code storage did not preserve actor",
            ));
        }
        if let Some(resource) = resource
            && !keeps_resource(codes, &saved, value.expose_secret(), resource).await?
        {
            if let Err(error) = codes.revoke(value.expose_secret()).await {
                tracing::error!(%error, "could not revoke a code whose store dropped its resource");
            }
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "authorization code storage did not preserve resource",
            ));
        }
        Ok(saved)
    }

    fn check_exchange(
        &self,
        code: &AuthorizationCode<T>,
        client: &AuthenticatedClient<T>,
        request: &TokenRequest<'_>,
        binding: Option<&TokenBinding>,
    ) -> Result<(), OAuth2Error> {
        let form = request.form;
        if let Some(verifier) = form.get("code_verifier") {
            if !validate_code_verifier(verifier) {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidRequest,
                    "code_verifier must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
                ));
            }
            if !self.verify_code(code, verifier)? {
                return Err(invalid_grant("code_verifier verification failed"));
            }
        } else if code.challenge.is_some() {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                "code_verifier required",
            ));
        } else if self.require_pkce {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidRequest,
                "PKCE is required for this grant",
            ));
        } else if !client.method.verified_secret()
            || !request.can_issue_id_token()
            || code.nonce.as_deref().is_none_or(str::is_empty)
            || !code
                .scope
                .as_ref()
                .is_some_and(|scope| scope.contains("openid"))
        {
            return Err(invalid_grant("invalid code"));
        }

        if client.client.id() != code.client.id() {
            return Err(invalid_grant("code was issued to another client"));
        }

        let redirect_uri = form.get("redirect_uri");
        match (code.redirect_uri.as_deref(), redirect_uri) {
            (Some(_), None) => return Err(invalid_grant("redirect_uri parameter required")),
            (Some(expected), Some(given)) if expected != given => {
                return Err(invalid_grant("incorrect redirect_uri"));
            }
            (None, Some(given)) if !given.is_empty() => {
                return Err(invalid_grant("did not expect redirect_uri parameter"));
            }
            _ => {}
        }

        if self.resource_policy.is_some() {
            let requested = resource_indicator_of(form)?;
            if requested.is_some() && requested.as_deref() != code.resource.as_deref() {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidTarget,
                    "invalid resource",
                ));
            }
        }
        if let Some(expected) = &code.dpop_jkt
            && binding
                .and_then(|proof| proof.confirmation.as_ref())
                .map(|key| &key.jkt)
                != Some(expected)
        {
            return Err(invalid_grant("invalid code"));
        }
        Ok(())
    }

    /// Spends the code of an exchange that failed after reading it. A code
    /// already claimed by then lost a race, so its presentation is checked
    /// as a replay. Errors are logged: the exchange's own error is answered.
    async fn consume_failed_exchange(&self, replay: &CodeReplay<'_, T>, context: &C) {
        let spent = match context
            .authorization_code_service()
            .revoke(replay.code)
            .await
        {
            Ok(spent) => spent,
            Err(error) => {
                tracing::error!(%error, "could not consume the code of a failed exchange");
                return;
            }
        };
        if !spent && let Err(error) = self.refuse_claimed_code(replay, context, None).await {
            tracing::error!(%error, "could not consume the code of a failed exchange");
        }
    }

    /// Revokes the tokens of a claimed code on behalf of the presenting
    /// client, when it proves it could have redeemed the code, and answers
    /// the `invalid_grant` to send.
    async fn refuse_claimed_code(
        &self,
        replay: &CodeReplay<'_, T>,
        context: &C,
        unrevoked: Option<&'static str>,
    ) -> Result<OAuth2Error, OAuth2Error> {
        let store = context.token_store();
        let client = replay.client;
        let revoked = if replay.method != ClientAuthMethod::None {
            store.revoke_code(replay.code, Some(client), None).await?
        } else if let Some(verifier) = replay.code_verifier {
            store
                .revoke_code(replay.code, Some(client), Some(&sha256_hash(verifier)))
                .await?
        } else {
            false
        };
        if !revoked {
            return Ok(invalid_grant(unrevoked.unwrap_or(CODE_ALREADY_USED)));
        }
        if let Some(hook) = &self.on_code_reuse {
            let event = CodeReuseEvent {
                code_hash: sha256_hash(replay.code),
                client: client.clone(),
            };
            if let Err(error) = hook.on_code_reuse(&event, context).await {
                tracing::error!(%error, "on_code_reuse hook failed");
            }
        }
        Ok(invalid_grant(CODE_ALREADY_USED))
    }
}

const CODE_ALREADY_USED: &str = "code already used";

struct CodeReplay<'a, T: OAuth2Types> {
    code: &'a str,
    client: &'a T::Client,
    method: ClientAuthMethod,
    code_verifier: Option<&'a str>,
}

fn non_empty(value: Option<&str>) -> Option<String> {
    value.filter(|value| !value.is_empty()).map(str::to_owned)
}

const MAX_ACTOR_DEPTH: usize = 8;

pub(crate) fn well_formed_actor(actor: &ActorClaim, depth: usize) -> bool {
    depth <= MAX_ACTOR_DEPTH
        && !actor.sub.is_empty()
        && !actor.client_id.is_empty()
        && actor
            .act
            .as_deref()
            .is_none_or(|inner| well_formed_actor(inner, depth + 1))
}

async fn keeps_actor<T: OAuth2Types>(
    codes: &dyn AuthorizationCodeService<T>,
    saved: &AuthorizationCode<T>,
    code: &str,
    actor: &ActorClaim,
) -> Result<bool, OAuth2Error> {
    if saved.actor.as_ref() != Some(actor) {
        return Ok(false);
    }
    Ok(codes
        .get(code)
        .await?
        .is_some_and(|stored| stored.actor.as_ref() == Some(actor)))
}

async fn assert_stored_actor<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    saved: &IssuedToken<T>,
    actor: &ActorClaim,
) -> Result<(), OAuth2Error> {
    let access_token = saved.token().access_token.expose_secret();
    if saved.token().actor.as_ref() == Some(actor) {
        match store.get_token(access_token).await? {
            None => {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidGrant,
                    "grant was revoked",
                ));
            }
            Some(stored) if stored.actor.as_ref() == Some(actor) => return Ok(()),
            Some(_) => {}
        }
    }
    if let Err(error) = store.revoke(access_token, TokenTypeHint::AccessToken).await {
        tracing::error!(%error, "could not revoke a token whose store dropped its actor");
    }
    Err(OAuth2Error::new(
        ErrorCode::Server,
        "token storage did not preserve actor",
    ))
}

async fn keeps_resource<T: OAuth2Types>(
    codes: &dyn AuthorizationCodeService<T>,
    saved: &AuthorizationCode<T>,
    code: &str,
    resource: &str,
) -> Result<bool, OAuth2Error> {
    if saved.resource.as_deref() != Some(resource) {
        return Ok(false);
    }
    Ok(codes
        .get(code)
        .await?
        .is_some_and(|stored| stored.resource.as_deref() == Some(resource)))
}

#[async_trait]
impl<T: OAuth2Types, C: AuthorizationCodeContext<T>> Grant<T, C> for AuthorizationCodeGrant<T, C>
where
    C::TokenStore: AuthorizationCodeTokenStore<T>,
{
    fn grant_type(&self) -> &GrantType {
        &GrantType::AuthorizationCode
    }

    fn issues_id_token(&self) -> bool {
        true
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["code", "redirect_uri", "code_verifier"]
    }

    /// Authenticates the client by its credentials. With
    /// [`with_require_client_authentication(false)`](AuthorizationCodeGrant::with_require_client_authentication),
    /// a request carrying a non-empty `code_verifier` instead looks the
    /// client up by `client_id`, without checking any secret.
    async fn authenticate_client(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
    ) -> Result<AuthenticatedClient<T>, OAuth2Error> {
        let presented = extract_client_credentials(request.headers(), request.form)?;
        if !self.require_client_authentication
            && request
                .form
                .get("code_verifier")
                .is_some_and(|verifier| !verifier.is_empty())
        {
            let client = fixed_answer(
                context
                    .client_service()
                    .get(&presented.credentials.client_id)
                    .await,
            )?
            .flatten()
            .ok_or_else(|| {
                OAuth2Error::new(ErrorCode::InvalidClient, "client authentication failed")
            })?;
            return Ok(AuthenticatedClient::new(client, ClientAuthMethod::None));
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
        let form = request.form;
        let code = form.get("code").ok_or_else(|| {
            OAuth2Error::new(ErrorCode::InvalidRequest, "code parameter required")
        })?;
        let replay = CodeReplay {
            code,
            client: &client.client,
            method: client.method,
            code_verifier: form.get("code_verifier"),
        };

        if crate::secret::is_secret_placeholder(code) {
            return Err(invalid_grant("invalid code"));
        }
        let Some(authorization_code) = context.authorization_code_service().get(code).await? else {
            return Err(self
                .refuse_claimed_code(&replay, context, Some("invalid code"))
                .await?);
        };
        if is_stored_expired(
            self.clock.now(),
            authorization_code.expires_at,
            Duration::ZERO,
        ) {
            return Err(invalid_grant("invalid code"));
        }

        let resource = authorization_code.resource.as_deref();
        let generated = match self.check_exchange(&authorization_code, client, request, binding) {
            Ok(()) => {
                let mut generate = GenerateTokenRequest::new(&client.client);
                generate.user = Some(&authorization_code.user);
                generate.scope = authorization_code.scope.clone();
                generate.authentication_context =
                    authorization_code.authentication_context.as_ref();
                generate.resource = resource;
                generate.extensions = binding_extensions(binding);
                generate
                    .extensions
                    .actor
                    .clone_from(&authorization_code.actor);
                generate_token(
                    context.token_policy(),
                    context.token_generator(),
                    generate,
                    self.allow_refresh_token.then_some(&*self.clock),
                )
                .await
            }
            Err(error) => Err(error),
        };
        let mut token = match generated {
            Ok(token) => token,
            Err(error) => {
                self.consume_failed_exchange(&replay, context).await;
                return Err(error);
            }
        };
        let issued = token.token_mut();
        issued.code = Some(code.to_owned().into());
        issued.code_verifier_hash = replay.code_verifier.map(sha256_hash);

        if authorization_code.nonce.is_some() {
            let mut answered = token.token().clone();
            answered.nonce.clone_from(&authorization_code.nonce);
            request.prepare_response(&answered).await?;
        } else {
            request.prepare_response(token.token()).await?;
        }
        let store = context.token_store();
        let exchange =
            settle_code_exchange(store.exchange_code(code, &authorization_code, token).await)?;
        let mut saved = match exchange {
            CodeExchange::Exchanged(saved) => saved,
            CodeExchange::Claimed => {
                return Err(self.refuse_claimed_code(&replay, context, None).await?);
            }
            CodeExchange::Refused(error) => {
                self.consume_failed_exchange(&replay, context).await;
                return Err(error);
            }
        };
        if authorization_code.challenge.is_none()
            && (saved.token().user.is_none()
                || !saved
                    .token()
                    .scope
                    .as_ref()
                    .is_some_and(|scope| scope.contains("openid")))
        {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "token store did not preserve the OpenID grant",
            ));
        }
        if resource.is_some() || self.resource_policy.is_some() {
            assert_stored_resource(store, &saved, resource).await?;
        }
        if let Some(actor) = &authorization_code.actor {
            assert_stored_actor(store, &saved, actor).await?;
        }
        if authorization_code.nonce.is_some() {
            saved
                .token_mut()
                .nonce
                .clone_from(&authorization_code.nonce);
        }
        Ok(saved)
    }
}
