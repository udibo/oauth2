use std::fmt;
use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;

use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::issue::{
    GenerateTokenRequest, accept_scope, binding_extensions, cap_refresh_token, generate_for_grant,
    invalid_grant, parse_scope,
};
use super::resource_indicator::{assert_stored_resource, resource_indicator_of};
use crate::OAuth2Types;
use crate::authorization::{AuthenticatedClient, ClientAuthMethod, ServerContext};
use crate::clock::{Clock, SystemClock, is_stored_expired};
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::GrantType;
use crate::models::{Client, RefreshToken};
use crate::services::{RefreshTokenStore, TokenStore};

/// How far the store's clock may disagree with the grant's when judging the
/// replay grace period.
const REPLAY_GRACE_CLOCK_TOLERANCE: Duration = Duration::from_secs(300);

/// A rotated-out refresh token presented again outside the replay grace
/// period, which revoked its family (RFC 9700 section 4.14.2).
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TokenReuseEvent<T: OAuth2Types> {
    /// The rotation family the replayed token belonged to.
    pub family_id: String,
    /// The client the replayed token was issued to.
    pub client: T::Client,
    /// The user the replayed token was issued for, if any.
    pub user: Option<T::User>,
    /// Whether [`revoke_family`](crate::services::TokenStore::revoke_family)
    /// revoked anything.
    pub family_revoked: bool,
}

/// Told each time the refresh token grant revokes a family for a replayed
/// refresh token, for audit logs or alerts. An error it returns is logged,
/// never answered.
#[async_trait]
pub trait OnTokenReuse<T: OAuth2Types, C>: Send + Sync {
    /// Called after the family was revoked.
    async fn on_token_reuse(
        &self,
        event: &TokenReuseEvent<T>,
        context: &C,
    ) -> Result<(), ServiceError>;
}

/// The refresh token grant (RFC 6749 section 6), with rotation: each refresh
/// claims the presented refresh token and issues a successor in the same
/// rotation family, so presenting a rotated-out token again revokes the
/// family.
///
/// A requested `scope` may only narrow the original grant. A family capped
/// by [`TokenPolicy::refresh_token_family_expires_at`](crate::services::TokenPolicy::refresh_token_family_expires_at)
/// ends at its cap however often it rotates. A refresh token bound to a DPoP
/// key (RFC 9449) needs a proof from that key when the client authenticated
/// with no secret. A resource-bound refresh token is refused unless
/// [`with_resource_indicators`](Self::with_resource_indicators) is on.
///
/// Register it with
/// [`AuthorizationServerBuilder::refresh_token`](crate::authorization::AuthorizationServerBuilder::refresh_token);
/// the context's token store must be a [`RefreshTokenStore`].
pub struct RefreshTokenGrant<T: OAuth2Types, C> {
    replay_grace: Duration,
    resource_indicators: bool,
    clock: Arc<dyn Clock>,
    on_token_reuse: Option<Box<dyn OnTokenReuse<T, C>>>,
    context: PhantomData<fn(&C)>,
}

impl<T: OAuth2Types, C> fmt::Debug for RefreshTokenGrant<T, C> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RefreshTokenGrant")
            .field("replay_grace", &self.replay_grace)
            .field("resource_indicators", &self.resource_indicators)
            .field("on_token_reuse", &self.on_token_reuse.is_some())
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types, C> Default for RefreshTokenGrant<T, C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OAuth2Types, C> RefreshTokenGrant<T, C> {
    /// The grant with no replay grace period, resource indicators off, on
    /// the system clock.
    pub fn new() -> Self {
        Self {
            replay_grace: Duration::ZERO,
            resource_indicators: false,
            clock: Arc::new(SystemClock),
            on_token_reuse: None,
            context: PhantomData,
        }
    }

    /// How long after a rotation presenting the rotated-out token again is
    /// answered with `invalid_grant` but not treated as reuse, so a client
    /// that lost the response to a refresh it raced does not lose its
    /// session: the family keeps its live token and
    /// [`on_token_reuse`](Self::on_token_reuse) is not told. Zero, the
    /// default, turns the grace off.
    #[must_use]
    pub fn with_replay_grace(mut self, grace: Duration) -> Self {
        self.replay_grace = grace;
        self
    }

    /// Keeps a refresh token's resource binding (RFC 8707) through rotation.
    /// A request may repeat the bound resource but name no other. Without
    /// it, a resource-bound refresh token is refused with `invalid_target`.
    #[must_use]
    pub fn with_resource_indicators(mut self) -> Self {
        self.resource_indicators = true;
        self
    }

    /// Sets the time source for expiry checks and new families.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    /// Sets the hook told when a replayed refresh token revokes its family.
    #[must_use]
    pub fn on_token_reuse(mut self, hook: impl OnTokenReuse<T, C> + 'static) -> Self {
        self.on_token_reuse = Some(Box::new(hook));
        self
    }
}

impl<T: OAuth2Types, C: ServerContext<T>> RefreshTokenGrant<T, C>
where
    C::TokenStore: RefreshTokenStore<T>,
{
    /// Revokes the family of a replayed refresh token unless the replay
    /// falls inside the grace period.
    async fn detect_reuse(
        &self,
        value: &str,
        client: &T::Client,
        context: &C,
    ) -> Result<(), OAuth2Error> {
        let store = context.token_store();
        let Some(replayed) = store.get_revoked_refresh_token(value).await? else {
            return Ok(());
        };
        let Some(family_id) = replayed.family_id.as_deref().filter(|id| !id.is_empty()) else {
            return Ok(());
        };
        if replayed.token.client.id() != client.id()
            || self
                .within_replay_grace(&replayed, family_id, context)
                .await?
        {
            return Ok(());
        }
        let family_revoked = store.revoke_family(family_id).await?;
        if let Some(hook) = &self.on_token_reuse {
            let event = TokenReuseEvent {
                family_id: family_id.to_owned(),
                client: replayed.token.client.clone(),
                user: replayed.token.user.clone(),
                family_revoked,
            };
            if let Err(error) = hook.on_token_reuse(&event, context).await {
                tracing::error!(%error, "on_token_reuse hook failed");
            }
        }
        Ok(())
    }

    async fn within_replay_grace(
        &self,
        replayed: &RefreshToken<T>,
        family_id: &str,
        context: &C,
    ) -> Result<bool, OAuth2Error> {
        let Some(rotated_at) = replayed.rotated_at else {
            return Ok(false);
        };
        if self.replay_grace.is_zero() || !self.within_clock_tolerance(rotated_at) {
            return Ok(false);
        }
        let store = context.token_store();
        Ok(store
            .is_within_replay_grace(replayed, self.replay_grace)
            .await?
            && store.has_live_refresh_token(family_id).await?)
    }

    fn within_clock_tolerance(&self, rotated_at: SystemTime) -> bool {
        let now = self.clock.now();
        match now.duration_since(rotated_at) {
            Ok(elapsed) => elapsed <= self.replay_grace + REPLAY_GRACE_CLOCK_TOLERANCE,
            Err(ahead) => ahead.duration() <= REPLAY_GRACE_CLOCK_TOLERANCE,
        }
    }

    fn is_past(&self, at: SystemTime) -> bool {
        is_stored_expired(self.clock.now(), at, Duration::ZERO)
    }
}

#[async_trait]
impl<T: OAuth2Types, C: ServerContext<T>> Grant<T, C> for RefreshTokenGrant<T, C>
where
    C::TokenStore: RefreshTokenStore<T>,
{
    fn grant_type(&self) -> &GrantType {
        &GrantType::RefreshToken
    }

    fn issues_id_token(&self) -> bool {
        true
    }

    fn singleton_parameters(&self) -> &[&str] {
        &["refresh_token", "scope"]
    }

    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        let AuthenticatedClient { client, method } = client;
        let form = request.form;
        let store = context.token_store();
        let value = form.get("refresh_token").ok_or_else(|| {
            OAuth2Error::new(
                ErrorCode::InvalidRequest,
                "refresh_token parameter required",
            )
        })?;
        if crate::secret::is_secret_placeholder(value) {
            return Err(invalid_grant("invalid refresh_token"));
        }

        let Some(current) = store.get_refresh_token(value).await? else {
            self.detect_reuse(value, client, context).await?;
            return Err(invalid_grant("invalid refresh_token"));
        };
        if current
            .refresh_token_expires_at
            .is_some_and(|at| self.is_past(at))
        {
            return Err(invalid_grant("invalid refresh_token"));
        }
        if client.id() != current.token.client.id() {
            return Err(invalid_grant("refresh_token was issued to another client"));
        }
        if let Some(confirmation) = &current.token.confirmation
            && *method == ClientAuthMethod::None
            && binding
                .and_then(|binding| binding.confirmation.as_ref())
                .is_none_or(|bound| bound.jkt != confirmation.jkt)
        {
            return Err(invalid_grant("refresh_token is bound to another DPoP key"));
        }

        let resource = if self.resource_indicators {
            let resource = current.token.resource.as_deref();
            let requested = resource_indicator_of(form)?;
            if requested.is_some() && requested.as_deref() != resource {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidTarget,
                    "invalid resource",
                ));
            }
            resource
        } else if current.token.resource.is_some() {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidTarget,
                "resource-bound refresh is not supported",
            ));
        } else {
            None
        };

        let user = current.token.user.as_ref();
        let grant = current
            .refresh_scope
            .as_ref()
            .or(current.token.scope.as_ref());
        let mut scope = grant.cloned();
        if let Some(requested) = parse_scope(form.get("scope"))? {
            if !scope
                .as_ref()
                .is_some_and(|scope| scope.contains_all(&requested))
            {
                return Err(OAuth2Error::new(
                    ErrorCode::InvalidScope,
                    "requested scope exceeds the scope of the original grant",
                ));
            }
            scope = Some(requested);
        }

        let accepted = accept_scope(context.token_policy(), client, user, scope.clone()).await?;
        if accepted.as_ref().is_some_and(|access| {
            !scope
                .as_ref()
                .is_some_and(|requested| requested.contains_all(access))
        }) {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidScope,
                "policy exceeds requested scope",
            ));
        }
        let family_expires_at = match current.family_created_at {
            Some(created_at) => {
                context
                    .token_policy()
                    .refresh_token_family_expires_at(client, user, created_at, grant)
                    .await?
            }
            None => None,
        };
        if family_expires_at.is_some_and(|at| self.is_past(at)) {
            return Err(invalid_grant("refresh_token family expired"));
        }

        let mut generate = GenerateTokenRequest::new(client);
        generate.user = user;
        generate.scope.clone_from(&accepted);
        generate.authentication_context = current.token.authentication_context.as_ref();
        generate.family_expires_at = family_expires_at;
        generate.resource = resource;
        generate.extensions = binding_extensions(binding);
        let generated = generate_for_grant(
            context.token_policy(),
            context.token_generator(),
            generate,
            Some(&*self.clock),
            grant,
        )
        .await?;

        let mut next = match generated {
            IssuedToken::WithRefresh(refresh) => refresh,
            IssuedToken::Access(token) => {
                let mut refresh = RefreshToken::new(token, current.refresh_token.clone());
                refresh.refresh_token_expires_at = current.refresh_token_expires_at;
                refresh
            }
        };
        if current.family_id.is_some() {
            next.family_id.clone_from(&current.family_id);
        }
        if current.family_created_at.is_some() {
            next.family_created_at = current.family_created_at;
        }
        if let Some(family_expires_at) = family_expires_at {
            cap_refresh_token(&mut next, family_expires_at);
        }

        if grant != accepted.as_ref() {
            next.refresh_scope = grant.cloned();
        }
        let family = next.family_id.clone();
        request.prepare_response(&next.token).await?;
        let rotated = store
            .rotate(&current, next)
            .await?
            .ok_or_else(|| invalid_grant("refresh_token was already consumed"))?;
        if rotated.token.scope != accepted
            || rotated
                .refresh_scope
                .as_ref()
                .is_some_and(|stored| !grant.is_some_and(|original| original.contains_all(stored)))
        {
            if let Some(family) = family {
                store.revoke_family(&family).await?;
            }
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "rotation changed approved scope",
            ));
        }
        let rotated = IssuedToken::WithRefresh(rotated);
        if self.resource_indicators {
            assert_stored_resource(store, &rotated, resource).await?;
        }
        Ok(rotated)
    }
}
