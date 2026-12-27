use std::time::SystemTime;

use super::grant::{IssuedToken, TokenBinding};
use crate::OAuth2Types;
use crate::clock::Clock;
use crate::crypto::random_uuid;
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::{AuthenticationContext, RefreshToken, Token};
use crate::scope::Scope;
use crate::services::{
    AccessTokenExtensions, AccessTokenRequest, CodeExchange, RefreshTokenRequest, ScopeDecision,
    TokenGenerator, TokenPolicy, TokenStore,
};

pub(super) fn invalid_grant(description: &'static str) -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidGrant, description)
}

/// Parses a request's `scope` parameter, or `None` when the request sent
/// none or an empty one.
///
/// # Errors
///
/// `invalid_scope` when the text is not a valid scope.
///
/// ```
/// use udibo_oauth2::authorization::grants::parse_scope;
/// use udibo_oauth2::scope::Scope;
///
/// let scope = parse_scope(Some("read write")).unwrap();
/// assert_eq!(scope.unwrap().to_string(), "read write");
/// assert!(parse_scope(Some("")).unwrap().is_none());
/// ```
pub fn parse_scope(text: Option<&str>) -> Result<Option<Scope>, OAuth2Error> {
    text.filter(|text| !text.is_empty())
        .map(str::parse)
        .transpose()
        .map_err(OAuth2Error::from)
}

/// The scope to issue `client` and `user` (`None` for a client acting as its
/// own resource owner) per the policy's
/// [`accepted_scope`](TokenPolicy::accepted_scope) decision: the requested
/// scope on [`Accept`](ScopeDecision::Accept), the policy's on
/// [`Grant`](ScopeDecision::Grant).
///
/// # Errors
///
/// `invalid_scope` when the policy rejects the scope ("invalid scope", or
/// "scope required" when none was requested), or any error the policy
/// returns.
pub async fn accept_scope<T: OAuth2Types>(
    policy: &dyn TokenPolicy<T>,
    client: &T::Client,
    user: Option<&T::User>,
    scope: Option<Scope>,
) -> Result<Option<Scope>, OAuth2Error> {
    match policy.accepted_scope(client, user, scope.as_ref()).await? {
        ScopeDecision::Accept => Ok(scope),
        ScopeDecision::Grant(granted) => Ok(Some(granted)),
        ScopeDecision::Reject => Err(OAuth2Error::new(
            ErrorCode::InvalidScope,
            if scope.is_some() {
                "invalid scope"
            } else {
                "scope required"
            },
        )),
    }
}

/// Clamps a token's expiries to the absolute end of its rotation family, so
/// nothing derived from the family outlives it. An expiry that is unset
/// takes the family's.
pub fn cap_at_family_expiry<T: OAuth2Types>(
    issued: &mut IssuedToken<T>,
    family_expires_at: SystemTime,
) {
    match issued {
        IssuedToken::Access(token) => cap(&mut token.access_token_expires_at, family_expires_at),
        IssuedToken::WithRefresh(refresh) => cap_refresh_token(refresh, family_expires_at),
    }
}

pub(crate) fn cap_refresh_token<T: OAuth2Types>(
    refresh: &mut RefreshToken<T>,
    family_expires_at: SystemTime,
) {
    cap(
        &mut refresh.token.access_token_expires_at,
        family_expires_at,
    );
    cap(&mut refresh.refresh_token_expires_at, family_expires_at);
}

fn cap(expires_at: &mut Option<SystemTime>, family_expires_at: SystemTime) {
    if expires_at.is_none_or(|at| family_expires_at < at) {
        *expires_at = Some(family_expires_at);
    }
}

/// What a grant asks [`generate_token`] to issue.
#[derive(Debug)]
#[non_exhaustive]
pub struct GenerateTokenRequest<'a, T: OAuth2Types> {
    /// The client the token is issued to.
    pub client: &'a T::Client,
    /// The resource owner; `None` for a token the client holds as its own
    /// resource owner (client credentials), which never gets a refresh
    /// token.
    pub user: Option<&'a T::User>,
    /// The scope being issued.
    pub scope: Option<Scope>,
    /// The verified authentication event the token carries. Dropped for a
    /// token with no user.
    pub authentication_context: Option<&'a AuthenticationContext>,
    /// The end of an existing rotation family the token joins (the refresh
    /// grant sets it). The expiries are clamped to it before the access token
    /// is generated, so a signed token's `exp` matches the stored expiry.
    pub family_expires_at: Option<SystemTime>,
    /// The exact resource URI (RFC 8707) the resource policy accepted.
    pub resource: Option<&'a str>,
    /// The actor and confirmation claims the token states.
    pub extensions: AccessTokenExtensions,
}

impl<'a, T: OAuth2Types> GenerateTokenRequest<'a, T> {
    /// A request for a token issued to `client` with every other field
    /// empty.
    pub fn new(client: &'a T::Client) -> Self {
        Self {
            client,
            user: None,
            scope: None,
            authentication_context: None,
            family_expires_at: None,
            resource: None,
            extensions: AccessTokenExtensions::default(),
        }
    }
}

/// Builds the token `request` asks for, unsaved: expiries from `policy`,
/// values from `generator`.
///
/// Pass `refresh_clock` when the grant issues refresh tokens: a token with a
/// user and no actor then also gets a refresh token that starts a new rotation family,
/// dated from that clock, and when the policy caps families both expiries are
/// clamped to the new family's end.
///
/// # Errors
///
/// Any error the policy or generator returns.
pub async fn generate_token<T: OAuth2Types>(
    policy: &dyn TokenPolicy<T>,
    generator: &dyn TokenGenerator<T>,
    request: GenerateTokenRequest<'_, T>,
    refresh_clock: Option<&dyn Clock>,
) -> Result<IssuedToken<T>, OAuth2Error> {
    let grant = request.scope.clone();
    generate_for_grant(policy, generator, request, refresh_clock, grant.as_ref()).await
}

pub(super) async fn generate_for_grant<T: OAuth2Types>(
    policy: &dyn TokenPolicy<T>,
    generator: &dyn TokenGenerator<T>,
    request: GenerateTokenRequest<'_, T>,
    refresh_clock: Option<&dyn Clock>,
    refresh_scope: Option<&Scope>,
) -> Result<IssuedToken<T>, OAuth2Error> {
    let GenerateTokenRequest {
        client,
        user,
        scope,
        authentication_context,
        family_expires_at,
        resource,
        extensions,
    } = request;
    let event = user.and(authentication_context).cloned();
    let mut token = Token::new(String::new(), client.clone());
    token.resource = resource.map(str::to_owned);
    token.actor.clone_from(&extensions.actor);
    token.confirmation.clone_from(&extensions.confirmation);
    token.authentication_context.clone_from(&event);
    token.user = user.cloned();
    token.access_token_expires_at = policy
        .access_token_expires_at(client, user, scope.as_ref())
        .await?;

    let mut ceiling = family_expires_at;
    let refresh_clock = refresh_clock.filter(|_| extensions.actor.is_none());
    let mut issued = match (refresh_clock, user) {
        (Some(clock), Some(user)) => {
            let family_created_at = clock.now();
            let mut refresh_request = RefreshTokenRequest::new(client, user);
            refresh_request.scope = refresh_scope;
            let refresh_token = generator.generate_refresh_token(&refresh_request).await?;
            let mut refresh = RefreshToken::new(token, refresh_token);
            refresh.family_id = Some(random_uuid());
            refresh.family_created_at = Some(family_created_at);
            refresh.refresh_token_expires_at = policy
                .refresh_token_expires_at(client, user, refresh_scope)
                .await?;
            if let Some(new_family_expires_at) = policy
                .refresh_token_family_expires_at(
                    client,
                    Some(user),
                    family_created_at,
                    refresh_scope,
                )
                .await?
            {
                ceiling = Some(ceiling.map_or(new_family_expires_at, |ceiling| {
                    ceiling.min(new_family_expires_at)
                }));
            }
            IssuedToken::WithRefresh(refresh)
        }
        _ => IssuedToken::Access(token),
    };
    if let Some(ceiling) = ceiling {
        cap_at_family_expiry(&mut issued, ceiling);
    }

    let mut access_request = AccessTokenRequest::new(client);
    access_request.user = user;
    access_request.scope = scope.as_ref();
    access_request.authentication_context = event.as_ref();
    access_request.expires_at = issued.token().access_token_expires_at;
    access_request.resource = resource;
    access_request.extensions = extensions;
    let access_token = generator.generate_access_token(&access_request).await?;
    let token = issued.token_mut();
    token.access_token = access_token;
    token.scope = scope;
    Ok(issued)
}

/// Saves a token from [`generate_token`] with the store method for its kind:
/// [`save_refresh_token`](TokenStore::save_refresh_token) when it carries a
/// refresh token, [`save`](TokenStore::save) otherwise.
///
/// # Errors
///
/// Any error the store returns.
pub async fn save_issued_token<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    issued: IssuedToken<T>,
) -> Result<IssuedToken<T>, ServiceError> {
    Ok(match issued {
        IssuedToken::Access(token) => IssuedToken::Access(store.save(token).await?),
        IssuedToken::WithRefresh(refresh) => {
            IssuedToken::WithRefresh(store.save_refresh_token(refresh).await?)
        }
    })
}

/// The extensions that bind a token to the request's DPoP key: empty when the
/// request carried no proof.
pub fn binding_extensions(binding: Option<&TokenBinding>) -> AccessTokenExtensions {
    AccessTokenExtensions {
        actor: None,
        confirmation: binding.and_then(|binding| binding.confirmation.clone()),
    }
}

/// Reads a store's exchange answer by `spec/exchange.yaml`'s one rule: an
/// error with a status below 500 refuses the exchange, so the code is spent;
/// anything else is a failure, which leaves the code claimable.
pub(crate) fn settle_code_exchange<T: OAuth2Types>(
    outcome: Result<CodeExchange<T>, ServiceError>,
) -> Result<CodeExchange<T>, OAuth2Error> {
    match outcome.map_err(OAuth2Error::from) {
        Err(error) if refuses_exchange(&error) => Ok(CodeExchange::Refused(error)),
        Ok(CodeExchange::Refused(error)) if !refuses_exchange(&error) => Err(error),
        outcome => outcome,
    }
}

fn refuses_exchange(error: &OAuth2Error) -> bool {
    error.status().as_u16() < 500
}
