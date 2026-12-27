use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use serde_json::{Map, Value};

use super::grant::{Grant, IssuedToken, TokenBinding, TokenRequest};
use super::issue::{
    GenerateTokenRequest, accept_scope, generate_token, invalid_grant, parse_scope,
};
use super::resource_indicator::{resource_indicator_of, single_resource};
use crate::OAuth2Types;
use crate::authorization::server::invalid_request;
use crate::authorization::signing_keys::{
    SigningKeyProvider, VerifyJwtOptions, subject_of, verify_jwt,
};
use crate::authorization::{
    AuthenticatedClient, ClientAuthMethod, Form, ServerContext, authenticate_client_credentials,
    extract_client_credentials,
};
use crate::clock::{Clock, SystemClock, is_jwt_expired, is_stored_expired};
use crate::crypto::sha256_hash;
use crate::error::{ErrorCode, OAuth2Error, ServiceError};
use crate::models::GrantType;
use crate::models::{ActorClaim, Client, Token};
use crate::scope::Scope;
use crate::services::{
    AccessTokenExtensions, ResourcePolicy, ResourcePolicyContext, TokenPolicy, TokenReader,
    TokenStore, TokenTypeHint,
};

/// The RFC 8693 token type identifier for an OAuth 2.0 access token.
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

/// Parameters a token exchange request may carry at most once. `resource`
/// and `audience` are left to the grant, which refuses repeats with
/// `invalid_target`.
const TOKEN_EXCHANGE_PARAMETERS: &[&str] = &[
    "subject_token",
    "subject_token_type",
    "actor_token",
    "actor_token_type",
    "requested_token_type",
    "scope",
];

const DEFAULT_MAX_ACTOR_DEPTH: usize = 4;
const MAX_ACTOR_DEPTH_LIMIT: usize = 8;

/// What a [`TokenExchangePolicy`] decides on.
#[derive(Debug)]
#[non_exhaustive]
pub struct TokenExchangeContext<'a, T: OAuth2Types> {
    /// The authenticated client asking for the exchange.
    pub client: &'a T::Client,
    /// The subject token, as the token store resolved it.
    pub subject: &'a Token<T>,
    /// The actor token, when the request presented one.
    pub actor_token: Option<&'a Token<T>>,
    /// The `act` claim a delegated token would carry.
    pub actor: &'a ActorClaim,
    /// The scope the issued token would carry.
    pub scope: Option<&'a Scope>,
    /// The resource the issued token would be bound to.
    pub resource: Option<&'a str>,
}

/// The delegation policy of a [`TokenExchangeGrant`]. Every method has a
/// default, so implement only the decisions to change. An error a method
/// returns becomes the token response.
///
/// Errors convert like a store's ([`ServiceError`](crate::error::ServiceError)):
/// return an [`OAuth2Error`](crate::error::OAuth2Error) itself, as
/// `Err(error.into())`, to refuse with it. Any other error, including one that
/// wraps an `OAuth2Error`, is answered as `server_error` with nothing of it on
/// the wire.
#[async_trait]
pub trait TokenExchangePolicy<T: OAuth2Types>: Send + Sync {
    /// Additional delegation policy: `false` refuses the exchange with
    /// `invalid_request`. A subject token's `may_act` is checked first and
    /// cannot be overridden here. Defaults to `true`.
    async fn may_act(&self, context: &TokenExchangeContext<'_, T>) -> Result<bool, ServiceError> {
        let _ = context;
        Ok(true)
    }

    /// Allows impersonation: `true` issues a token that carries no new `act`
    /// and speaks only as the subject. Defaults to `false`, which issues only
    /// delegated tokens that name their actor.
    async fn impersonation(
        &self,
        context: &TokenExchangeContext<'_, T>,
    ) -> Result<bool, ServiceError> {
        let _ = context;
        Ok(false)
    }

    /// Admits a client that presented no client secret. Defaults to
    /// `false`, so only confidential clients may exchange tokens.
    async fn allow_public_client(&self, client: &T::Client) -> Result<bool, ServiceError> {
        let _ = client;
        Ok(false)
    }
}

/// Whether a token exchange issued a token.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokenExchangeOutcome {
    /// A token was issued.
    Issued,
    /// The exchange was refused.
    Refused,
}

/// One token exchange outcome, for audit. It carries no token values, so it
/// can be logged as it is. `user`, `subject_client_id`, `actor`, `scope` and
/// `resource` are present once the grant has resolved them; a refusal early
/// in the request carries only what was known by then.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TokenExchangeEvent<T: OAuth2Types> {
    /// Whether a token was issued.
    pub outcome: TokenExchangeOutcome,
    /// The authenticated client that asked.
    pub client: T::Client,
    /// The subject token's user, when it resolved.
    pub user: Option<T::User>,
    /// The client the subject token was issued to, when it resolved.
    pub subject_client_id: Option<String>,
    /// The `act` claim of the issued token, or the one that was refused.
    pub actor: Option<ActorClaim>,
    /// The scope issued or being checked.
    pub scope: Option<Scope>,
    /// The resource issued or being checked.
    pub resource: Option<String>,
    /// The lowercase hex SHA-256 digest of the subject token, the value the
    /// issued token stores as
    /// [`exchanged_from`](crate::models::Token::exchanged_from). Present once
    /// the subject token resolved.
    pub exchanged_from: Option<String>,
    /// When the issued token expires.
    pub expires_at: Option<SystemTime>,
    /// Why the exchange was refused.
    pub error: Option<OAuth2Error>,
}

/// Told once for every exchange, issued or refused, after the outcome is
/// known. An error it returns is logged and never changes the outcome.
#[async_trait]
pub trait OnTokenExchange<T: OAuth2Types>: Send + Sync {
    /// Records the exchange.
    async fn on_token_exchange(&self, event: &TokenExchangeEvent<T>) -> Result<(), ServiceError>;
}

#[derive(Debug)]
struct DefaultPolicy;

impl<T: OAuth2Types> TokenExchangePolicy<T> for DefaultPolicy {}

/// What the grant has resolved so far, for the audit event.
struct Record<T: OAuth2Types> {
    user: Option<T::User>,
    subject_client_id: Option<String>,
    actor: Option<ActorClaim>,
    scope: Option<Scope>,
    resource: Option<String>,
    exchanged_from: Option<String>,
}

impl<T: OAuth2Types> Default for Record<T> {
    fn default() -> Self {
        Self {
            user: None,
            subject_client_id: None,
            actor: None,
            scope: None,
            resource: None,
            exchanged_from: None,
        }
    }
}

/// The OAuth 2.0 token exchange grant (RFC 8693).
///
/// An authenticated client trades an access token this server issued (the
/// subject token) for a new access token that can never carry more scope, a
/// later expiry or a different resource than the policy allows. Only
/// [`ACCESS_TOKEN_TYPE`] is accepted as a subject or actor token type and as
/// the requested type; other types are refused with `invalid_request`. No
/// refresh token or ID token is issued, and every response states
/// `issued_token_type`.
///
/// **Delegation is the default.** The issued token names its actor in `act`:
/// the subject of an `actor_token` that was issued to the authenticated
/// client, or the authenticated client itself when no actor token is sent.
/// An actor token that was itself issued by token exchange is refused, so a
/// client cannot name as its actor a user whose token it merely received. A
/// subject token must have a user; a machine token is refused. An existing
/// `act` chain is nested, never flattened, and bounded by
/// [`with_max_actor_depth`](Self::with_max_actor_depth). A token without a
/// new `act` is issued only when
/// [`TokenExchangePolicy::impersonation`] allows it.
///
/// **Attenuation.** A requested scope must be held by the subject token (and
/// the actor token, when one is presented); without one, the subject's scope
/// is used. [`TokenPolicy::accepted_scope`] may narrow it but never widen
/// it. The expiry is no later than the subject's and the actor's. `resource`
/// and `audience` name one absolute URI, checked by the resource policy with
/// the token exchange grant type when
/// [`with_resource_indicators`](Self::with_resource_indicators) set one;
/// without it, a requested target is refused and the subject's resource
/// binding is inherited.
///
/// **Only confidential clients** may exchange tokens unless
/// [`TokenExchangePolicy::allow_public_client`] admits the client.
///
/// **Storage.** The token store must persist
/// [`Token::actor`](crate::models::Token::actor) and
/// [`Token::exchanged_from`](crate::models::Token::exchanged_from), and treat
/// a token as revoked once the token it was exchanged from is revoked. The
/// grant reads the saved token back and refuses it when either was lost; the
/// token exchange contract suite checks a store. Signed subjects require
/// [verification keys](Self::with_signing_keys) and a valid `exp` by default.
/// The grant enforces both signed and stored `may_act` restrictions. Opaque
/// subjects use their stored expiry.
///
/// ```
/// use udibo_oauth2::OAuth2Types;
/// use udibo_oauth2::authorization::{AuthorizationServer, ServerContext};
/// use udibo_oauth2::authorization::grants::TokenExchangeGrant;
/// use udibo_oauth2::services::Resolver;
///
/// fn server<T: OAuth2Types, R: Resolver<T>>(resolver: R) -> AuthorizationServer<T, R>
/// where
///     R::Context: ServerContext<T>,
/// {
///     AuthorizationServer::builder(resolver)
///         .token_exchange(TokenExchangeGrant::new().with_max_actor_depth(3).unwrap())
///         .build()
///         .unwrap()
/// }
/// ```
pub struct TokenExchangeGrant<T: OAuth2Types> {
    resource_policy: Option<Arc<dyn ResourcePolicy<T>>>,
    max_actor_depth: usize,
    issuer: Option<String>,
    allow_missing_subject_expiry_for_issuer: Option<String>,
    policy: Arc<dyn TokenExchangePolicy<T>>,
    signing_keys: Option<Arc<dyn SigningKeyProvider>>,
    on_exchange: Option<Arc<dyn OnTokenExchange<T>>>,
    clock: Arc<dyn Clock>,
}

impl<T: OAuth2Types> fmt::Debug for TokenExchangeGrant<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenExchangeGrant")
            .field("resource_indicators", &self.resource_policy.is_some())
            .field("max_actor_depth", &self.max_actor_depth)
            .field("issuer", &self.issuer)
            .field("signing_keys", &self.signing_keys.is_some())
            .field("on_exchange", &self.on_exchange.is_some())
            .finish_non_exhaustive()
    }
}

impl<T: OAuth2Types> Default for TokenExchangeGrant<T> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: OAuth2Types> TokenExchangeGrant<T> {
    /// The grant issuing only delegated tokens to confidential clients, with
    /// at most 4 `act` levels, resource indicators off, on the system clock.
    pub fn new() -> Self {
        Self {
            resource_policy: None,
            max_actor_depth: DEFAULT_MAX_ACTOR_DEPTH,
            issuer: None,
            allow_missing_subject_expiry_for_issuer: None,
            policy: Arc::new(DefaultPolicy),
            signing_keys: None,
            on_exchange: None,
            clock: Arc::new(SystemClock),
        }
    }

    /// Permit a missing `exp` on signed subject tokens from one verified
    /// issuer. The match is exact. A present expiry must always be valid
    /// and in the future. Use only during an issuer migration.
    ///
    /// # Errors
    ///
    /// `server_error` if the issuer is blank.
    pub fn with_allow_missing_subject_expiry_for_issuer(
        mut self,
        issuer: impl Into<String>,
    ) -> Result<Self, OAuth2Error> {
        let issuer = issuer.into();
        // Use the text-whitespace set in spec/text.yaml only for the blank check.
        if issuer
            .chars()
            .all(|c| c == '\u{feff}' || (c != '\u{85}' && c.is_whitespace()))
        {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "subject issuer is required",
            ));
        }
        self.allow_missing_subject_expiry_for_issuer = Some(issuer);
        Ok(self)
    }

    /// The most `act` levels an issued token may carry.
    pub fn max_actor_depth(&self) -> usize {
        self.max_actor_depth
    }

    /// Sets the most `act` levels an issued token may carry, from 1 to 8.
    /// An exchange that would exceed it is refused with `invalid_request`.
    ///
    /// # Errors
    ///
    /// `server_error` when `depth` is not from 1 to 8.
    pub fn with_max_actor_depth(mut self, depth: usize) -> Result<Self, OAuth2Error> {
        if !(1..=MAX_ACTOR_DEPTH_LIMIT).contains(&depth) {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                format!("max_actor_depth must be from 1 to {MAX_ACTOR_DEPTH_LIMIT}, got {depth}"),
            ));
        }
        self.max_actor_depth = depth;
        Ok(self)
    }

    /// Opts issuance into single-resource indicators (RFC 8707): `resource`
    /// or `audience` may name one absolute URI, and `policy` decides the
    /// resource the token is bound to (the requested one, else the subject
    /// token's).
    #[must_use]
    pub fn with_resource_indicators(mut self, policy: impl ResourcePolicy<T> + 'static) -> Self {
        self.resource_policy = Some(Arc::new(policy));
        self
    }

    /// The authorization server's issuer, compared with a `may_act.iss`. A
    /// subject token whose `may_act` names an issuer is refused without it.
    #[must_use]
    pub fn with_issuer(mut self, issuer: impl Into<String>) -> Self {
        self.issuer = Some(issuer.into());
        self
    }

    /// Sets the delegation policy.
    #[must_use]
    pub fn with_policy(mut self, policy: impl TokenExchangePolicy<T> + 'static) -> Self {
        self.policy = Arc::new(policy);
        self
    }

    /// Verify signed subjects with these keys even when a store returns claims.
    /// The grant refuses a signed subject if no keys are configured.
    #[must_use]
    pub fn with_signing_keys(mut self, signing_keys: Arc<dyn SigningKeyProvider>) -> Self {
        self.signing_keys = Some(signing_keys);
        self
    }

    /// Reports every exchange, issued or refused, to `hook`.
    #[must_use]
    pub fn on_exchange(mut self, hook: impl OnTokenExchange<T> + 'static) -> Self {
        self.on_exchange = Some(Arc::new(hook));
        self
    }

    /// Sets the time source subject and actor token expiry is checked
    /// against.
    #[must_use]
    pub fn with_clock(mut self, clock: Arc<dyn Clock>) -> Self {
        self.clock = clock;
        self
    }

    async fn emit(&self, event: TokenExchangeEvent<T>) {
        let Some(hook) = &self.on_exchange else {
            return;
        };
        if let Err(error) = hook.on_token_exchange(&event).await {
            tracing::error!(%error, "token exchange audit hook failed");
        }
    }

    fn is_active(&self, token: Option<Token<T>>) -> Option<Token<T>> {
        let now = self.clock.now();
        token.filter(|token| {
            token
                .access_token_expires_at
                .is_none_or(|at| !is_stored_expired(now, at, Duration::ZERO))
        })
    }

    #[allow(
        clippy::too_many_lines,
        reason = "one RFC 8693 exchange, step by step as the TypeScript grant"
    )]
    async fn exchange<C: ServerContext<T>>(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &T::Client,
        binding: Option<&TokenBinding>,
        record: &mut Record<T>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        let form = request.form;
        let store = context.token_store();
        let subject_token = single_string(form, "subject_token")?;
        let subject_token_type = single_string(form, "subject_token_type")?;
        let (Some(subject_token), Some(subject_token_type)) = (subject_token, subject_token_type)
        else {
            return Err(invalid_request(
                "subject_token and subject_token_type are required",
            ));
        };
        if subject_token_type != ACCESS_TOKEN_TYPE {
            return Err(invalid_request("unsupported subject_token_type"));
        }
        let actor_token_value = single_string(form, "actor_token")?;
        let actor_token_type = single_string(form, "actor_token_type")?;
        if actor_token_value.is_some() != actor_token_type.is_some() {
            return Err(invalid_request(
                "actor_token and actor_token_type must be sent together",
            ));
        }
        if actor_token_type.is_some_and(|kind| kind != ACCESS_TOKEN_TYPE) {
            return Err(invalid_request("unsupported actor_token_type"));
        }
        if single_string(form, "requested_token_type")?
            .is_some_and(|kind| kind != ACCESS_TOKEN_TYPE)
        {
            return Err(invalid_request("unsupported requested_token_type"));
        }
        let requested_resource = requested_target(form)?;

        let subject = self
            .is_active(if crate::secret::is_secret_placeholder(subject_token) {
                None
            } else {
                store.get_token(subject_token).await?
            })
            .ok_or_else(|| invalid_request("invalid token exchange"))?;
        record.subject_client_id = Some(subject.client.id().to_owned());
        let exchanged_from = sha256_hash(subject_token);
        record.exchanged_from = Some(exchanged_from.clone());
        record.user.clone_from(&subject.user);
        let Some(user) = subject.user.as_ref() else {
            return Err(invalid_request("invalid token exchange"));
        };
        assert_proof_holder(&subject, binding)?;

        let mut actor_token = None;
        let mut actor = match actor_token_value {
            Some(value) => {
                let resolved = self
                    .is_active(if crate::secret::is_secret_placeholder(value) {
                        None
                    } else {
                        store.get_token(value).await?
                    })
                    .ok_or_else(|| invalid_request("invalid token exchange"))?;
                if resolved.client.id() != client.id() {
                    return Err(invalid_request("invalid token exchange"));
                }
                if resolved.actor.is_some() || resolved.exchanged_from.is_some() {
                    return Err(invalid_request("invalid token exchange"));
                }
                assert_proof_holder(&resolved, binding)?;
                let sub = match &resolved.user {
                    Some(user) => subject_of(user)?,
                    None => resolved.client.id().to_owned(),
                };
                actor_token = Some(resolved);
                ActorClaim {
                    sub,
                    client_id: client.id().to_owned(),
                    act: None,
                }
            }
            None => ActorClaim {
                sub: client.id().to_owned(),
                client_id: client.id().to_owned(),
                act: None,
            },
        };
        actor.act = subject.actor.clone().map(Box::new);
        record.actor = Some(actor.clone());
        if actor_depth(&actor) > self.max_actor_depth {
            return Err(invalid_request("invalid token exchange"));
        }

        let scope = attenuated_scope(
            form,
            context.token_policy(),
            client,
            &subject,
            actor_token.as_ref(),
        )
        .await?;
        record.scope.clone_from(&scope);

        let resource = match &self.resource_policy {
            Some(policy) => {
                let resource = requested_resource.or_else(|| subject.resource.clone());
                let accepted = policy
                    .accepted_resource(
                        client,
                        Some(user),
                        resource.as_deref(),
                        scope.as_ref(),
                        &ResourcePolicyContext::new(GrantType::TokenExchange),
                    )
                    .await?;
                if !accepted {
                    return Err(invalid_target());
                }
                resource
            }
            None if requested_resource.is_some() => return Err(invalid_target()),
            None => subject.resource.clone(),
        };
        record.resource.clone_from(&resource);

        let decision = TokenExchangeContext {
            client,
            subject: &subject,
            actor_token: actor_token.as_ref(),
            actor: &actor,
            scope: scope.as_ref(),
            resource: resource.as_deref(),
        };
        self.assert_may_act(subject_token, &subject, &actor).await?;
        if !self.policy.may_act(&decision).await? {
            return Err(invalid_request("invalid token exchange"));
        }
        let issued_actor = if self.policy.impersonation(&decision).await? {
            subject.actor.clone()
        } else {
            Some(actor.clone())
        };
        record.actor.clone_from(&issued_actor);

        let mut generate = GenerateTokenRequest::new(client);
        generate.user = Some(user);
        generate.scope = scope;
        generate.authentication_context = subject.authentication_context.as_ref();
        generate.family_expires_at = earliest(
            subject.access_token_expires_at,
            actor_token
                .as_ref()
                .and_then(|token| token.access_token_expires_at),
        );
        generate.resource = resource.as_deref();
        generate.extensions = AccessTokenExtensions {
            actor: issued_actor,
            confirmation: binding.and_then(|binding| binding.confirmation.clone()),
        };
        let mut token = generate_token(
            context.token_policy(),
            context.token_generator(),
            generate,
            None,
        )
        .await?
        .into_token();
        token.exchanged_from = Some(exchanged_from);
        request.prepare_response(&token).await?;
        let saved = store.save(token.clone()).await?;
        assert_stored(store, &saved, &token, resource.as_deref()).await?;
        Ok(IssuedToken::Access(saved))
    }

    async fn verified_subject_claims(
        &self,
        subject_token: &str,
    ) -> Result<Map<String, Value>, OAuth2Error> {
        let Some(signing_keys) = &self.signing_keys else {
            return Err(OAuth2Error::new(
                ErrorCode::Server,
                "a signed subject_token needs signing keys to check may_act",
            ));
        };
        let options = VerifyJwtOptions::default().with_clock(&*self.clock);
        signing_keys
            .public_jwks()
            .await?
            .keys
            .iter()
            .find_map(|key| verify_jwt(subject_token, key, &options))
            .ok_or_else(|| invalid_request("invalid token exchange"))
    }

    async fn assert_may_act(
        &self,
        subject_token: &str,
        subject: &Token<T>,
        actor: &ActorClaim,
    ) -> Result<(), OAuth2Error> {
        if subject_token.split('.').count() == 3 {
            let verified = self.verified_subject_claims(subject_token).await?;
            let allow_missing = self
                .allow_missing_subject_expiry_for_issuer
                .as_deref()
                .is_some_and(|issuer| verified.get("iss").and_then(Value::as_str) == Some(issuer));
            if is_jwt_expired(
                self.clock.now(),
                verified.get("exp"),
                Duration::ZERO,
                !allow_missing,
            ) {
                return Err(invalid_request("invalid token exchange"));
            }
            self.check_actor(verified.get("may_act"), actor)?;
        }
        self.check_actor(
            subject
                .claims
                .as_ref()
                .and_then(|claims| claims.get("may_act")),
            actor,
        )
    }

    fn check_actor(&self, may_act: Option<&Value>, actor: &ActorClaim) -> Result<(), OAuth2Error> {
        let Some(may_act) = may_act else {
            return Ok(());
        };
        let refused = || invalid_request("invalid token exchange");
        let Value::Object(may_act) = may_act else {
            return Err(refused());
        };
        for (name, value) in may_act {
            let expected = match name.as_str() {
                "sub" => Some(actor.sub.as_str()),
                "client_id" => Some(actor.client_id.as_str()),
                "iss" => self.issuer.as_deref(),
                _ => None,
            };
            if expected.is_none_or(|expected| value.as_str() != Some(expected)) {
                return Err(refused());
            }
        }
        Ok(())
    }
}

#[async_trait]
impl<T: OAuth2Types, C: ServerContext<T>> Grant<T, C> for TokenExchangeGrant<T> {
    fn grant_type(&self) -> &GrantType {
        &GrantType::TokenExchange
    }

    /// An exchange records no new authentication event, so no ID token.
    fn issues_id_token(&self) -> bool {
        false
    }

    fn issued_token_type(&self) -> Option<&str> {
        Some(ACCESS_TOKEN_TYPE)
    }

    fn singleton_parameters(&self) -> &[&str] {
        TOKEN_EXCHANGE_PARAMETERS
    }

    /// Authenticates the client. One that presented no secret is refused
    /// unless [`TokenExchangePolicy::allow_public_client`] admits it.
    async fn authenticate_client(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
    ) -> Result<AuthenticatedClient<T>, OAuth2Error> {
        let presented = extract_client_credentials(request.headers(), request.form)?;
        let authenticated =
            authenticate_client_credentials(&presented, context.client_service()).await?;
        if authenticated.method == ClientAuthMethod::None
            && !self
                .policy
                .allow_public_client(&authenticated.client)
                .await?
        {
            return Err(OAuth2Error::new(
                ErrorCode::InvalidClient,
                "client authentication failed",
            ));
        }
        Ok(authenticated)
    }

    /// Exchanges a subject token for a new access token.
    ///
    /// # Errors
    ///
    /// `invalid_request` for a missing or unsupported parameter or token
    /// type; `invalid_request` when the subject or actor token is not active,
    /// the actor token was issued to another client or by token exchange,
    /// `may_act` or the policy refuses the actor, or the `act` chain would be
    /// too deep; `invalid_scope` when the scope exceeds the subject's or
    /// actor's; `invalid_target` for a malformed, conflicting or refused
    /// target; `server_error` when storage drops the actor, exchange link,
    /// key binding or resource; any store error.
    async fn token(
        &self,
        request: &TokenRequest<'_>,
        context: &C,
        client: &AuthenticatedClient<T>,
        binding: Option<&TokenBinding>,
    ) -> Result<IssuedToken<T>, OAuth2Error> {
        let client = &client.client;
        let mut record = Record::default();
        let outcome = self
            .exchange(request, context, client, binding, &mut record)
            .await;
        let (kind, expires_at, error) = match &outcome {
            Ok(issued) => (
                TokenExchangeOutcome::Issued,
                issued.token().access_token_expires_at,
                None,
            ),
            Err(error) => (TokenExchangeOutcome::Refused, None, Some(error.clone())),
        };
        self.emit(TokenExchangeEvent {
            outcome: kind,
            client: client.clone(),
            user: record.user,
            subject_client_id: record.subject_client_id,
            actor: record.actor,
            scope: record.scope,
            resource: record.resource,
            exchanged_from: record.exchanged_from,
            expires_at,
            error,
        })
        .await;
        outcome
    }
}

fn invalid_target() -> OAuth2Error {
    OAuth2Error::new(ErrorCode::InvalidTarget, "invalid resource")
}

fn single_string<'a>(form: &'a Form, name: &str) -> Result<Option<&'a str>, OAuth2Error> {
    match form.get(name) {
        Some("") => Err(OAuth2Error::new(
            ErrorCode::InvalidRequest,
            format!("invalid {name}"),
        )),
        value => Ok(value),
    }
}

fn actor_depth(actor: &ActorClaim) -> usize {
    let mut depth = 1;
    let mut level = actor;
    while let Some(next) = &level.act {
        depth += 1;
        level = next;
    }
    depth
}

fn earliest(left: Option<SystemTime>, right: Option<SystemTime>) -> Option<SystemTime> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (left, right) => left.or(right),
    }
}

/// The `resource` or `audience` the request names: one absolute URI, and
/// the same one when both are sent.
fn requested_target(form: &Form) -> Result<Option<String>, OAuth2Error> {
    let resource = resource_indicator_of(form)?;
    if !form.has("audience") {
        return Ok(resource);
    }
    let audience = single_resource(form.get_all("audience"))?;
    if resource.is_some() && resource != audience {
        return Err(OAuth2Error::new(
            ErrorCode::InvalidTarget,
            "resource and audience disagree",
        ));
    }
    Ok(audience)
}

fn assert_proof_holder<T: OAuth2Types>(
    token: &Token<T>,
    binding: Option<&TokenBinding>,
) -> Result<(), OAuth2Error> {
    let Some(confirmation) = &token.confirmation else {
        return Ok(());
    };
    let presented = binding
        .and_then(|binding| binding.confirmation.as_ref())
        .map(|confirmation| confirmation.jkt.as_str());
    if presented == Some(confirmation.jkt.as_str()) {
        return Ok(());
    }
    Err(invalid_request("invalid token exchange"))
}

/// The scope to issue: the requested one, else the subject's, which must be
/// held by the subject token (and the actor token) before and after the
/// token policy decides it.
async fn attenuated_scope<T: OAuth2Types>(
    form: &Form,
    policy: &dyn TokenPolicy<T>,
    client: &T::Client,
    subject: &Token<T>,
    actor_token: Option<&Token<T>>,
) -> Result<Option<Scope>, OAuth2Error> {
    let requested = match parse_scope(form.get("scope"))? {
        Some(scope) => Some(scope),
        None => subject.scope.clone(),
    };
    let within = |scope: Option<&Scope>| {
        scope.is_none_or(|scope| {
            scope.is_empty()
                || subject
                    .scope
                    .as_ref()
                    .is_some_and(|held| held.contains_all(scope))
                    && actor_token.is_none_or(|actor| {
                        actor
                            .scope
                            .as_ref()
                            .is_some_and(|held| held.contains_all(scope))
                    })
        })
    };
    if !within(requested.as_ref()) {
        return Err(OAuth2Error::new(ErrorCode::InvalidScope, "invalid scope"));
    }
    let accepted = accept_scope(policy, client, subject.user.as_ref(), requested).await?;
    if !within(accepted.as_ref()) {
        return Err(OAuth2Error::new(ErrorCode::InvalidScope, "invalid scope"));
    }
    Ok(accepted)
}

/// Refuses an issued token whose store lost its actor, exchange link, key
/// binding or resource, on save or on read-back, revoking it on a
/// best-effort basis first.
async fn assert_stored<T: OAuth2Types, S: TokenStore<T> + ?Sized>(
    store: &S,
    saved: &Token<T>,
    issued: &Token<T>,
    resource: Option<&str>,
) -> Result<(), OAuth2Error> {
    let kept = |token: &Token<T>| {
        token.actor == issued.actor
            && token.exchanged_from == issued.exchanged_from
            && token.confirmation.as_ref().map(|c| &c.jkt)
                == issued.confirmation.as_ref().map(|c| &c.jkt)
            && token.resource.as_deref() == resource
    };
    if kept(saved) {
        match store.get_token(saved.access_token.expose_secret()).await? {
            None => return Err(invalid_grant("grant was revoked")),
            Some(read_back) if kept(&read_back) => return Ok(()),
            Some(_) => {}
        }
    }
    if let Err(error) = store
        .revoke(
            saved.access_token.expose_secret(),
            TokenTypeHint::AccessToken,
        )
        .await
    {
        tracing::error!(%error, "could not revoke a token refused at its exchange read-back");
    }
    Err(OAuth2Error::new(
        ErrorCode::Server,
        "token storage did not preserve the exchange",
    ))
}
