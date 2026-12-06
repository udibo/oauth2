//! `options.faults` (HARNESS.md, _Faults_): application code that fails, so
//! scenarios can check how endpoints convert an application's error.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use http::header::{HeaderName, HeaderValue};
use serde_json::{Map, Value};
use udibo_oauth2::authorization::{
    AuthorizationCodeContext, DeviceAuthorizationContext, Endpoints, IssuedToken, PasswordContext,
    ServerContext,
};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken, Token};
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{
    AuthorizationCodeService, AuthorizationCodeTokenStore, ClientService, CodeExchange,
    DeviceAuthorizationService, DeviceCodeTokenStore, RefreshTokenStore, ResourceContext,
    ScopeDecision, TokenGenerator, TokenPolicy, TokenReader, TokenStore, TokenTypeHint,
    UserService,
};
use udibo_oauth2_testing::{MemoryContext, MemoryTokenStore};

use super::build::App;

const FAULT_POINTS: [&str; 6] = [
    "client_lookup",
    "token_lookup",
    "can_introspect",
    "introspection_claims",
    "token_policy",
    "user_claims",
];

type Client = <App as udibo_oauth2::OAuth2Types>::Client;
type User = <App as udibo_oauth2::OAuth2Types>::User;

/// How a fault point fails, and on which calls: `after` calls succeed, then
/// `times` calls fail (every later call when `times` is absent).
#[derive(Clone, Debug)]
pub(crate) struct Fault {
    kind: FaultKind,
    after: usize,
    times: Option<usize>,
    calls: Arc<AtomicUsize>,
}

#[derive(Clone, Debug)]
enum FaultKind {
    /// A local OAuth error the application built, with headers on it.
    OAuth {
        code: ErrorCode,
        status: http::StatusCode,
        headers: Vec<(HeaderName, HeaderValue)>,
    },
    /// An error that is not an OAuth error.
    Plain,
}

#[derive(Debug)]
struct PlainFault;

impl fmt::Display for PlainFault {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("harness fault")
    }
}

impl std::error::Error for PlainFault {}

impl Fault {
    fn parse(value: &Value) -> Result<Self, String> {
        let count = |name: &str| -> Result<Option<usize>, String> {
            value
                .get(name)
                .map(|count| {
                    count
                        .as_u64()
                        .and_then(|count| usize::try_from(count).ok())
                        .ok_or_else(|| format!("fault {name} must be a whole number"))
                })
                .transpose()
        };
        Ok(Self {
            kind: FaultKind::parse(value)?,
            after: count("after")?.unwrap_or(0),
            times: count("times")?,
            calls: Arc::new(AtomicUsize::new(0)),
        })
    }

    /// Counts a call, and says whether it fails.
    pub(crate) fn strikes(&self) -> bool {
        let call = self.calls.fetch_add(1, Ordering::SeqCst);
        call >= self.after && self.times.is_none_or(|times| call < self.after + times)
    }

    pub(crate) fn error(&self) -> ServiceError {
        self.kind.error()
    }

    pub(crate) fn fail(fault: Option<&Self>) -> Result<(), ServiceError> {
        match fault {
            Some(fault) if fault.strikes() => Err(fault.error()),
            _ => Ok(()),
        }
    }
}

impl FaultKind {
    fn parse(value: &Value) -> Result<Self, String> {
        if value.get("plain") == Some(&Value::Bool(true)) {
            return Ok(Self::Plain);
        }
        let code = value
            .get("error")
            .and_then(Value::as_str)
            .ok_or("a fault needs error or plain")?
            .parse::<ErrorCode>()
            .map_err(|_| "unknown fault error code")?;
        let status = value
            .get("status")
            .and_then(Value::as_u64)
            .and_then(|status| u16::try_from(status).ok())
            .and_then(|status| http::StatusCode::from_u16(status).ok())
            .ok_or("a fault needs a status")?;
        let mut headers = Vec::new();
        if let Some(map) = value.get("headers").and_then(Value::as_object) {
            for (name, value) in map {
                let name =
                    HeaderName::try_from(name.as_str()).map_err(|error| error.to_string())?;
                let value = HeaderValue::try_from(value.as_str().unwrap_or_default())
                    .map_err(|error| error.to_string())?;
                headers.push((name, value));
            }
        }
        Ok(Self::OAuth {
            code,
            status,
            headers,
        })
    }

    fn error(&self) -> ServiceError {
        match self {
            Self::Plain => ServiceError::new(PlainFault),
            Self::OAuth {
                code,
                status,
                headers,
            } => {
                let mut error = OAuth2Error::new(*code, "harness fault").with_status(*status);
                for (name, value) in headers {
                    error.headers_mut().append(name, value.clone());
                }
                error.into()
            }
        }
    }
}

/// The faults a seed names, by fault point.
#[derive(Clone, Debug, Default)]
pub(crate) struct Faults {
    client_lookup: Option<Fault>,
    token_lookup: Option<Fault>,
    pub(crate) can_introspect: Option<Fault>,
    pub(crate) introspection_claims: Option<Fault>,
    token_policy: Option<Fault>,
    pub(crate) user_claims: Option<Fault>,
    drop_code_actor: bool,
    drop_token_actor: bool,
}

impl Faults {
    pub(crate) fn parse(options: &Map<String, Value>) -> Result<Self, String> {
        let mut faults = Self::default();
        match options.get("drop_actor").map(|value| value.as_str()) {
            None => {}
            Some(Some("code")) => faults.drop_code_actor = true,
            Some(Some("token")) => faults.drop_token_actor = true,
            Some(_) => return Err("drop_actor must be code or token".into()),
        }
        let Some(value) = options.get("faults") else {
            return Ok(faults);
        };
        let map = value.as_object().ok_or("faults must be an object")?;
        for (point, fault) in map {
            if !FAULT_POINTS.contains(&point.as_str()) {
                return Err(format!("fault point {point}"));
            }
            let fault = Some(Fault::parse(fault)?);
            match point.as_str() {
                "client_lookup" => faults.client_lookup = fault,
                "token_lookup" => faults.token_lookup = fault,
                "can_introspect" => faults.can_introspect = fault,
                "introspection_claims" => faults.introspection_claims = fault,
                "token_policy" => faults.token_policy = fault,
                _ => faults.user_claims = fault,
            }
        }
        Ok(faults)
    }
}

/// Fails the introspection policy.
pub(crate) struct FailingCanIntrospect(pub(crate) Fault);

#[async_trait]
impl<C: Sync> udibo_oauth2::authorization::CanIntrospect<App, C> for FailingCanIntrospect {
    async fn can_introspect(
        &self,
        _client: &Client,
        _token: &Token<App>,
        _token_type: TokenTypeHint,
        _context: &C,
    ) -> Result<bool, ServiceError> {
        Fault::fail(Some(&self.0))?;
        Ok(true)
    }
}

/// Fails the introspection claims hook.
pub(crate) struct FailingIntrospectionClaims(pub(crate) Fault);

#[async_trait]
impl<C: Sync> udibo_oauth2::authorization::IntrospectionClaims<App, C>
    for FailingIntrospectionClaims
{
    async fn introspection_claims(
        &self,
        _token: &Token<App>,
        _context: &C,
    ) -> Result<Map<String, Value>, ServiceError> {
        Fault::fail(Some(&self.0))?;
        Ok(Map::new())
    }
}

/// The memory context, with the fault points the seed names failing.
pub(crate) struct HarnessContext {
    memory: MemoryContext<App>,
    clients: FailingClients,
    tokens: FailingTokens,
    policy: FailingPolicy,
    codes: DroppingCodes,
}

impl HarnessContext {
    pub(crate) fn new(memory: MemoryContext<App>, faults: &Faults) -> Self {
        Self {
            clients: FailingClients {
                inner: memory.clients.clone(),
                fault: faults.client_lookup.clone(),
            },
            tokens: FailingTokens {
                inner: memory.tokens.clone(),
                fault: faults.token_lookup.clone(),
                drop_actor: faults.drop_token_actor,
            },
            codes: DroppingCodes {
                inner: memory.codes.clone(),
                drop_actor: faults.drop_code_actor,
            },
            policy: FailingPolicy {
                inner: memory.policy.clone(),
                fault: faults.token_policy.clone(),
            },
            memory,
        }
    }

    pub(crate) fn memory(&self) -> &MemoryContext<App> {
        &self.memory
    }
}

impl fmt::Debug for HarnessContext {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("HarnessContext")
            .finish_non_exhaustive()
    }
}

struct FailingClients {
    inner: Arc<dyn ClientService<App>>,
    fault: Option<Fault>,
}

#[async_trait]
impl ClientService<App> for FailingClients {
    async fn get(&self, id: &str) -> Result<Option<Client>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
        self.inner.get(id).await
    }

    async fn get_authenticated(
        &self,
        id: &str,
        secret: Option<&str>,
    ) -> Result<Option<Client>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
        self.inner.get_authenticated(id, secret).await
    }

    async fn get_user(&self, client: &Client) -> Result<Option<User>, ServiceError> {
        self.inner.get_user(client).await
    }
}

pub(crate) struct FailingTokens {
    inner: Arc<MemoryTokenStore<App>>,
    fault: Option<Fault>,
    drop_actor: bool,
}

#[async_trait]
impl TokenReader<App> for FailingTokens {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
        let mut token = self.inner.get_token(access_token).await?;
        if self.drop_actor
            && let Some(token) = token.as_mut()
        {
            token.actor = None;
        }
        Ok(token)
    }
}

#[async_trait]
impl TokenStore<App> for FailingTokens {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
        self.inner.get_refresh_token(refresh_token).await
    }

    async fn save(&self, token: Token<App>) -> Result<Token<App>, ServiceError> {
        self.inner.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<App>,
    ) -> Result<RefreshToken<App>, ServiceError> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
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
impl AuthorizationCodeTokenStore<App> for FailingTokens {
    async fn exchange_code(
        &self,
        code: &str,
        authorization_code: &AuthorizationCode<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        self.inner
            .exchange_code(code, authorization_code, token)
            .await
    }

    async fn revoke_code(
        &self,
        code: &str,
        client: Option<&Client>,
        code_verifier_hash: Option<&str>,
    ) -> Result<bool, ServiceError> {
        self.inner
            .revoke_code(code, client, code_verifier_hash)
            .await
    }
}

#[async_trait]
impl DeviceCodeTokenStore<App> for FailingTokens {
    async fn exchange_device_code(
        &self,
        device_code: &str,
        authorization: &DeviceAuthorization<App>,
        token: IssuedToken<App>,
    ) -> Result<CodeExchange<App>, ServiceError> {
        self.inner
            .exchange_device_code(device_code, authorization, token)
            .await
    }
}

#[async_trait]
impl RefreshTokenStore<App> for FailingTokens {
    async fn rotate(
        &self,
        current: &RefreshToken<App>,
        next: RefreshToken<App>,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<App>,
        grace: Duration,
    ) -> Result<bool, ServiceError> {
        self.inner.is_within_replay_grace(tombstone, grace).await
    }
}

struct FailingPolicy {
    inner: Arc<dyn TokenPolicy<App>>,
    fault: Option<Fault>,
}

#[async_trait]
impl TokenPolicy<App> for FailingPolicy {
    async fn accepted_scope(
        &self,
        client: &Client,
        user: Option<&User>,
        scope: Option<&Scope>,
    ) -> Result<ScopeDecision<Scope>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
        self.inner.accepted_scope(client, user, scope).await
    }

    async fn access_token_expires_at(
        &self,
        client: &Client,
        user: Option<&User>,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        self.inner
            .access_token_expires_at(client, user, scope)
            .await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &Client,
        user: &User,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        self.inner
            .refresh_token_expires_at(client, user, scope)
            .await
    }

    async fn refresh_token_family_expires_at(
        &self,
        client: &Client,
        user: Option<&User>,
        family_created_at: SystemTime,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        self.inner
            .refresh_token_family_expires_at(client, user, family_created_at, scope)
            .await
    }
}

impl ResourceContext<App> for HarnessContext {
    type TokenReader = FailingTokens;

    fn token_reader(&self) -> &Self::TokenReader {
        &self.tokens
    }
}

impl ServerContext<App> for HarnessContext {
    type TokenStore = FailingTokens;

    fn issuer(&self) -> Option<&str> {
        self.memory.issuer()
    }

    fn endpoints(&self) -> &Endpoints {
        self.memory.endpoints()
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        &self.clients
    }

    fn token_store(&self) -> &Self::TokenStore {
        &self.tokens
    }

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        &self.policy
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        self.memory.token_generator()
    }

    fn scopes_supported(&self) -> Option<&[String]> {
        self.memory.scopes_supported()
    }

    fn claims_supported(&self) -> Option<&[String]> {
        self.memory.claims_supported()
    }
}

impl AuthorizationCodeContext<App> for HarnessContext {
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<App> {
        &self.codes
    }
}

impl PasswordContext<App> for HarnessContext {
    fn user_service(&self) -> &dyn UserService<App> {
        self.memory.user_service()
    }
}

impl DeviceAuthorizationContext<App> for HarnessContext {
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<App> {
        self.memory.device_authorization_service()
    }

    fn verification_uri(&self) -> Option<&str> {
        self.memory.verification_uri()
    }
}

/// The memory code store, losing the actor of every code it hands back when
/// `options.drop_actor` is `code`.
struct DroppingCodes {
    inner: Arc<dyn AuthorizationCodeService<App>>,
    drop_actor: bool,
}

#[async_trait]
impl AuthorizationCodeService<App> for DroppingCodes {
    async fn generate_code(
        &self,
        client: &Client,
        user: &User,
        scope: Option<&Scope>,
    ) -> Result<String, ServiceError> {
        self.inner.generate_code(client, user, scope).await
    }

    async fn expires_at(
        &self,
        client: &Client,
        user: &User,
        scope: Option<&Scope>,
    ) -> Result<SystemTime, ServiceError> {
        self.inner.expires_at(client, user, scope).await
    }

    async fn get(&self, code: &str) -> Result<Option<AuthorizationCode<App>>, ServiceError> {
        let mut found = self.inner.get(code).await?;
        if self.drop_actor
            && let Some(found) = found.as_mut()
        {
            found.actor = None;
        }
        Ok(found)
    }

    async fn save(
        &self,
        authorization_code: AuthorizationCode<App>,
    ) -> Result<AuthorizationCode<App>, ServiceError> {
        self.inner.save(authorization_code).await
    }

    async fn revoke(&self, code: &str) -> Result<bool, ServiceError> {
        self.inner.revoke(code).await
    }
}
