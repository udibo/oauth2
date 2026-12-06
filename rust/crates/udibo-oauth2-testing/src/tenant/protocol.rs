//! The tenant's OAuth 2.0 surface: the crate's own authorization server over
//! memory stores, wrapped to record where each credential was issued.

#![allow(
    clippy::result_large_err,
    reason = "a refusal is the response itself, returned at once"
)]

use std::sync::Arc;

use http::header::{LOCATION, SET_COOKIE};
use http::{HeaderValue, Method};
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, RefreshTokenGrant,
};
use udibo_oauth2::authorization::signing_keys::{
    JwtTokenGenerator, SigningKey, StaticSigningKeyProvider, UserClaims,
};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizationServer, AuthorizeAuthentication,
    Endpoints, IntrospectionClaims,
};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthenticationContext, SigningAlgorithm, Token};
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::secret::SecretString;
use udibo_oauth2::services::{
    AccessTokenRequest, DefaultTokenPolicy, OpaqueTokenGenerator, RefreshTokenRequest,
    ScopeDecision, StaticResolver, TokenGenerator, TokenPolicy, TokenReader, TokenStore,
    TokenTypeHint, async_trait,
};
use udibo_oauth2::{Request, Response};

use super::records::{FakeTenantClient, FakeTenantClientType, FakeTenantTypes, FakeTenantUser};
use super::state::{Credential, Issuance, LoginSession};
use super::util::{cookie_value, extension, json_body, problem_with};
use super::{Context, Inner, Resolver, Shared};
use crate::MemoryContext;

pub(super) const AUTHORIZATION_PATH: &str = "/api/oauth2/authorize";
pub(super) const TOKEN_PATH: &str = "/api/oauth2/token";
pub(super) const REVOCATION_PATH: &str = "/api/oauth2/revoke";
pub(super) const INTROSPECTION_PATH: &str = "/api/oauth2/introspect";
pub(super) const USERINFO_PATH: &str = "/api/oauth2/userinfo";
pub(super) const JWKS_PATH: &str = "/api/oauth2/jwks";

pub(super) const ORGANIZATIONS_READ: &str = "identity:organizations:read";
const MACHINE_SCOPES: [&str; 2] = [ORGANIZATIONS_READ, "identity:organizations:write"];
const OIDC_SCOPES: [&str; 3] = ["openid", "profile", "email"];
const LOGIN_SESSION_COOKIE: &str = "fake_tenant_session";
const ORGANIZATION_ID_REFUSAL: &str = "organization_id is only accepted on the refresh_token grant";
const MACHINE_TOKEN_REFUSAL: &str = "A machine credential has no self to answer for.";

type Server = AuthorizationServer<FakeTenantTypes, Resolver>;
type Resource = ResourceServer<FakeTenantTypes, Resolver>;

pub(super) fn build(shared: &Arc<Shared>) -> Result<(Server, Resource), OAuth2Error> {
    let issuer = shared.issuer.clone();
    let clock = shared.clock.clone();
    let keys: Arc<StaticSigningKeyProvider> =
        Arc::new(StaticSigningKeyProvider::new([SigningKey::generate(
            SigningAlgorithm::Es256,
        )?])?);
    let mut context = MemoryContext::<FakeTenantTypes>::with_clock(Some(&issuer), clock.clone());
    let mut endpoints = Endpoints::default();
    endpoints.authorization = Some(format!("{issuer}{AUTHORIZATION_PATH}"));
    endpoints.token = Some(format!("{issuer}{TOKEN_PATH}"));
    endpoints.revocation = Some(format!("{issuer}{REVOCATION_PATH}"));
    endpoints.introspection = Some(format!("{issuer}{INTROSPECTION_PATH}"));
    endpoints.userinfo = Some(format!("{issuer}{USERINFO_PATH}"));
    endpoints.jwks = Some(format!("{issuer}{JWKS_PATH}"));
    context.endpoints = endpoints;
    context.policy = Arc::new(TenantPolicy {
        defaults: DefaultTokenPolicy::new().with_clock(clock.clone()),
    });
    context.generator = Arc::new(TenantGenerator {
        shared: shared.clone(),
        keys: keys.clone(),
    });
    let resolver = StaticResolver::new(context);
    let introspector = shared.clone();
    let server = AuthorizationServer::builder(resolver.clone())
        .clock(clock.clone())
        .authorization_code(
            AuthorizationCodeGrant::new()
                .with_refresh_token(true)
                .with_clock(clock.clone()),
        )
        .refresh_token(RefreshTokenGrant::new().with_clock(clock.clone()))
        .client_credentials(ClientCredentialsGrant::new())
        .signing_keys(keys)
        .scopes_supported(
            ["openid", "profile", "email", "offline_access"]
                .into_iter()
                .chain(MACHINE_SCOPES)
                .map(str::to_owned)
                .collect(),
        )
        .user_claims(InfoClaims {
            shared: shared.clone(),
        })
        .can_introspect(
            move |client: &FakeTenantClient,
                  token: &Token<FakeTenantTypes>,
                  _hint: TokenTypeHint| {
                introspector
                    .state()
                    .confidential_clients
                    .contains(&client.id)
                    && client.id == token.client.id
            },
        )
        .introspection_claims(TenantIntrospection {
            shared: shared.clone(),
        })
        .build()?;
    let resource = ResourceServer::new(resolver).with_clock(clock);
    Ok((server, resource))
}

struct TenantPolicy {
    defaults: DefaultTokenPolicy,
}

#[async_trait]
impl TokenPolicy<FakeTenantTypes> for TenantPolicy {
    async fn accepted_scope(
        &self,
        client: &FakeTenantClient,
        user: Option<&FakeTenantUser>,
        scope: Option<&Scope>,
    ) -> Result<ScopeDecision<Scope>, ServiceError> {
        let Some(scope) = scope.filter(|_| user.is_none()) else {
            return Ok(ScopeDecision::Accept);
        };
        let ceiling: Vec<&str> = client
            .scopes
            .iter()
            .flatten()
            .map(String::as_str)
            .filter(|scope| MACHINE_SCOPES.contains(scope))
            .collect();
        let allowed = !scope.tokens().any(|name| OIDC_SCOPES.contains(&name))
            && scope.tokens().all(|name| ceiling.contains(&name));
        Ok(if allowed {
            ScopeDecision::Accept
        } else {
            ScopeDecision::Reject
        })
    }

    async fn access_token_expires_at(
        &self,
        client: &FakeTenantClient,
        user: Option<&FakeTenantUser>,
        scope: Option<&Scope>,
    ) -> Result<Option<std::time::SystemTime>, ServiceError> {
        TokenPolicy::<FakeTenantTypes>::access_token_expires_at(&self.defaults, client, user, scope)
            .await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &FakeTenantClient,
        user: &FakeTenantUser,
        scope: Option<&Scope>,
    ) -> Result<Option<std::time::SystemTime>, ServiceError> {
        TokenPolicy::<FakeTenantTypes>::refresh_token_expires_at(
            &self.defaults,
            client,
            user,
            scope,
        )
        .await
    }

    async fn refresh_token_family_expires_at(
        &self,
        client: &FakeTenantClient,
        user: Option<&FakeTenantUser>,
        family_created_at: std::time::SystemTime,
        scope: Option<&Scope>,
    ) -> Result<Option<std::time::SystemTime>, ServiceError> {
        TokenPolicy::<FakeTenantTypes>::refresh_token_family_expires_at(
            &self.defaults,
            client,
            user,
            family_created_at,
            scope,
        )
        .await
    }
}

/// Mints opaque or JWT access tokens as each client is registered, and
/// records the issuance each one belongs to.
struct TenantGenerator {
    shared: Arc<Shared>,
    keys: Arc<StaticSigningKeyProvider>,
}

#[async_trait]
impl TokenGenerator<FakeTenantTypes> for TenantGenerator {
    async fn generate_access_token(
        &self,
        request: &AccessTokenRequest<'_, FakeTenantTypes>,
    ) -> Result<SecretString, ServiceError> {
        let client = request.client;
        let issuance = request
            .user
            .and_then(|user| self.shared.pending().get(&user.id).cloned())
            .unwrap_or_default();
        let generator = JwtTokenGenerator::<FakeTenantTypes>::new(
            self.keys.clone(),
            self.shared.issuer.clone(),
        )
        .with_audience(client.audience.clone().unwrap_or_else(|| client.id.clone()))
        .with_clock(self.shared.clock.clone())
        .with_user_claims(AccessClaims {
            shared: self.shared.clone(),
            organization_id: issuance.organization_id.clone(),
        });
        let access_token = generator.generate_access_token(request).await?;
        let bound_session_id = match client.client_type {
            FakeTenantClientType::ThirdParty => None,
            _ => issuance.session_id.clone(),
        };
        self.shared.state().credentials.insert(
            access_token.expose_secret().to_owned(),
            Credential {
                issuance,
                bound_session_id,
                refresh_token: None,
                sign_in: None,
            },
        );
        Ok(access_token)
    }

    async fn generate_refresh_token(
        &self,
        request: &RefreshTokenRequest<'_, FakeTenantTypes>,
    ) -> Result<SecretString, ServiceError> {
        TokenGenerator::<FakeTenantTypes>::generate_refresh_token(&OpaqueTokenGenerator, request)
            .await
    }
}

/// A JWT access token's `username`, `permissions` and `org_*` claims.
struct AccessClaims {
    shared: Arc<Shared>,
    organization_id: Option<String>,
}

#[async_trait]
impl UserClaims<FakeTenantTypes> for AccessClaims {
    async fn user_claims(
        &self,
        user: &FakeTenantUser,
        _scope: Option<&Scope>,
        _client: &FakeTenantClient,
        _authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let mut claims = Map::new();
        claims.insert("username".to_owned(), json!(user.username));
        claims.extend(
            self.shared
                .state()
                .authorization_claims(&user.id, self.organization_id.as_deref()),
        );
        Ok(claims)
    }
}

/// UserInfo's and the ID token's profile claims, with the `org_*` claims of
/// the organization the person signed in to.
struct InfoClaims {
    shared: Arc<Shared>,
}

#[async_trait]
impl UserClaims<FakeTenantTypes> for InfoClaims {
    async fn user_claims(
        &self,
        user: &FakeTenantUser,
        _scope: Option<&Scope>,
        _client: &FakeTenantClient,
        _authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let state = self.shared.state();
        let current = state.users.get(&user.id).unwrap_or(user);
        let mut claims = Map::new();
        claims.insert("preferred_username".to_owned(), json!(current.username));
        if let Some(name) = &current.name {
            claims.insert("name".to_owned(), json!(name));
        }
        if let Some(email) = &current.email {
            claims.insert("email".to_owned(), json!(email));
            claims.insert("email_verified".to_owned(), json!(current.email_verified));
        }
        let organization_id = state
            .signed_in
            .as_ref()
            .filter(|chosen| chosen.user_id == user.id)
            .and_then(|chosen| chosen.sign_in.organization_id.clone());
        claims.extend(state.organization_claims(&user.id, organization_id.as_deref()));
        Ok(claims)
    }
}

struct TenantIntrospection {
    shared: Arc<Shared>,
}

#[async_trait]
impl IntrospectionClaims<FakeTenantTypes, Arc<Context>> for TenantIntrospection {
    async fn introspection_claims(
        &self,
        token: &Token<FakeTenantTypes>,
        _context: &Arc<Context>,
    ) -> Result<Map<String, Value>, ServiceError> {
        let Some(user) = &token.user else {
            return Ok(Map::new());
        };
        let state = self.shared.state();
        let organization_id = state
            .credentials
            .get(token.access_token.expose_secret())
            .and_then(|credential| credential.issuance.organization_id.clone());
        Ok(state.authorization_claims(&user.id, organization_id.as_deref()))
    }
}

/// The person a request's token speaks for.
pub(super) struct Caller {
    pub(super) user: FakeTenantUser,
    pub(super) organization_id: Option<String>,
    pub(super) access_token: String,
}

/// A machine application a request's token speaks for.
pub(super) struct MachineCaller {
    pub(super) client: FakeTenantClient,
    pub(super) scopes: Vec<String>,
}

/// What the browser picked while signing in, written by the authorize hook.
#[derive(Default)]
struct Picked {
    sign_in: Option<(String, Issuance)>,
    started: Option<LoginSession>,
}

struct SignInHook<'a> {
    shared: &'a Shared,
    requested_organization: Option<String>,
    cookie: Option<String>,
    picked: std::sync::Mutex<Picked>,
}

#[async_trait]
impl AuthenticateUser<FakeTenantTypes, Arc<Context>> for SignInHook<'_> {
    async fn authenticate(
        &self,
        _request: &Request,
        _context: &Arc<Context>,
        _authentication: &AuthorizeAuthentication<'_, FakeTenantTypes>,
    ) -> Result<Authentication<FakeTenantTypes>, ServiceError> {
        let now = self.shared.now();
        let mut state = self.shared.state();
        let Some(chosen) = state.signed_in.clone() else {
            return Ok(Authentication::Denied);
        };
        let Some(user) = state.users.get(&chosen.user_id).cloned() else {
            return Ok(Authentication::Denied);
        };
        let organization_id = match &self.requested_organization {
            Some(requested) => {
                let organization = state
                    .organization_by_id_or_slug(requested)
                    .map(|organization| organization.id.clone())
                    .filter(|id| state.is_member(Some(id), &user.id));
                match organization {
                    Some(id) => Some(id),
                    None => {
                        return Err(OAuth2Error::new(
                            ErrorCode::InvalidRequest,
                            "organization is not available",
                        )
                        .into());
                    }
                }
            }
            None => chosen
                .sign_in
                .organization_id
                .clone()
                .or_else(|| state.sole_organization_of(&user.id)),
        };
        let mut picked = self
            .picked
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let session_id = match state.continued_session(self.cookie.as_deref(), &user.id) {
            Some(id) => {
                if let Some(session) = state.login_sessions.get_mut(&id) {
                    session.last_active_at = now;
                }
                id
            }
            None => {
                let session = LoginSession {
                    id: super::util::uuid(),
                    secret: super::util::uuid(),
                    user_id: user.id.clone(),
                    created_at: now,
                    last_active_at: now,
                    ip_address: chosen.sign_in.ip_address.clone(),
                    user_agent: chosen.sign_in.user_agent.clone(),
                };
                state
                    .login_sessions
                    .insert(session.id.clone(), session.clone());
                let id = session.id.clone();
                picked.started = Some(session);
                id
            }
        };
        picked.sign_in = Some((
            user.id.clone(),
            Issuance {
                organization_id,
                session_id: Some(session_id),
            },
        ));
        Ok(Authentication::Authenticated(Authenticated::new(user)))
    }
}

impl Inner {
    pub(super) async fn authorize(&self, request: &Request) -> Response {
        let requested_organization =
            super::util::query_get(&super::util::query(request.uri()), "organization")
                .map(str::to_owned);
        let hook = SignInHook {
            shared: &self.shared,
            requested_organization,
            cookie: cookie_value(request.headers(), LOGIN_SESSION_COOKIE),
            picked: std::sync::Mutex::default(),
        };
        let mut response = self
            .server
            .handle_authorize_request(request, &hook, None)
            .await;
        let picked = hook
            .picked
            .into_inner()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let code = response
            .headers()
            .get(LOCATION)
            .and_then(|value| value.to_str().ok())
            .and_then(|location| url::Url::parse(location).ok())
            .and_then(|location| {
                location
                    .query_pairs()
                    .find(|(name, _)| name == "code")
                    .map(|(_, code)| code.into_owned())
            });
        if let (Some(code), Some((user_id, issuance))) = (code, picked.sign_in) {
            let mut state = self.shared.state();
            let id = state.new_sign_in(user_id, issuance);
            state.sign_in_of_code.insert(code, id);
        }
        if let Some(session) = picked.started {
            let secure = if self.shared.issuer.starts_with("https:") {
                "; Secure"
            } else {
                ""
            };
            let cookie = format!(
                "{LOGIN_SESSION_COOKIE}={}; Path=/; HttpOnly; SameSite=Lax{secure}",
                session.secret
            );
            if let Ok(value) = HeaderValue::from_str(&cookie) {
                response.headers_mut().append(SET_COOKIE, value);
            }
        }
        response
    }

    async fn is_live(&self, access_token: &str) -> bool {
        matches!(
            self.context().tokens.get_token(access_token).await,
            Ok(Some(_))
        )
    }

    async fn live_credentials(
        &self,
        matches: impl Fn(&Credential, &str) -> bool,
    ) -> Vec<(String, Credential)> {
        let candidates: Vec<(String, Credential)> = self
            .shared
            .state()
            .credentials
            .iter()
            .filter(|(access_token, credential)| matches(credential, access_token))
            .map(|(access_token, credential)| (access_token.clone(), credential.clone()))
            .collect();
        let mut live = Vec::new();
        for (access_token, credential) in candidates {
            if self.is_live(&access_token).await {
                live.push((access_token, credential));
            }
        }
        live
    }

    async fn revoke_bound_to(&self, session_id: &str, keep: Option<&str>) {
        let bound: Vec<String> = self
            .shared
            .state()
            .credentials
            .iter()
            .filter(|(access_token, credential)| {
                credential.bound_session_id.as_deref() == Some(session_id)
                    && Some(access_token.as_str()) != keep
            })
            .map(|(access_token, _)| access_token.clone())
            .collect();
        for access_token in bound {
            let _ = self
                .context()
                .tokens
                .revoke(&access_token, TokenTypeHint::AccessToken)
                .await;
            self.shared.state().credentials.remove(&access_token);
        }
    }

    pub(super) async fn end_session(&self, session_id: &str) {
        self.shared.state().login_sessions.shift_remove(session_id);
        self.revoke_bound_to(session_id, None).await;
    }

    async fn end_sessions_of_revoked(&self, were_live: Vec<(String, Credential)>) {
        for (access_token, credential) in were_live {
            if self.is_live(&access_token).await {
                continue;
            }
            self.shared.state().credentials.remove(&access_token);
            if let Some(session_id) = credential.bound_session_id {
                self.end_session(&session_id).await;
            }
        }
    }

    pub(super) async fn token(&self, request: &Request) -> Response {
        let form: Vec<(String, String)> = url::form_urlencoded::parse(request.body())
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        let field = |name: &str| super::util::query_get(&form, name).map(str::to_owned);
        if field("organization_id").is_some_and(|value| !value.is_empty())
            && field("grant_type").as_deref() != Some("refresh_token")
        {
            let mut response = super::util::json_response(
                http::StatusCode::BAD_REQUEST,
                &json!({ "error": "invalid_request", "error_description": ORGANIZATION_ID_REFUSAL }),
            );
            response.headers_mut().insert(
                http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            );
            response
                .headers_mut()
                .insert(http::header::PRAGMA, HeaderValue::from_static("no-cache"));
            return response;
        }
        let code = field("code");
        let refresh_token = field("refresh_token");
        let sign_in = {
            let state = self.shared.state();
            let id = match (&code, &refresh_token) {
                (Some(code), _) => state.sign_in_of_code.get(code).copied(),
                (None, Some(refresh_token)) => {
                    state.sign_in_of_refresh_token.get(refresh_token).copied()
                }
                (None, None) => None,
            };
            id.and_then(|id| state.sign_ins.get(&id).cloned())
        };
        let _issuing = self.shared.issuing.lock().await;
        if let Some(sign_in) = &sign_in {
            self.shared
                .pending()
                .insert(sign_in.user_id.clone(), sign_in.issuance.clone());
        }
        let family = match (&refresh_token, &sign_in) {
            (Some(_), Some(sign_in)) => {
                let id = sign_in.id;
                self.live_credentials(|credential, _| credential.sign_in == Some(id))
                    .await
            }
            _ => Vec::new(),
        };
        let response = self.server.handle_token_request(request).await;
        if let Some(sign_in) = &sign_in {
            self.shared.pending().remove(&sign_in.user_id);
        }
        if !response.status().is_success() {
            self.end_sessions_of_revoked(family).await;
            return response;
        }
        let Some(sign_in) = sign_in else {
            return response;
        };
        let issued = json_body(response.body()).unwrap_or(Value::Null);
        let access_token = issued
            .get("access_token")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let issued_refresh = issued
            .get("refresh_token")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let bound = {
            let now = self.shared.now();
            let mut state = self.shared.state();
            if let Some(session) = sign_in
                .issuance
                .session_id
                .as_ref()
                .and_then(|id| state.login_sessions.get_mut(id))
            {
                session.last_active_at = now;
            }
            if let Some(refresh) = &issued_refresh {
                state
                    .sign_in_of_refresh_token
                    .insert(refresh.clone(), sign_in.id);
            }
            access_token
                .as_ref()
                .and_then(|access_token| state.credentials.get_mut(access_token))
                .and_then(|credential| {
                    credential.sign_in = Some(sign_in.id);
                    credential.refresh_token.clone_from(&issued_refresh);
                    credential.bound_session_id.clone()
                })
        };
        if let (Some(_), Some(bound), Some(access_token)) = (&code, bound, &access_token) {
            self.revoke_bound_to(&bound, Some(access_token)).await;
        }
        response
    }

    pub(super) async fn revocation(&self, request: &Request) -> Response {
        let value = url::form_urlencoded::parse(request.body())
            .find(|(name, _)| name == "token")
            .map(|(_, value)| value.into_owned());
        let presented = match &value {
            Some(value) => {
                self.live_credentials(|credential, access_token| {
                    access_token == value || credential.refresh_token.as_deref() == Some(value)
                })
                .await
            }
            None => Vec::new(),
        };
        let response = self.server.handle_revocation_request(request).await;
        self.end_sessions_of_revoked(presented).await;
        response
    }

    pub(super) async fn userinfo(&self, request: &Request) -> Response {
        match self.resource.authenticate(request, None).await {
            Err(error) => return self.resource.error_response(&error),
            Ok(authenticated) if authenticated.user().is_none() => {
                return self.resource.error_response(&OAuth2Error::new(
                    ErrorCode::AccessDenied,
                    "client credentials have no end user",
                ));
            }
            Ok(_) => {}
        }
        self.server.handle_userinfo_request(request).await
    }

    /// The person behind the request's token, or the refusal to answer.
    pub(super) async fn caller(
        &self,
        request: &Request,
        machine_refusal: Map<String, Value>,
    ) -> Result<Caller, Response> {
        let authenticated = self
            .resource
            .authenticate(request, None)
            .await
            .map_err(|error| self.resource.error_response(&error))?;
        let Some(token_user) = authenticated.user() else {
            return Err(problem_with(403, MACHINE_TOKEN_REFUSAL, machine_refusal));
        };
        let access_token = self
            .resource
            .presented_token(request)
            .map(|token| token.access_token.expose_secret().to_owned())
            .unwrap_or_default();
        let state = self.shared.state();
        let user = state
            .users
            .get(&token_user.id)
            .cloned()
            .unwrap_or_else(|| token_user.clone());
        let organization_id = state
            .credentials
            .get(&access_token)
            .and_then(|credential| credential.issuance.organization_id.clone())
            .filter(|id| state.is_member(Some(id), &user.id));
        Ok(Caller {
            user,
            organization_id,
            access_token,
        })
    }

    pub(super) async fn person(&self, request: &Request) -> Result<Caller, Response> {
        self.caller(request, extension("reason", json!("machine_token")))
            .await
    }

    /// The machine application behind the request's token, or the refusal.
    pub(super) async fn machine_caller(
        &self,
        request: &Request,
    ) -> Result<MachineCaller, Response> {
        let authenticated = self
            .resource
            .authenticate(request, None)
            .await
            .map_err(|error| self.resource.error_response(&error))?;
        if authenticated.user().is_some() {
            return Err(problem_with(
                403,
                "Resource grants are placed and read by your application, not by the person using it. Call this with your application's own client credentials after deciding, in your own logic, that the share is allowed.",
                extension("reason", json!("user_token")),
            ));
        }
        Ok(MachineCaller {
            client: authenticated.client().clone(),
            scopes: authenticated
                .scope()
                .map(|scope| scope.tokens().map(str::to_owned).collect())
                .unwrap_or_default(),
        })
    }

    /// Answers `request` by method and path.
    pub(super) async fn route(&self, request: &Request) -> Response {
        let path = request.uri().path();
        let method = request.method();
        let server = &self.server;
        match (method, path) {
            (&Method::GET, "/.well-known/oauth-authorization-server") => {
                server.handle_metadata_request(request).await
            }
            (&Method::GET, "/.well-known/openid-configuration") => {
                server.handle_oidc_metadata_request(request).await
            }
            (&Method::GET, AUTHORIZATION_PATH) => self.authorize(request).await,
            (&Method::POST, TOKEN_PATH) => self.token(request).await,
            (&Method::POST, REVOCATION_PATH) => self.revocation(request).await,
            (&Method::POST, INTROSPECTION_PATH) => {
                server.handle_introspection_request(request).await
            }
            (&Method::GET | &Method::POST, USERINFO_PATH) => self.userinfo(request).await,
            (&Method::GET, JWKS_PATH) => server.handle_jwks_request(request).await,
            _ => self.api(request).await,
        }
    }
}
