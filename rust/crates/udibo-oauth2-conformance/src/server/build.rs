//! Builds an authorization server, its stores, a protected resource and their
//! routes from one seed.

use std::borrow::Cow;
use std::collections::HashSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use async_trait::async_trait;
use axum::Router;
use axum::body::Body;
use axum::routing::get;
use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, LOCATION};
use http::{HeaderValue, StatusCode};
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::grants::{
    AuthorizationCodeGrant, ClientCredentialsGrant, DeviceAuthorizationGrant, PasswordGrant,
    RefreshTokenGrant, TokenExchangeGrant,
};
use udibo_oauth2::authorization::signing_keys::{
    JwtTokenGenerator, SigningKey, SigningKeyProvider, StaticSigningKeyProvider, UserClaims,
};
use udibo_oauth2::authorization::{
    AuthenticateUser, Authenticated, Authentication, AuthorizationServer, AuthorizeAuthentication,
    Consent, EndSession, EndSessionRequest, EndSessionResult, HandleConsent,
};
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::dpop::{DpopNonceOptions, DpopOptions, MemoryDpopReplayStore};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::ActorClaim;
use udibo_oauth2::models::{
    AccessTokenFormat, AuthenticationContext, Client, GrantType, SigningAlgorithm, User,
};
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{
    DefaultTokenPolicy, DeviceAuthorizationKey, DeviceAuthorizationService as _, ResourcePolicy,
    ResourcePolicyContext, StaticResolver, UserService as _,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_axum::authorization::AuthorizationRoutes;
use udibo_oauth2_axum::resource::{Protect, Protected};
use udibo_oauth2_testing::{
    MemoryContext, MemoryDeviceAuthorizationService, MemoryTokenStore, MemoryUserService,
};
use url::Url;

use super::faults::{
    FailingCanIntrospect, FailingIntrospectionClaims, Fault, Faults, HarnessContext,
};
use super::seed::{Approve, DeviceDecision, Login, Seed, SeedClient};
use crate::clock::{DEFAULT_CLOCK_SECONDS, HarnessClock};

const SUPPORTED_OPTIONS: [&str; 10] = [
    "faults",
    "drop_actor",
    "resource_indicators",
    "device_code_lifetime",
    "dpop",
    "dpop_nonce",
    "require_pkce",
    "access_token_lifetime",
    "refresh_token_lifetime",
    "refresh_replay_grace",
];

/// A seeded user and the claims its tokens may carry.
#[derive(Clone, Debug)]
pub(crate) struct HarnessUser {
    id: String,
    username: String,
    claims: Map<String, Value>,
}

impl User for HarnessUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.username))
    }
}

/// A seeded client.
#[derive(Clone, Debug)]
pub(crate) struct HarnessClient {
    id: String,
    grants: Vec<GrantType>,
    redirect_uris: Vec<String>,
    post_logout_redirect_uris: Vec<String>,
    access_token_format: AccessTokenFormat,
    id_token_signed_response_alg: Option<SigningAlgorithm>,
    access_token_signed_response_alg: Option<SigningAlgorithm>,
    dpop_bound_access_tokens: bool,
}

impl Client for HarnessClient {
    fn id(&self) -> &str {
        &self.id
    }

    fn grants(&self) -> &[GrantType] {
        &self.grants
    }

    fn redirect_uris(&self) -> &[String] {
        &self.redirect_uris
    }

    fn post_logout_redirect_uris(&self) -> &[String] {
        &self.post_logout_redirect_uris
    }

    fn dpop_bound_access_tokens(&self) -> bool {
        self.dpop_bound_access_tokens
    }

    fn id_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.id_token_signed_response_alg
    }

    fn access_token_signed_response_alg(&self) -> Option<SigningAlgorithm> {
        self.access_token_signed_response_alg
    }

    fn access_token_format(&self) -> AccessTokenFormat {
        self.access_token_format
    }
}

/// The harness's types.
#[derive(Clone, Debug)]
pub(crate) struct App;

impl OAuth2Types for App {
    type Client = HarnessClient;
    type User = HarnessUser;
}

type Context = Arc<HarnessContext>;
type HarnessResolver = StaticResolver<HarnessContext>;
type SharedLogin = Arc<Mutex<Login>>;

/// A server built from one seed.
pub(crate) struct Built {
    pub(crate) router: Router,
    pub(crate) clock: HarnessClock,
    login: SharedLogin,
    devices: Arc<MemoryDeviceAuthorizationService<App>>,
    users: Arc<MemoryUserService<App>>,
}

impl Built {
    /// Replaces who `/authorize` treats as signed in.
    pub(crate) fn set_login(&self, login: Login) {
        *lock(&self.login) = login;
    }

    /// Records the user's decision on a pending device authorization.
    ///
    /// # Errors
    ///
    /// Why the decision could not be recorded.
    pub(crate) async fn decide_device(&self, decision: DeviceDecision) -> Result<(), String> {
        let devices = &self.devices;
        let found = devices
            .get_by_user_code(&decision.user_code)
            .await
            .map_err(|error| error.to_string())?;
        if found.is_none() {
            return Err("unknown user_code".to_owned());
        }
        let key = DeviceAuthorizationKey::UserCode(&decision.user_code);
        let scope = match decision.approve {
            Approve::Deny => {
                devices.deny(key).await.map_err(|error| error.to_string())?;
                return Ok(());
            }
            Approve::Requested => None,
            Approve::Scopes(scopes) => Some(parse_scope(&scopes).map_err(|e| e.to_string())?),
        };
        let id = decision.user.or_else(|| lock(&self.login).user.clone());
        let user = match id {
            Some(id) => self
                .users
                .get(&id)
                .await
                .map_err(|error| error.to_string())?,
            None => None,
        };
        let Some(user) = user else {
            return Err("no user to approve as".to_owned());
        };
        devices
            .approve(key, user, scope)
            .await
            .map_err(|error| error.to_string())?;
        Ok(())
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn parse_scope(scopes: &[String]) -> Result<Scope, OAuth2Error> {
    Ok(Scope::try_from_tokens(scopes)?)
}

fn check_supported(seed: &Seed) -> Result<(), String> {
    if seed
        .random
        .as_ref()
        .is_some_and(|random| random != &Value::from("system"))
    {
        return Err("random: deterministic randomness needs the test seam from #290".to_owned());
    }
    if let Some(key) = seed
        .options
        .keys()
        .find(|key| !SUPPORTED_OPTIONS.contains(&key.as_str()))
    {
        return Err(format!("option {key} is not supported by this harness yet"));
    }
    for client in &seed.clients {
        if let Some(grant) = client.grant_types.iter().find(|grant| {
            grant
                .parse::<GrantType>()
                .is_ok_and(|grant| grant.is_extension())
        }) {
            return Err(format!(
                "grant {grant} is not supported by this harness yet"
            ));
        }
        if client.audience.is_some() {
            return Err("client audience is not supported by this harness yet".to_owned());
        }
        if client.scopes.is_some() {
            return Err("per-client scopes are not supported by this harness yet".to_owned());
        }
        if client.dpop_bound_access_tokens && !flag(seed, "dpop")? {
            return Err("dpop_bound_access_tokens needs options.dpop".to_owned());
        }
    }
    Ok(())
}

fn flag(seed: &Seed, name: &str) -> Result<bool, String> {
    match seed.options.get(name) {
        None => Ok(false),
        Some(Value::Bool(value)) => Ok(*value),
        Some(_) => Err(format!("option {name} must be a boolean")),
    }
}

fn seconds(seed: &Seed, name: &str) -> Result<Option<Duration>, String> {
    match seed.options.get(name) {
        None => Ok(None),
        Some(value) => value
            .as_u64()
            .map(|seconds| Some(Duration::from_secs(seconds)))
            .ok_or_else(|| format!("option {name} must be a whole number of seconds")),
    }
}

fn resources(seed: &Seed) -> Result<Option<Arc<Vec<String>>>, String> {
    match seed.options.get("resource_indicators") {
        None => Ok(None),
        Some(value) => serde_json::from_value::<Vec<String>>(value.clone())
            .map(|list| Some(Arc::new(list)))
            .map_err(|_| "option resource_indicators must be a list of URIs".to_owned()),
    }
}

fn algorithm(name: Option<&String>) -> Result<Option<SigningAlgorithm>, String> {
    name.map(|alg| {
        alg.parse()
            .map_err(|_| format!("unknown signing algorithm {alg}"))
    })
    .transpose()
}

fn harness_client(client: &SeedClient) -> Result<HarnessClient, String> {
    let access_token_format = match client.access_token_format.as_deref() {
        None | Some("opaque") => AccessTokenFormat::Opaque,
        Some("jwt") => AccessTokenFormat::Jwt,
        Some(other) => return Err(format!("unknown access_token_format {other}")),
    };
    Ok(HarnessClient {
        id: client.id.clone(),
        grants: client
            .grant_types
            .iter()
            .map(|grant| {
                grant
                    .parse()
                    .map_err(|_| format!("invalid grant type {grant:?}"))
            })
            .collect::<Result<_, _>>()?,
        redirect_uris: client.redirect_uris.clone(),
        post_logout_redirect_uris: client.post_logout_redirect_uris.clone(),
        access_token_format,
        id_token_signed_response_alg: algorithm(client.id_token_signed_response_alg.as_ref())?,
        access_token_signed_response_alg: algorithm(
            client.access_token_signed_response_alg.as_ref(),
        )?,
        dpop_bound_access_tokens: client.dpop_bound_access_tokens,
    })
}

/// The profile and email claims `scope` grants, as the TypeScript harness
/// releases them.
fn claims_for(user: &HarnessUser, scope: Option<&Scope>) -> Map<String, Value> {
    let granted: HashSet<&str> = scope
        .map(|scope| scope.tokens().collect())
        .unwrap_or_default();
    let mut claims = Map::new();
    let mut release = |keys: &[&str]| {
        for key in keys {
            if let Some(value) = user.claims.get(*key) {
                claims.insert((*key).to_owned(), value.clone());
            }
        }
    };
    if granted.contains("profile") {
        release(&["name", "given_name", "family_name", "preferred_username"]);
    }
    if granted.contains("email") {
        release(&["email", "email_verified"]);
    }
    claims
}

/// Claims for ID tokens and UserInfo (`with_amr`) or JWT access tokens.
struct HarnessClaims {
    with_amr: bool,
    fault: Option<Fault>,
}

#[async_trait]
impl UserClaims<App> for HarnessClaims {
    async fn user_claims(
        &self,
        user: &HarnessUser,
        scope: Option<&Scope>,
        _client: &HarnessClient,
        authentication_context: Option<&AuthenticationContext>,
    ) -> Result<Map<String, Value>, ServiceError> {
        Fault::fail(self.fault.as_ref())?;
        let mut claims = claims_for(user, scope);
        if self.with_amr
            && let Some(amr) = authentication_context.and_then(|context| context.amr.as_ref())
        {
            claims.insert("amr".to_owned(), json!(amr));
        }
        Ok(claims)
    }
}

/// Accepts no resource, or one of the seed's `resource_indicators`.
#[derive(Clone)]
struct AllowedResources(Arc<Vec<String>>);

#[async_trait]
impl ResourcePolicy<App> for AllowedResources {
    async fn accepted_resource(
        &self,
        _client: &HarnessClient,
        _user: Option<&HarnessUser>,
        resource: Option<&str>,
        _scope: Option<&Scope>,
        _context: &ResourcePolicyContext,
    ) -> Result<bool, ServiceError> {
        Ok(resource.is_none_or(|resource| self.0.iter().any(|allowed| allowed == resource)))
    }
}

/// One nonce for the whole seed, as the TypeScript harness issues.
struct FixedNonce(String);

#[async_trait]
impl DpopNonceOptions<App> for FixedNonce {
    async fn issue(&self) -> Result<String, ServiceError> {
        Ok(self.0.clone())
    }

    async fn check(&self, nonce: &str) -> Result<bool, ServiceError> {
        Ok(nonce == self.0)
    }
}

/// Signs in whoever the `login` block names.
struct SignIn {
    login: SharedLogin,
    clock: HarnessClock,
    issuer: String,
}

#[async_trait]
impl AuthenticateUser<App, Context> for SignIn {
    async fn authenticate(
        &self,
        request: &Request,
        context: &Context,
        authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Authentication<App>, ServiceError> {
        let login = lock(&self.login).clone();
        let user = match &login.user {
            Some(id) => context.memory().users.get(id).await?,
            None => None,
        };
        let Some(user) = user else {
            return Ok(Authentication::Respond(login_required(
                request,
                authentication.redirect_uri,
                &self.issuer,
            )?));
        };
        let mut authenticated = Authenticated::new(user);
        authenticated.authentication_context = Some(AuthenticationContext {
            auth_time: Some(
                login
                    .auth_time
                    .unwrap_or_else(|| udibo_oauth2::clock::epoch_seconds(&self.clock)),
            ),
            acr: login.acr,
            amr: login.amr,
        });
        authenticated.actor = login.actor.as_ref().map(|actor| actor_of(actor, 0));
        Ok(Authentication::Authenticated(authenticated))
    }
}

/// The seed's actor as given: a missing or non-string `sub` or `client_id`
/// becomes empty, so the server refuses it as malformed.
fn actor_of(value: &Value, depth: usize) -> ActorClaim {
    let text = |name: &str| {
        value
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };
    ActorClaim {
        sub: text("sub"),
        client_id: text("client_id"),
        act: value
            .get("act")
            .filter(|_| depth < 16)
            .map(|inner| Box::new(actor_of(inner, depth + 1))),
    }
}

/// The `login_required` redirect the TypeScript harness sends when nobody is
/// signed in.
fn login_required(
    request: &Request,
    redirect_uri: &str,
    issuer: &str,
) -> Result<Response, OAuth2Error> {
    let server_error = |_| OAuth2Error::new(ErrorCode::Server, "could not build the redirect");
    let mut location = Url::parse(redirect_uri).map_err(server_error)?;
    let state = request.uri().query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(name, _)| name == "state")
            .map(|(_, value)| value.into_owned())
    });
    let kept: Vec<(String, String)> = location
        .query_pairs()
        .filter(|(name, _)| !matches!(name.as_ref(), "error" | "state" | "iss"))
        .map(|(name, value)| (name.into_owned(), value.into_owned()))
        .collect();
    location.set_query(None);
    {
        let mut query = location.query_pairs_mut();
        query.extend_pairs(kept);
        query.append_pair("error", "login_required");
        if let Some(state) = &state {
            query.append_pair("state", state);
        }
        query.append_pair("iss", issuer);
    }
    let mut response = Response::new(Bytes::new());
    *response.status_mut() = StatusCode::FOUND;
    let location = HeaderValue::from_str(location.as_str())
        .map_err(|_| OAuth2Error::new(ErrorCode::Server, "could not build the redirect"))?;
    response.headers_mut().insert(LOCATION, location);
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(response)
}

/// Approves what the `login` block says.
struct Approval(SharedLogin);

#[async_trait]
impl HandleConsent<App, Context> for Approval {
    async fn consent(
        &self,
        _request: &Request,
        _context: &Context,
        _scope: Option<&Scope>,
        _user: &HarnessUser,
        _authentication: &AuthorizeAuthentication<'_, App>,
    ) -> Result<Consent, ServiceError> {
        let approve = lock(&self.0).approve.clone();
        Ok(match approve {
            Approve::Requested => Consent::Approved { scope: None },
            Approve::Deny => Consent::Denied,
            Approve::Scopes(scopes) => Consent::Approved {
                scope: Some(parse_scope(&scopes)?),
            },
        })
    }
}

/// Signs the user out at `/end_session`.
struct SignOut(SharedLogin);

#[async_trait]
impl EndSession<App> for SignOut {
    async fn end_session(
        &self,
        _request: &EndSessionRequest<'_, App>,
    ) -> Result<EndSessionResult, ServiceError> {
        lock(&self.0).user = None;
        Ok(EndSessionResult::default())
    }
}

/// `GET /__resource`: the verified token's subject, client and scope.
async fn resource(Protected(authenticated): Protected<App>) -> axum::response::Response {
    let body = json!({
        "sub": authenticated.user().map(|user| user.id().into_owned()),
        "client_id": authenticated.client().id(),
        "scope": authenticated.scope().map(ToString::to_string),
    });
    let mut response = Response::new(Bytes::from(body.to_string()));
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    response.map(Body::from)
}

/// Builds the authorization server, its stores and its routes from `seed`.
/// `origin` is the harness's own URL, the default issuer.
///
/// # Errors
///
/// Why the seed cannot be built.
pub(crate) fn build(seed: Seed, origin: &str) -> Result<Built, String> {
    check_supported(&seed)?;
    let issuer = seed.issuer.clone().unwrap_or_else(|| origin.to_owned());
    let clock =
        HarnessClock::at(seed.clock.unwrap_or(DEFAULT_CLOCK_SECONDS)).map_err(str::to_owned)?;
    let shared_clock: Arc<dyn Clock> = Arc::new(clock.clone());
    let fail = |error: OAuth2Error| error.to_string();

    let mut memory = MemoryContext::<App>::with_clock(Some(&issuer), shared_clock.clone());
    memory.verification_uri = Some(format!("{issuer}/device"));
    if let Some(lifetime) = seconds(&seed, "device_code_lifetime")? {
        memory.devices = Arc::new(
            MemoryDeviceAuthorizationService::new(memory.clients.clone(), memory.users.clone())
                .with_clock(shared_clock.clone())
                .with_lifetime(lifetime),
        );
        memory.tokens = Arc::new(
            MemoryTokenStore::new(memory.clients.clone(), memory.users.clone())
                .with_authorization_code_service(memory.codes.clone())
                .with_device_authorization_service(memory.devices.clone())
                .with_clock(shared_clock.clone()),
        );
    }
    let mut policy = DefaultTokenPolicy::new().with_clock(shared_clock.clone());
    if let Some(lifetime) = seconds(&seed, "access_token_lifetime")? {
        policy = policy.with_access_token_lifetime(lifetime);
    }
    if let Some(lifetime) = seconds(&seed, "refresh_token_lifetime")? {
        policy = policy
            .with_refresh_token_lifetimes(lifetime, None)
            .map_err(fail)?;
    }
    memory.policy = Arc::new(policy);

    let keys = seed
        .signing_keys
        .iter()
        .map(SigningKey::from_jwk)
        .collect::<Result<Vec<_>, _>>()
        .map_err(fail)?;
    let signing_keys: Option<Arc<dyn SigningKeyProvider>> = if keys.is_empty() {
        None
    } else {
        Some(Arc::new(StaticSigningKeyProvider::new(keys).map_err(fail)?))
    };
    if let Some(keys) = &signing_keys {
        memory.generator = Arc::new(
            JwtTokenGenerator::new(keys.clone(), issuer.clone())
                .with_clock(clock.clone())
                .with_user_claims(HarnessClaims {
                    with_amr: false,
                    fault: None,
                }),
        );
    }

    for user in &seed.users {
        memory
            .users
            .add(
                HarnessUser {
                    id: user.id.clone(),
                    username: user.username.clone(),
                    claims: user.claims.clone(),
                },
                &user.password,
            )
            .map_err(fail)?;
    }
    for client in &seed.clients {
        memory
            .clients
            .add(
                harness_client(client)?,
                client.secret.as_deref(),
                client.owner_user_id.as_deref(),
            )
            .map_err(fail)?;
    }

    let devices = memory.devices.clone();
    let users = memory.users.clone();
    let faults = Faults::parse(&seed.options)?;
    let resolver = StaticResolver::new(HarnessContext::new(memory, &faults));
    let login: SharedLogin = Arc::new(Mutex::new(seed.login.clone().unwrap_or_default()));
    let allowed = resources(&seed)?.map(AllowedResources);
    let grant_types: HashSet<&str> = seed
        .clients
        .iter()
        .flat_map(|client| client.grant_types.iter().map(String::as_str))
        .collect();
    let has = |grant: &str| grant_types.contains(grant);

    let dpop = if flag(&seed, "dpop")? {
        let mut options =
            DpopOptions::<App>::new(MemoryDpopReplayStore::new().with_clock(clock.clone()));
        if flag(&seed, "dpop_nonce")? {
            options = options.with_nonce(FixedNonce(random_token(16)));
        }
        Some(options)
    } else {
        None
    };

    let mut builder = AuthorizationServer::builder(resolver.clone())
        .clock(shared_clock.clone())
        .user_claims(HarnessClaims {
            with_amr: true,
            fault: faults.user_claims.clone(),
        })
        .end_session(SignOut(login.clone()));
    if let Some(scopes) = &seed.scopes {
        builder = builder.scopes_supported(scopes.clone());
    }
    if let Some(keys) = &signing_keys {
        builder = builder.signing_keys(keys.clone());
    }
    if let Some(dpop) = &dpop {
        builder = builder.dpop(dpop.clone());
    }
    if let Some(fault) = faults.can_introspect.clone() {
        builder = builder.can_introspect(FailingCanIntrospect(fault));
    }
    if let Some(fault) = faults.introspection_claims.clone() {
        builder = builder.introspection_claims(FailingIntrospectionClaims(fault));
    }
    if has("authorization_code") {
        let mut grant = AuthorizationCodeGrant::new()
            .with_refresh_token(has("refresh_token"))
            .with_require_pkce(seed.options.get("require_pkce") != Some(&Value::Bool(false)))
            .with_clock(shared_clock.clone());
        if let Some(allowed) = &allowed {
            grant = grant.with_resource_indicators(allowed.clone());
        }
        builder = builder.authorization_code(grant);
    }
    if has("refresh_token") {
        let mut grant = RefreshTokenGrant::new().with_clock(shared_clock.clone());
        if allowed.is_some() {
            grant = grant.with_resource_indicators();
        }
        if let Some(grace) = seconds(&seed, "refresh_replay_grace")? {
            grant = grant.with_replay_grace(grace);
        }
        builder = builder.refresh_token(grant);
    }
    if has("client_credentials") {
        let mut grant = ClientCredentialsGrant::new();
        if let Some(allowed) = &allowed {
            grant = grant.with_resource_indicators(allowed.clone());
        }
        builder = builder.client_credentials(grant);
    }
    if has(GrantType::DeviceCode.as_str()) {
        builder = builder.device_code(
            DeviceAuthorizationGrant::new()
                .with_refresh_token(has("refresh_token"))
                .with_clock(shared_clock.clone()),
        );
    }
    if has("password") {
        builder = builder.password(
            PasswordGrant::new()
                .with_refresh_token(has("refresh_token"))
                .with_clock(shared_clock.clone()),
        );
    }
    if has(GrantType::TokenExchange.as_str()) {
        let mut grant = TokenExchangeGrant::new()
            .with_issuer(issuer.clone())
            .with_clock(shared_clock.clone());
        if let Some(allowed) = &allowed {
            grant = grant.with_resource_indicators(allowed.clone());
        }
        if let Some(keys) = &signing_keys {
            grant = grant.with_signing_keys(keys.clone());
        }
        builder = builder.token_exchange(grant);
    }
    let server = Arc::new(builder.build().map_err(fail)?);

    let mut routes = AuthorizationRoutes::new(server).with_authorize(
        SignIn {
            login: login.clone(),
            clock: clock.clone(),
            issuer: issuer.clone(),
        },
        Some(Arc::new(Approval(login.clone()))),
    );
    routes = routes.with_device_authorization();

    let resource_origin = origin.to_owned();
    // The same resource built without DPoP, at its defaults.
    let bearer_only = Arc::new(
        ResourceServer::<App, HarnessResolver>::new(resolver.clone())
            .with_clock(shared_clock.clone()),
    );
    let mut resource_server = ResourceServer::<App, HarnessResolver>::new(resolver)
        .with_clock(shared_clock)
        .with_dpop_url(move |parts, _| {
            Url::parse(&format!("{resource_origin}{}", parts.uri.path())).ok()
        });
    if let Some(dpop) = dpop {
        resource_server = resource_server.with_dpop(dpop);
    }
    let resource_server = Arc::new(resource_server);
    let router = routes
        .router()
        .route(
            "/__resource",
            get(resource).layer(Protect::new(resource_server)),
        )
        .route(
            "/__resource/bearer-only",
            get(resource).layer(Protect::new(bearer_only)),
        );
    Ok(Built {
        router,
        clock,
        login,
        devices,
        users,
    })
}
