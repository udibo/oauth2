//! The token exchange grant (RFC 8693): delegation, attenuation, targets,
//! signed subject tokens, audit and storage read-back, through the grant
//! over the in-memory stores, and its token endpoint response.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::StatusCode;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use serde_json::{Map, Value, json};
use udibo_oauth2::authorization::grants::{
    ACCESS_TOKEN_TYPE, OnTokenExchange, TokenExchangeContext, TokenExchangeEvent,
    TokenExchangeGrant, TokenExchangeOutcome, TokenExchangePolicy,
};
use udibo_oauth2::authorization::signing_keys::{
    JwtTokenGenerator, SigningKey, StaticSigningKeyProvider, UserClaims,
};
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, ClientAuthMethod, Endpoints, Form, Grant,
    ServerContext, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::crypto::sha256_hash;
use udibo_oauth2::dpop::{DpopOptions, MemoryDpopReplayStore};
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::GrantType;
use udibo_oauth2::models::{
    ActorClaim, AuthenticationContext, Client, RefreshToken, SigningAlgorithm, Token,
    TokenConfirmation, User,
};
use udibo_oauth2::resource::ResourceServer;
use udibo_oauth2::scope::Scope;
use udibo_oauth2::services::{
    AccessTokenRequest, ClientService, DefaultTokenPolicy, ResourceContext, ResourcePolicy,
    ResourcePolicyContext, ScopeDecision, StaticResolver, TokenGenerator, TokenPolicy, TokenReader,
    TokenStore, TokenTypeHint, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request};
use udibo_oauth2_testing::{MemoryContext, MemoryTokenStore};

#[path = "common/proof_key.rs"]
mod proof_key;
use proof_key::ProofKey;

const ISSUER: &str = "https://auth.example.com";
const API: &str = "https://api.example.com/";
const TOKEN_EXCHANGE_GRANT_TYPE: &str = "urn:ietf:params:oauth:grant-type:token-exchange";

#[derive(Clone, Debug, PartialEq)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }

    fn grants(&self) -> &[GrantType] {
        static GRANTS: std::sync::OnceLock<Vec<GrantType>> = std::sync::OnceLock::new();
        GRANTS.get_or_init(|| vec![GrantType::TokenExchange])
    }
}

fn client(id: &str) -> TestClient {
    TestClient(id.to_owned())
}

#[derive(Clone, Debug, PartialEq)]
struct TestUser {
    id: &'static str,
    username: &'static str,
}

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(self.id)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(self.username))
    }
}

const ADA: TestUser = TestUser {
    id: "user-1",
    username: "ada",
};
const GRACE: TestUser = TestUser {
    id: "support-1",
    username: "grace",
};

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
}

fn scope(text: &str) -> Scope {
    text.parse().unwrap()
}

fn actor(id: &str) -> ActorClaim {
    ActorClaim {
        sub: id.to_owned(),
        client_id: id.to_owned(),
        act: None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Field {
    Actor,
    ExchangedFrom,
    Resource,
}

fn drop_field(token: &mut Token<App>, field: Field) {
    match field {
        Field::Actor => token.actor = None,
        Field::ExchangedFrom => token.exchanged_from = None,
        Field::Resource => token.resource = None,
    }
}

/// The in-memory token store with claims attached to chosen tokens, and
/// faults on tokens issued by exchange.
#[derive(Default)]
struct Faults {
    drop_on_save: Option<Field>,
    drop_on_read: Option<Field>,
    hide_exchanged_after: Option<usize>,
    fail_revoke: bool,
    nameless_user_on: Option<String>,
}

struct Store {
    inner: Arc<MemoryTokenStore<App>>,
    claims: Mutex<HashMap<String, Map<String, Value>>>,
    faults: Mutex<Faults>,
    revoked: Mutex<Vec<String>>,
}

#[async_trait]
impl TokenReader<App> for Store {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, ServiceError> {
        let Some(mut token) = self.inner.get_token(access_token).await? else {
            return Ok(None);
        };
        let mut faults = self.faults.lock().unwrap();
        if faults.nameless_user_on.as_deref() == Some(access_token) {
            token.user = Some(TestUser {
                id: "",
                username: "nameless",
            });
        }
        if token.exchanged_from.is_some() {
            match &mut faults.hide_exchanged_after {
                Some(0) => return Ok(None),
                Some(reads) => *reads -= 1,
                None => {}
            }
            if let Some(field) = faults.drop_on_read {
                drop_field(&mut token, field);
            }
        }
        if let Some(claims) = self.claims.lock().unwrap().get(access_token) {
            token.claims = Some(claims.clone());
        }
        Ok(Some(token))
    }
}

#[async_trait]
impl TokenStore<App> for Store {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.get_refresh_token(refresh_token).await
    }

    async fn save(&self, token: Token<App>) -> Result<Token<App>, ServiceError> {
        let exchanged = token.exchanged_from.is_some();
        let mut saved = self.inner.save(token).await?;
        if let (true, Some(field)) = (exchanged, self.faults.lock().unwrap().drop_on_save) {
            drop_field(&mut saved, field);
        }
        Ok(saved)
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<App>,
    ) -> Result<RefreshToken<App>, ServiceError> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, ServiceError> {
        self.revoked.lock().unwrap().push(value.to_owned());
        if self.faults.lock().unwrap().fail_revoke {
            return Err(OAuth2Error::new(ErrorCode::Server, "store down").into());
        }
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, ServiceError> {
        self.inner.get_revoked_refresh_token(refresh_token).await
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_family(family_id).await
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, ServiceError> {
        self.inner.revoke_by_user(user_id).await
    }
}

struct TestContext {
    memory: Arc<MemoryContext<App>>,
    store: Arc<Store>,
}

impl ResourceContext<App> for TestContext {
    type TokenReader = Store;

    fn token_reader(&self) -> &Store {
        &self.store
    }
}

impl ServerContext<App> for TestContext {
    type TokenStore = Store;

    fn issuer(&self) -> Option<&str> {
        self.memory.issuer()
    }

    fn endpoints(&self) -> &Endpoints {
        self.memory.endpoints()
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        self.memory.client_service()
    }

    fn token_store(&self) -> &Store {
        &self.store
    }

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        self.memory.token_policy()
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        self.memory.token_generator()
    }
}

/// A token policy that grants a fixed scope whatever is asked.
struct Widen(&'static str);

#[async_trait]
impl TokenPolicy<App> for Widen {
    async fn accepted_scope(
        &self,
        _client: &TestClient,
        _user: Option<&TestUser>,
        _scope: Option<&Scope>,
    ) -> Result<ScopeDecision<Scope>, ServiceError> {
        Ok(ScopeDecision::Grant(scope(self.0)))
    }

    async fn access_token_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::access_token_expires_at(&DefaultTokenPolicy::new(), client, user, scope)
            .await
    }

    async fn refresh_token_expires_at(
        &self,
        client: &TestClient,
        user: &TestUser,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::refresh_token_expires_at(
            &DefaultTokenPolicy::new(),
            client,
            user,
            scope,
        )
        .await
    }

    async fn refresh_token_family_expires_at(
        &self,
        client: &TestClient,
        user: Option<&TestUser>,
        family_created_at: SystemTime,
        scope: Option<&Scope>,
    ) -> Result<Option<SystemTime>, ServiceError> {
        TokenPolicy::<App>::refresh_token_family_expires_at(
            &DefaultTokenPolicy::new(),
            client,
            user,
            family_created_at,
            scope,
        )
        .await
    }
}

/// Each resource the policy was asked about, with the grant type asking.
type Asked = Arc<Mutex<Vec<(Option<String>, String)>>>;

/// A resource policy answering `accept` and recording what it was asked.
#[derive(Clone)]
struct Resources {
    accept: fn(Option<&str>) -> bool,
    asked: Asked,
}

impl Resources {
    fn new(accept: fn(Option<&str>) -> bool) -> Self {
        Self {
            accept,
            asked: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl ResourcePolicy<App> for Resources {
    async fn accepted_resource(
        &self,
        _client: &TestClient,
        _user: Option<&TestUser>,
        resource: Option<&str>,
        _scope: Option<&Scope>,
        context: &ResourcePolicyContext,
    ) -> Result<bool, ServiceError> {
        self.asked
            .lock()
            .unwrap()
            .push((resource.map(str::to_owned), context.grant_type.to_string()));
        Ok((self.accept)(resource))
    }
}

/// A delegation policy with fixed answers, recording the actors it saw.
#[derive(Clone, Default)]
struct Hooks {
    refuse: bool,
    crash: bool,
    impersonate: bool,
    allow_public: bool,
    seen: Arc<Mutex<Vec<ActorClaim>>>,
}

#[async_trait]
impl TokenExchangePolicy<App> for Hooks {
    async fn may_act(&self, context: &TokenExchangeContext<'_, App>) -> Result<bool, ServiceError> {
        self.seen.lock().unwrap().push(context.actor.clone());
        if self.crash {
            return Err(std::io::Error::other("policy-internal-marker").into());
        }
        Ok(!self.refuse)
    }

    async fn impersonation(
        &self,
        _context: &TokenExchangeContext<'_, App>,
    ) -> Result<bool, ServiceError> {
        Ok(self.impersonate)
    }

    async fn allow_public_client(&self, _client: &TestClient) -> Result<bool, ServiceError> {
        Ok(self.allow_public)
    }
}

#[derive(Clone, Default)]
struct Audit {
    events: Arc<Mutex<Vec<TokenExchangeEvent<App>>>>,
    fail: bool,
}

#[async_trait]
impl OnTokenExchange<App> for Audit {
    async fn on_token_exchange(&self, event: &TokenExchangeEvent<App>) -> Result<(), ServiceError> {
        self.events.lock().unwrap().push(event.clone());
        if self.fail {
            return Err(std::io::Error::other("audit down").into());
        }
        Ok(())
    }
}

struct Fixture {
    grant: TokenExchangeGrant<App>,
    context: Arc<TestContext>,
}

fn setup_with(
    memory: impl FnOnce(&mut MemoryContext<App>),
    grant: impl FnOnce(TokenExchangeGrant<App>) -> TokenExchangeGrant<App>,
) -> Fixture {
    let mut context = MemoryContext::<App>::new(Some(ISSUER));
    for (id, secret) in [
        ("app", "app-secret"),
        ("agent", "agent-secret"),
        ("other", "other-secret"),
        ("second", "s"),
        ("third", "t"),
    ] {
        context.clients.add(client(id), Some(secret), None).unwrap();
    }
    context
        .clients
        .add(client("public-agent"), None, None)
        .unwrap();
    context.users.add(ADA, "password").unwrap();
    context.users.add(GRACE, "password").unwrap();
    memory(&mut context);
    let memory = Arc::new(context);
    let store = Arc::new(Store {
        inner: memory.tokens.clone(),
        claims: Mutex::new(HashMap::new()),
        faults: Mutex::new(Faults::default()),
        revoked: Mutex::new(Vec::new()),
    });
    Fixture {
        grant: grant(TokenExchangeGrant::new()),
        context: Arc::new(TestContext { memory, store }),
    }
}

fn setup(grant: impl FnOnce(TokenExchangeGrant<App>) -> TokenExchangeGrant<App>) -> Fixture {
    setup_with(|_| {}, grant)
}

fn hour_from_now() -> SystemTime {
    SystemTime::now() + Duration::from_secs(3600)
}

/// A live token issued to `client`, to adjust before [`Fixture::issue`].
fn token(client_id: &str) -> Token<App> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let value = format!("token-{}", NEXT.fetch_add(1, Ordering::Relaxed));
    let mut token = Token::new(value, client(client_id));
    token.access_token_expires_at = Some(hour_from_now());
    token
}

fn for_user(client_id: &str, user: TestUser) -> Token<App> {
    let mut token = token(client_id);
    token.user = Some(user);
    token
}

impl Fixture {
    fn issue(&self, token: Token<App>) -> String {
        let value = token.access_token.expose_secret().to_owned();
        block_on(self.context.store.inner.save(token)).unwrap();
        value
    }

    fn issue_with_claims(&self, token: Token<App>, claims: Value) -> String {
        let value = self.issue(token);
        let Value::Object(claims) = claims else {
            panic!("claims must be an object");
        };
        self.context
            .store
            .claims
            .lock()
            .unwrap()
            .insert(value.clone(), claims);
        value
    }

    fn exchange_pairs(
        &self,
        pairs: &[(&str, &str)],
        as_client: &str,
    ) -> Result<Token<App>, OAuth2Error> {
        self.exchange_bound(pairs, as_client, None)
    }

    fn exchange_bound(
        &self,
        pairs: &[(&str, &str)],
        as_client: &str,
        binding: Option<&TokenBinding>,
    ) -> Result<Token<App>, OAuth2Error> {
        let body = url::form_urlencoded::Serializer::new(String::new())
            .extend_pairs(pairs)
            .finish();
        let request: Request = http::Request::builder()
            .method("POST")
            .uri(format!("{ISSUER}/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Bytes::from(body.clone()))
            .unwrap();
        let form = Form::parse(body.as_bytes());
        let authenticated =
            AuthenticatedClient::new(client(as_client), ClientAuthMethod::ClientSecretBasic);
        block_on(Grant::<App, TestContext>::token(
            &self.grant,
            &TokenRequest::new(&request, &form),
            &self.context,
            &authenticated,
            binding,
        ))
        .map(|issued| {
            assert!(issued.refresh_token().is_none());
            issued.into_token()
        })
    }

    fn exchange_as(
        &self,
        fields: &[(&str, &str)],
        as_client: &str,
    ) -> Result<Token<App>, OAuth2Error> {
        let mut pairs = vec![("grant_type", TOKEN_EXCHANGE_GRANT_TYPE)];
        if !fields.iter().any(|(name, _)| *name == "subject_token_type") {
            pairs.push(("subject_token_type", ACCESS_TOKEN_TYPE));
        }
        pairs.extend_from_slice(fields);
        self.exchange_pairs(&pairs, as_client)
    }

    fn exchange(&self, fields: &[(&str, &str)]) -> Result<Token<App>, OAuth2Error> {
        self.exchange_as(fields, "agent")
    }

    fn stored(&self, access_token: &str) -> Option<Token<App>> {
        block_on(self.context.store.inner.get_token(access_token)).unwrap()
    }

    fn faults(&self) -> std::sync::MutexGuard<'_, Faults> {
        self.context.store.faults.lock().unwrap()
    }
}

fn value(token: &Token<App>) -> &str {
    token.access_token.expose_secret()
}

#[track_caller]
fn refused(outcome: Result<Token<App>, OAuth2Error>, code: ErrorCode, description: Option<&str>) {
    let error = outcome.unwrap_err();
    assert_eq!(error.code(), code, "{error:?}");
    if let Some(description) = description {
        assert_eq!(error.description(), Some(description));
    }
}

#[test]
fn handles_the_rfc_8693_grant_type_and_never_issues_a_refresh_token_or_id_token() {
    let fixture = setup(|grant| grant);
    let grant: &dyn Grant<App, TestContext> = &fixture.grant;
    assert_eq!(
        grant.grant_type(),
        "urn:ietf:params:oauth:grant-type:token-exchange"
    );
    assert!(!grant.issues_id_token());
    assert_eq!(
        grant.issued_token_type(),
        Some("urn:ietf:params:oauth:token-type:access_token")
    );
    assert_eq!(fixture.grant.max_actor_depth(), 4);
}

#[test]
fn refuses_a_max_actor_depth_outside_1_to_8() {
    for depth in [0, 9] {
        let error = TokenExchangeGrant::<App>::new()
            .with_max_actor_depth(depth)
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server, "{depth}");
    }
    for depth in [1, 8] {
        assert_eq!(
            TokenExchangeGrant::<App>::new()
                .with_max_actor_depth(depth)
                .unwrap()
                .max_actor_depth(),
            depth
        );
    }
}

mod delegation {
    use super::*;

    #[test]
    fn names_the_authenticated_client_as_the_actor_when_no_actor_token_is_sent() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("read write"));
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.client.id(), "agent");
        assert_eq!(token.user.as_ref().unwrap().id, "user-1");
        assert_eq!(token.actor, Some(actor("agent")));
        assert_eq!(token.scope.as_ref().unwrap().to_string(), "read write");
        assert_eq!(token.exchanged_from, Some(sha256_hash(&subject_token)));
        let stored = fixture.stored(value(&token)).unwrap();
        assert_eq!(stored.actor, Some(actor("agent")));
    }

    #[test]
    fn names_the_actor_tokens_subject_when_it_was_issued_to_the_authenticated_client() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let actor_token = fixture.issue(for_user("agent", GRACE));

        let token = fixture
            .exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ])
            .unwrap();

        assert_eq!(
            token.actor,
            Some(ActorClaim {
                sub: "support-1".to_owned(),
                client_id: "agent".to_owned(),
                act: None,
            })
        );
    }

    #[test]
    fn refuses_an_actor_token_that_was_itself_issued_by_token_exchange() {
        let fixture = setup(|grant| grant);
        let victim = fixture.issue_with_claims(
            for_user("app", ADA),
            json!({ "may_act": { "sub": "support-1" } }),
        );
        let seen = fixture.issue(for_user("app", GRACE));
        let laundered = fixture.exchange(&[("subject_token", &seen)]).unwrap();

        refused(
            fixture.exchange(&[
                ("subject_token", &victim),
                ("actor_token", value(&laundered)),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn refuses_an_actor_token_that_carries_an_act_claim() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let mut actor_token = for_user("agent", GRACE);
        actor_token.actor = Some(actor("someone"));
        let actor_token = fixture.issue(actor_token);

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn refuses_an_impersonated_exchange_result_as_an_actor_token() {
        let fixture = setup(|grant| {
            grant.with_policy(Hooks {
                impersonate: true,
                ..Hooks::default()
            })
        });
        let subject_token = fixture.issue(for_user("app", ADA));
        let other_subject = fixture.issue(for_user("app", GRACE));
        let impersonated = fixture
            .exchange(&[("subject_token", &other_subject)])
            .unwrap();

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", value(&impersonated)),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]),
            ErrorCode::InvalidRequest,
            None,
        );
    }

    #[test]
    fn refuses_a_subject_token_with_no_user() {
        let fixture = setup(|grant| grant);
        let mut machine = token("other");
        machine.scope = Some(scope("admin"));
        let machine = fixture.issue(machine);

        refused(
            fixture.exchange(&[("subject_token", &machine)]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn names_a_machine_actor_token_by_its_client_id() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let actor_token = fixture.issue(token("agent"));

        let token = fixture
            .exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ])
            .unwrap();

        assert_eq!(token.actor, Some(actor("agent")));
    }

    #[test]
    fn refuses_an_actor_whose_user_has_no_id_to_name() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let actor_token = fixture.issue(for_user("agent", GRACE));
        fixture.faults().nameless_user_on = Some(actor_token.clone());

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]),
            ErrorCode::Server,
            None,
        );
    }

    #[test]
    fn refuses_an_actor_token_issued_to_another_client() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let actor_token = fixture.issue(for_user("other", GRACE));

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn nests_an_existing_act_chain_with_the_most_recent_actor_outermost() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));

        let first = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();
        let middle = fixture
            .exchange_as(&[("subject_token", value(&first))], "second")
            .unwrap();
        let last = fixture
            .exchange_as(&[("subject_token", value(&middle))], "third")
            .unwrap();

        assert_eq!(last.user.unwrap().id, "user-1");
        let mut expected = actor("third");
        let mut second = actor("second");
        second.act = Some(Box::new(actor("agent")));
        expected.act = Some(Box::new(second));
        assert_eq!(last.actor, Some(expected));
    }

    #[test]
    fn refuses_an_exchange_that_would_exceed_max_actor_depth() {
        let fixture = setup(|grant| grant.with_max_actor_depth(2).unwrap());
        let mut subject = for_user("app", ADA);
        let mut chain = actor("b");
        chain.act = Some(Box::new(actor("a")));
        subject.actor = Some(chain);
        let subject_token = fixture.issue(subject);

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn refuses_an_actor_that_the_subject_tokens_may_act_does_not_name() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue_with_claims(
            for_user("app", ADA),
            json!({ "may_act": { "sub": "someone-else" } }),
        );

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn accepts_an_actor_that_matches_may_act_including_its_issuer() {
        let fixture = setup(|grant| grant.with_issuer("https://issuer.example"));
        let subject_token = fixture.issue_with_claims(
            for_user("app", ADA),
            json!({ "may_act": {
                "sub": "agent",
                "client_id": "agent",
                "iss": "https://issuer.example",
            } }),
        );

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.actor.unwrap().sub, "agent");
    }

    #[test]
    fn refuses_a_may_act_issuer_when_the_grant_has_no_issuer_to_compare() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue_with_claims(
            for_user("app", ADA),
            json!({ "may_act": { "sub": "agent", "iss": "https://issuer.example" } }),
        );

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidRequest,
            None,
        );
    }

    #[test]
    fn refuses_a_non_object_may_act_or_one_with_an_unknown_member() {
        for may_act in [json!("agent"), json!({ "sub": "agent", "aud": "x" })] {
            let fixture = setup(|grant| grant);
            let subject_token =
                fixture.issue_with_claims(for_user("app", ADA), json!({ "may_act": may_act }));

            refused(
                fixture.exchange(&[("subject_token", &subject_token)]),
                ErrorCode::InvalidRequest,
                Some("invalid token exchange"),
            );
        }
    }

    #[test]
    fn refuses_when_the_policys_may_act_refuses() {
        let hooks = Hooks {
            refuse: true,
            ..Hooks::default()
        };
        let fixture = setup(|grant| grant.with_policy(hooks.clone()));
        let subject_token = fixture.issue(for_user("app", ADA));

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
        assert_eq!(*hooks.seen.lock().unwrap(), [actor("agent")]);
    }

    #[test]
    fn answers_a_failing_may_act_as_a_hidden_server_error_and_issues_nothing() {
        let hooks = Hooks {
            crash: true,
            ..Hooks::default()
        };
        let fixture = setup(|grant| grant.with_policy(hooks.clone()));
        let subject_token = fixture.issue(for_user("app", ADA));
        let error = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Server);
        assert!(
            !error
                .exposed_description()
                .contains("policy-internal-marker")
        );
        assert!(
            !error
                .description()
                .unwrap_or_default()
                .contains("policy-internal-marker")
        );
    }

    #[test]
    fn issues_a_token_without_a_new_act_only_when_the_policy_allows_impersonation() {
        let fixture = setup(|grant| {
            grant.with_policy(Hooks {
                impersonate: true,
                ..Hooks::default()
            })
        });
        let subject_token = fixture.issue(for_user("app", ADA));

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.actor, None);
        assert_eq!(token.user.unwrap().id, "user-1");
    }

    #[test]
    fn delegates_when_the_policy_refuses_impersonation() {
        let fixture = setup(|grant| grant.with_policy(Hooks::default()));
        let subject_token = fixture.issue(for_user("app", ADA));

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.actor, Some(actor("agent")));
    }

    #[test]
    fn keeps_an_earlier_act_chain_when_impersonating_a_delegated_token() {
        let fixture = setup(|grant| {
            grant.with_policy(Hooks {
                impersonate: true,
                ..Hooks::default()
            })
        });
        let mut subject = for_user("app", ADA);
        subject.actor = Some(actor("a"));
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.actor, Some(actor("a")));
    }
}

mod token_types {
    use super::*;

    #[test]
    fn refuses_subject_token_types_other_than_access_token() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        for kind in [
            "urn:ietf:params:oauth:token-type:refresh_token",
            "urn:ietf:params:oauth:token-type:id_token",
            "urn:ietf:params:oauth:token-type:jwt",
            "urn:ietf:params:oauth:token-type:saml2",
        ] {
            refused(
                fixture.exchange(&[
                    ("subject_token", &subject_token),
                    ("subject_token_type", kind),
                ]),
                ErrorCode::InvalidRequest,
                Some("unsupported subject_token_type"),
            );
        }
    }

    #[test]
    fn refuses_an_unsupported_actor_token_type_or_requested_token_type() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &subject_token),
                (
                    "actor_token_type",
                    "urn:ietf:params:oauth:token-type:id_token",
                ),
            ]),
            ErrorCode::InvalidRequest,
            Some("unsupported actor_token_type"),
        );
        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                (
                    "requested_token_type",
                    "urn:ietf:params:oauth:token-type:jwt",
                ),
            ]),
            ErrorCode::InvalidRequest,
            Some("unsupported requested_token_type"),
        );
    }

    #[test]
    fn requires_subject_token_and_actor_token_with_its_type() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));

        refused(
            fixture.exchange(&[]),
            ErrorCode::InvalidRequest,
            Some("subject_token and subject_token_type are required"),
        );
        for fields in [
            [
                ("subject_token", subject_token.as_str()),
                ("actor_token", subject_token.as_str()),
            ],
            [
                ("subject_token", subject_token.as_str()),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ],
        ] {
            refused(
                fixture.exchange(&fields),
                ErrorCode::InvalidRequest,
                Some("actor_token and actor_token_type must be sent together"),
            );
        }
    }

    #[test]
    fn refuses_an_empty_subject_token() {
        let fixture = setup(|grant| grant);

        refused(
            fixture.exchange(&[("subject_token", "")]),
            ErrorCode::InvalidRequest,
            Some("invalid subject_token"),
        );
    }

    #[test]
    fn refuses_an_unknown_expired_or_revoked_subject_token() {
        let fixture = setup(|grant| grant);
        let mut expired = for_user("app", ADA);
        expired.access_token_expires_at = Some(SystemTime::now() - Duration::from_secs(1));
        let expired = fixture.issue(expired);
        let revoked = fixture.issue(for_user("app", ADA));
        block_on(
            fixture
                .context
                .store
                .inner
                .revoke(&revoked, TokenTypeHint::AccessToken),
        )
        .unwrap();

        for subject_token in ["unknown", &expired, &revoked] {
            refused(
                fixture.exchange(&[("subject_token", subject_token)]),
                ErrorCode::InvalidRequest,
                Some("invalid token exchange"),
            );
        }
    }

    #[test]
    fn refuses_an_expired_actor_token() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let mut actor_token = for_user("agent", GRACE);
        actor_token.access_token_expires_at = Some(SystemTime::now() - Duration::from_secs(1));
        let actor_token = fixture.issue(actor_token);

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }
}

mod attenuation {
    use super::*;

    #[test]
    fn issues_a_requested_scope_the_subject_holds() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("read write"));
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange(&[("subject_token", &subject_token), ("scope", "read")])
            .unwrap();

        assert_eq!(token.scope.unwrap().to_string(), "read");
    }

    #[test]
    fn refuses_a_scope_the_subject_does_not_hold_rather_than_dropping_it() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("read"));
        let subject_token = fixture.issue(subject);

        refused(
            fixture.exchange(&[("subject_token", &subject_token), ("scope", "read admin")]),
            ErrorCode::InvalidScope,
            Some("invalid scope"),
        );
    }

    #[test]
    fn refuses_a_scope_the_actor_token_does_not_hold() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("read write"));
        let subject_token = fixture.issue(subject);
        let mut actor_token = token("agent");
        actor_token.scope = Some(scope("read"));
        let actor_token = fixture.issue(actor_token);

        refused(
            fixture.exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
                ("scope", "write"),
            ]),
            ErrorCode::InvalidScope,
            None,
        );
    }

    #[test]
    fn refuses_a_token_policy_that_widens_the_scope() {
        let fixture = setup_with(
            |memory| memory.policy = Arc::new(Widen("read admin")),
            |grant| grant,
        );
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("read"));
        let subject_token = fixture.issue(subject);

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidScope,
            None,
        );
    }

    #[test]
    fn keeps_the_issued_scope_within_the_subjects_across_generated_requests() {
        let universe = ["a", "b", "c", "d", "e"];
        let mut seed: u64 = 7;
        let mut next = move || {
            seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
            seed
        };
        let mut pick = move || {
            universe
                .iter()
                .filter(|_| next() % 2 == 0)
                .copied()
                .collect::<Vec<_>>()
        };
        let fixture = setup(|grant| grant);

        for _ in 0..60 {
            let held = pick();
            let requested = pick();
            let mut subject = for_user("app", ADA);
            subject.scope = (!held.is_empty()).then(|| scope(&held.join(" ")));
            let subject_token = fixture.issue(subject);
            let requested_text = requested.join(" ");
            let mut fields = vec![("subject_token", subject_token.as_str())];
            if !requested.is_empty() {
                fields.push(("scope", &requested_text));
            }
            match fixture.exchange(&fields) {
                Ok(token) => {
                    for value in token.scope.iter().flat_map(|scope| scope.tokens()) {
                        assert!(held.contains(&value), "{value} not in {held:?}");
                    }
                }
                Err(error) => {
                    assert_eq!(error.code(), ErrorCode::InvalidScope);
                    assert!(requested.iter().any(|value| !held.contains(value)));
                }
            }
        }
    }

    #[test]
    fn expires_no_later_than_the_subject_or_actor_token() {
        let fixture = setup(|grant| grant);
        let subject_expiry = SystemTime::now() + Duration::from_secs(60);
        let actor_expiry = SystemTime::now() + Duration::from_secs(30);
        let mut subject = for_user("app", ADA);
        subject.access_token_expires_at = Some(subject_expiry);
        let subject_token = fixture.issue(subject);
        let mut actor_token = token("agent");
        actor_token.access_token_expires_at = Some(actor_expiry);
        let actor_token = fixture.issue(actor_token);

        let unbound = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();
        let with_actor = fixture
            .exchange(&[
                ("subject_token", &subject_token),
                ("actor_token", &actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ])
            .unwrap();

        assert_eq!(unbound.access_token_expires_at, Some(subject_expiry));
        assert_eq!(with_actor.access_token_expires_at, Some(actor_expiry));
    }

    #[test]
    fn revokes_exchanged_tokens_recursively_when_the_subject_is_revoked() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let child = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();
        let grandchild = fixture
            .exchange(&[("subject_token", value(&child))])
            .unwrap();

        block_on(
            fixture
                .context
                .store
                .inner
                .revoke(&subject_token, TokenTypeHint::AccessToken),
        )
        .unwrap();

        assert!(fixture.stored(value(&child)).is_none());
        assert!(fixture.stored(value(&grandchild)).is_none());
    }
}

mod target {
    use super::*;

    #[test]
    fn refuses_a_resource_or_audience_when_the_grant_has_no_resource_policy() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));

        for name in ["resource", "audience"] {
            refused(
                fixture.exchange(&[("subject_token", &subject_token), (name, API)]),
                ErrorCode::InvalidTarget,
                Some("invalid resource"),
            );
        }
    }

    #[test]
    fn binds_an_accepted_resource_or_audience_and_tells_the_policy_which_grant_asks() {
        let resources = Resources::new(|resource| resource == Some(API));
        let fixture = setup(|grant| grant.with_resource_indicators(resources.clone()));
        let subject_token = fixture.issue(for_user("app", ADA));

        let by_resource = fixture
            .exchange(&[("subject_token", &subject_token), ("resource", API)])
            .unwrap();
        let by_audience = fixture
            .exchange(&[("subject_token", &subject_token), ("audience", API)])
            .unwrap();

        assert_eq!(by_resource.resource.as_deref(), Some(API));
        assert_eq!(by_audience.resource.as_deref(), Some(API));
        assert_eq!(
            resources.asked.lock().unwrap()[0],
            (Some(API.to_owned()), TOKEN_EXCHANGE_GRANT_TYPE.to_owned())
        );
    }

    #[test]
    fn refuses_a_resource_the_policy_does_not_accept() {
        let fixture = setup(|grant| grant.with_resource_indicators(Resources::new(|_| false)));
        let subject_token = fixture.issue(for_user("app", ADA));

        for fields in [
            vec![("subject_token", subject_token.as_str()), ("resource", API)],
            vec![("subject_token", subject_token.as_str())],
        ] {
            refused(
                fixture.exchange(&fields),
                ErrorCode::InvalidTarget,
                Some("invalid resource"),
            );
        }
    }

    #[test]
    fn refuses_disagreeing_repeated_or_malformed_targets() {
        let fixture = setup(|grant| grant.with_resource_indicators(Resources::new(|_| true)));
        let subject_token = fixture.issue(for_user("app", ADA));
        let base = [
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token.as_str()),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ];

        for (extra, description) in [
            (
                vec![("resource", API), ("audience", "https://other.example/")],
                "resource and audience disagree",
            ),
            (
                vec![("audience", API), ("audience", API)],
                "invalid resource",
            ),
            (vec![("audience", "not a uri")], "invalid resource"),
            (
                vec![("resource", "https://api.example.com/#fragment")],
                "invalid resource",
            ),
        ] {
            let pairs: Vec<_> = base.iter().copied().chain(extra).collect();
            refused(
                fixture.exchange_pairs(&pairs, "agent"),
                ErrorCode::InvalidTarget,
                Some(description),
            );
        }
    }

    #[test]
    fn keeps_the_subjects_resource_binding_through_a_resource_policy_when_none_is_requested() {
        let resources = Resources::new(|_| true);
        let fixture = setup(|grant| grant.with_resource_indicators(resources.clone()));
        let mut subject = for_user("app", ADA);
        subject.resource = Some(API.to_owned());
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(
            *resources.asked.lock().unwrap(),
            [(Some(API.to_owned()), TOKEN_EXCHANGE_GRANT_TYPE.to_owned())]
        );
        assert_eq!(token.resource.as_deref(), Some(API));
    }

    #[test]
    fn inherits_the_subjects_resource_when_none_is_requested() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.resource = Some(API.to_owned());
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.resource.as_deref(), Some(API));
    }
}

mod signed_subject_tokens {
    use super::*;

    struct MayAct;

    #[async_trait]
    impl UserClaims<App> for MayAct {
        async fn user_claims(
            &self,
            _user: &TestUser,
            _scope: Option<&Scope>,
            _client: &TestClient,
            _authentication_context: Option<&AuthenticationContext>,
        ) -> Result<Map<String, Value>, ServiceError> {
            let Value::Object(claims) = json!({ "may_act": { "sub": "someone-else" } }) else {
                unreachable!();
            };
            Ok(claims)
        }
    }

    fn provider() -> Arc<StaticSigningKeyProvider> {
        Arc::new(
            StaticSigningKeyProvider::new([SigningKey::generate(SigningAlgorithm::Es256).unwrap()])
                .unwrap(),
        )
    }

    /// A fixture whose access tokens are signed JWTs carrying a `may_act`
    /// the store does not return, and a subject token minted by them.
    fn signed(
        grant: impl FnOnce(
            TokenExchangeGrant<App>,
            Arc<StaticSigningKeyProvider>,
        ) -> TokenExchangeGrant<App>,
    ) -> (Fixture, String) {
        let keys = provider();
        let generator = Arc::new(
            JwtTokenGenerator::<App>::new(keys.clone(), "https://issuer.example")
                .with_user_claims(MayAct),
        );
        let fixture = setup_with(
            |memory| memory.generator = generator.clone(),
            |exchange| grant(exchange, keys),
        );
        let app = client("app");
        let mut request = AccessTokenRequest::new(&app);
        request.user = Some(&ADA);
        request.expires_at = Some(hour_from_now());
        let jwt = block_on(generator.generate_access_token(&request)).unwrap();
        let mut subject = Token::new(jwt.clone(), app.clone());
        subject.user = Some(ADA);
        subject.access_token_expires_at = Some(hour_from_now());
        let subject_token = fixture.issue(subject);
        (fixture, subject_token)
    }

    #[test]
    fn checks_signed_subject_expiry_with_or_without_stored_claims() {
        assert!(
            TokenExchangeGrant::<App>::new()
                .with_allow_missing_subject_expiry_for_issuer("")
                .is_err()
        );
        let rows: Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../conformance/vectors/subject-expiry.json"
        )))
        .unwrap();
        for row in rows["cases"].as_array().unwrap() {
            if row["blank"] == true {
                assert_eq!(row["accepted"], false);
                assert!(
                    TokenExchangeGrant::<App>::new()
                        .with_allow_missing_subject_expiry_for_issuer(
                            row["allow"].as_str().unwrap()
                        )
                        .is_err()
                );
                continue;
            }
            for stored in [true, false] {
                let key = SigningKey::generate(SigningAlgorithm::Es256).unwrap();
                let jwt = key.sign_jwt(&row["claims"], &Map::new()).unwrap();
                let keys = Arc::new(StaticSigningKeyProvider::new([key]).unwrap());
                let fixture = setup(|grant| {
                    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000);
                    let clock = udibo_oauth2_testing::clock::ManualClock::new(now);
                    let grant = grant.with_signing_keys(keys).with_clock(Arc::new(clock));
                    if let Some(issuer) = row["allow"].as_str() {
                        grant
                            .with_allow_missing_subject_expiry_for_issuer(issuer)
                            .unwrap()
                    } else {
                        grant
                    }
                });
                let mut token = for_user("app", ADA);
                token.access_token = jwt.into();
                let subject = if stored {
                    fixture.issue_with_claims(token, json!({"exp": 4_102_444_800_u64}))
                } else {
                    fixture.issue(token)
                };
                let result = fixture.exchange(&[("subject_token", &subject)]);
                if row["accepted"] == true {
                    assert!(result.is_ok(), "{}", row["name"]);
                } else {
                    refused(result, ErrorCode::InvalidRequest, None);
                }
            }
        }
    }

    #[test]
    fn stored_claims_do_not_replace_signature_or_delegation_checks() {
        let (fixture, subject) = signed(|grant, keys| grant.with_signing_keys(keys));
        fixture
            .context
            .store
            .claims
            .lock()
            .unwrap()
            .insert(subject.clone(), Map::new());
        refused(
            fixture.exchange(&[("subject_token", &subject)]),
            ErrorCode::InvalidRequest,
            None,
        );

        let (fixture, subject) = signed(|grant, _| grant.with_signing_keys(provider()));
        fixture
            .context
            .store
            .claims
            .lock()
            .unwrap()
            .insert(subject.clone(), Map::new());
        refused(
            fixture.exchange(&[("subject_token", &subject)]),
            ErrorCode::InvalidRequest,
            None,
        );
    }

    #[test]
    fn enforces_may_act_from_a_signed_subject_token_the_store_returns_without_claims() {
        let (fixture, subject_token) = signed(|grant, keys| grant.with_signing_keys(keys));

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }

    #[test]
    fn refuses_a_signed_subject_token_when_no_signing_keys_are_set() {
        let (fixture, subject_token) = signed(|grant, _| grant);

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::Server,
            None,
        );
    }

    #[test]
    fn refuses_a_signed_subject_token_no_configured_key_verifies() {
        let (fixture, subject_token) = signed(|grant, _| grant.with_signing_keys(provider()));

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidRequest,
            Some("invalid token exchange"),
        );
    }
}

mod audit {
    use super::*;

    #[test]
    fn reports_issued_and_refused_exchanges_with_what_was_resolved() {
        let audit = Audit::default();
        let fixture = setup(|grant| grant.on_exchange(audit.clone()));
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("read"));
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();
        refused(
            fixture.exchange(&[("subject_token", &subject_token), ("scope", "admin")]),
            ErrorCode::InvalidScope,
            None,
        );

        let events = audit.events.lock().unwrap();
        let issued = &events[0];
        assert_eq!(issued.outcome, TokenExchangeOutcome::Issued);
        assert_eq!(issued.expires_at, token.access_token_expires_at);
        assert_eq!(issued.exchanged_from, Some(sha256_hash(&subject_token)));
        assert_eq!(issued.subject_client_id.as_deref(), Some("app"));
        assert_eq!(issued.actor, Some(actor("agent")));
        assert_eq!(issued.user.as_ref().unwrap().id, "user-1");
        assert_eq!(issued.scope.as_ref().unwrap().to_string(), "read");
        assert!(issued.error.is_none());
        let printed = format!("{events:?}");
        assert!(!printed.contains(&subject_token));
        assert!(!printed.contains(value(&token)));
        let refusal = &events[1];
        assert_eq!(refusal.outcome, TokenExchangeOutcome::Refused);
        assert_eq!(
            refusal.error.as_ref().unwrap().code(),
            ErrorCode::InvalidScope
        );
        assert_eq!(refusal.client.id(), "agent");
        assert_eq!(refusal.expires_at, None);
    }

    #[test]
    fn reports_an_impersonation_with_the_actor_the_token_carries() {
        let audit = Audit::default();
        let fixture = setup(|grant| {
            grant
                .with_policy(Hooks {
                    impersonate: true,
                    ..Hooks::default()
                })
                .on_exchange(audit.clone())
        });
        let subject_token = fixture.issue(for_user("app", ADA));

        fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        let events = audit.events.lock().unwrap();
        assert_eq!(events[0].outcome, TokenExchangeOutcome::Issued);
        assert_eq!(events[0].actor, None);
    }

    #[test]
    fn reports_a_refusal_before_the_subject_resolves_with_only_the_client() {
        let audit = Audit::default();
        let fixture = setup(|grant| grant.on_exchange(audit.clone()));

        refused(
            fixture.exchange(&[("subject_token", "unknown")]),
            ErrorCode::InvalidRequest,
            None,
        );

        let events = audit.events.lock().unwrap();
        assert_eq!(events[0].outcome, TokenExchangeOutcome::Refused);
        assert!(events[0].exchanged_from.is_none() && events[0].user.is_none());
    }

    #[test]
    fn a_failing_audit_hook_does_not_change_the_outcome() {
        let audit = Audit {
            fail: true,
            ..Audit::default()
        };
        let fixture = setup(|grant| grant.on_exchange(audit.clone()));
        let subject_token = fixture.issue(for_user("app", ADA));

        let token = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();

        assert_eq!(token.actor.unwrap().sub, "agent");
        assert_eq!(audit.events.lock().unwrap().len(), 1);
    }
}

mod storage {
    use super::*;

    #[test]
    fn refuses_and_revokes_a_token_whose_store_drops_a_field_on_save_or_read() {
        for field in [Field::Actor, Field::ExchangedFrom, Field::Resource] {
            for on_save in [true, false] {
                let fixture =
                    setup(|grant| grant.with_resource_indicators(Resources::new(|_| true)));
                let subject_token = fixture.issue(for_user("app", ADA));
                {
                    let mut faults = fixture.faults();
                    if on_save {
                        faults.drop_on_save = Some(field);
                    } else {
                        faults.drop_on_read = Some(field);
                    }
                }

                refused(
                    fixture.exchange(&[("subject_token", &subject_token), ("resource", API)]),
                    ErrorCode::Server,
                    Some("token storage did not preserve the exchange"),
                );
                assert_eq!(
                    fixture.context.store.revoked.lock().unwrap().len(),
                    1,
                    "{field:?} on_save={on_save}"
                );
            }
        }
    }

    #[test]
    fn answers_invalid_grant_when_the_issued_token_is_revoked_before_its_read_back() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        fixture.faults().hide_exchanged_after = Some(0);

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::InvalidGrant,
            Some("grant was revoked"),
        );
    }

    #[test]
    fn still_refuses_when_revoking_the_refused_token_fails() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        {
            let mut faults = fixture.faults();
            faults.drop_on_read = Some(Field::Actor);
            faults.fail_revoke = true;
        }

        refused(
            fixture.exchange(&[("subject_token", &subject_token)]),
            ErrorCode::Server,
            Some("token storage did not preserve the exchange"),
        );
        assert_eq!(fixture.context.store.revoked.lock().unwrap().len(), 1);
    }
}

mod dpop {
    use super::*;

    fn bound(jkt: &str) -> TokenBinding {
        TokenBinding::new(TokenConfirmation {
            jkt: jkt.to_owned(),
        })
    }

    fn pairs<'a>(subject_token: &'a str, actor_token: Option<&'a str>) -> Vec<(&'a str, &'a str)> {
        let mut pairs = vec![
            ("grant_type", TOKEN_EXCHANGE_GRANT_TYPE),
            ("subject_token", subject_token),
            ("subject_token_type", ACCESS_TOKEN_TYPE),
        ];
        if let Some(actor_token) = actor_token {
            pairs.extend([
                ("actor_token", actor_token),
                ("actor_token_type", ACCESS_TOKEN_TYPE),
            ]);
        }
        pairs
    }

    #[test]
    fn refuses_a_bound_subject_or_actor_token_without_a_proof_from_its_key() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.confirmation = bound("subject-key").confirmation;
        let subject_token = fixture.issue(subject);
        let mut actor_token = token("agent");
        actor_token.confirmation = bound("actor-key").confirmation;
        let actor_token = fixture.issue(actor_token);
        let plain_subject = fixture.issue(for_user("app", ADA));

        for binding in [None, Some(bound("other-key"))] {
            refused(
                fixture.exchange_bound(&pairs(&subject_token, None), "agent", binding.as_ref()),
                ErrorCode::InvalidRequest,
                Some("invalid token exchange"),
            );
            refused(
                fixture.exchange_bound(
                    &pairs(&plain_subject, Some(&actor_token)),
                    "agent",
                    binding.as_ref(),
                ),
                ErrorCode::InvalidRequest,
                Some("invalid token exchange"),
            );
        }
    }

    #[test]
    fn binds_the_issued_token_to_the_requests_key() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.confirmation = bound("subject-key").confirmation;
        let subject_token = fixture.issue(subject);

        let token = fixture
            .exchange_bound(
                &pairs(&subject_token, None),
                "agent",
                Some(&bound("subject-key")),
            )
            .unwrap();

        assert_eq!(token.confirmation, bound("subject-key").confirmation);
        assert_eq!(
            fixture.stored(value(&token)).unwrap().confirmation,
            bound("subject-key").confirmation
        );
    }
}

mod clients {
    use super::*;

    fn authenticate(fixture: &Fixture) -> Result<AuthenticatedClient<App>, OAuth2Error> {
        let body = format!("grant_type={TOKEN_EXCHANGE_GRANT_TYPE}&client_id=public-agent");
        let request: Request = http::Request::builder()
            .method("POST")
            .uri(format!("{ISSUER}/token"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Bytes::from(body.clone()))
            .unwrap();
        let form = Form::parse(body.as_bytes());
        block_on(Grant::<App, TestContext>::authenticate_client(
            &fixture.grant,
            &TokenRequest::new(&request, &form),
            &fixture.context,
        ))
    }

    #[test]
    fn refuses_a_public_client_unless_the_policy_admits_it() {
        let refusing = setup(|grant| grant);
        let error = authenticate(&refusing).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidClient);

        let admitting = setup(|grant| {
            grant.with_policy(Hooks {
                allow_public: true,
                ..Hooks::default()
            })
        });
        let authenticated = authenticate(&admitting).unwrap();
        assert_eq!(authenticated.client.id(), "public-agent");
        assert_eq!(authenticated.method, ClientAuthMethod::None);
    }
}

mod endpoints {
    use super::*;

    type Server = AuthorizationServer<App, StaticResolver<Arc<TestContext>>>;

    fn server(fixture: Fixture) -> (Server, Arc<TestContext>) {
        let context = fixture.context.clone();
        let server = AuthorizationServer::builder(StaticResolver::new(fixture.context))
            .token_exchange(fixture.grant)
            .dpop(DpopOptions::new(MemoryDpopReplayStore::new()))
            .build()
            .unwrap();
        (server, context)
    }

    fn post(path: &str, body: String) -> Request {
        http::Request::builder()
            .method("POST")
            .uri(format!("{ISSUER}{path}"))
            .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(AUTHORIZATION, encode_basic_auth("agent", "agent-secret"))
            .body(Bytes::from(body))
            .unwrap()
    }

    fn json_of(response: &udibo_oauth2::Response) -> Value {
        serde_json::from_slice(response.body()).unwrap()
    }

    #[test]
    fn states_issued_token_type_and_returns_no_refresh_token_or_id_token() {
        let fixture = setup(|grant| grant);
        let mut subject = for_user("app", ADA);
        subject.scope = Some(scope("openid read"));
        let subject_token = fixture.issue(subject);
        let (server, _) = server(fixture);

        let response = block_on(server.handle_token_request(&post(
            "/token",
            format!(
                "grant_type={TOKEN_EXCHANGE_GRANT_TYPE}&subject_token={subject_token}&subject_token_type={ACCESS_TOKEN_TYPE}"
            ),
        )));
        let body = json_of(&response);

        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["issued_token_type"], ACCESS_TOKEN_TYPE);
        assert_eq!(body["token_type"], "Bearer");
        assert!(body.get("refresh_token").is_none());
        assert!(body.get("id_token").is_none());
    }

    #[test]
    fn answers_invalid_grant_when_the_token_is_revoked_before_the_dpop_read_back() {
        let fixture = setup(|grant| grant);
        let key = ProofKey::new(9);
        let mut subject = for_user("app", ADA);
        subject.confirmation = Some(TokenConfirmation {
            jkt: key.jkt.clone(),
        });
        let subject_token = fixture.issue(subject);
        fixture.faults().hide_exchanged_after = Some(1);
        let (server, context) = server(fixture);
        let now = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let proof = key.sign(&json!({
            "jti": "exchange", "htm": "POST", "htu": format!("{ISSUER}/token"), "iat": now,
        }));
        let mut request = post(
            "/token",
            format!(
                "grant_type={TOKEN_EXCHANGE_GRANT_TYPE}&subject_token={subject_token}&subject_token_type={ACCESS_TOKEN_TYPE}"
            ),
        );
        request.headers_mut().insert("DPoP", proof.parse().unwrap());

        let response = block_on(server.handle_token_request(&request));
        let body = json_of(&response);

        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
        assert_eq!(body["error"], "invalid_grant");
        assert_eq!(context.store.revoked.lock().unwrap().len(), 1);
    }

    #[test]
    fn refuses_a_repeated_subject_token_as_invalid_request() {
        let (server, _) = server(setup(|grant| grant));

        let response = block_on(server.handle_token_request(&post(
            "/token",
            format!(
                "grant_type={TOKEN_EXCHANGE_GRANT_TYPE}&subject_token=a&subject_token=b&subject_token_type={ACCESS_TOKEN_TYPE}"
            ),
        )));

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_of(&response)["error"], "invalid_request");
    }

    #[test]
    fn advertises_the_grant_type() {
        let (server, _) = server(setup(|grant| grant));
        assert!(
            server
                .grant_types()
                .any(|grant_type| grant_type == TOKEN_EXCHANGE_GRANT_TYPE)
        );
    }

    #[test]
    fn reports_act_at_the_introspection_endpoint() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let exchanged = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();
        let (server, _) = server(fixture);
        let introspect = |token: &str| {
            json_of(&block_on(server.handle_introspection_request(&post(
                "/introspect",
                format!("token={token}"),
            ))))
        };

        assert_eq!(
            introspect(value(&exchanged))["act"],
            json!({ "sub": "agent", "client_id": "agent" })
        );
        assert!(introspect(&subject_token).get("act").is_none());
    }

    #[test]
    fn exposes_the_actor_on_the_resource_servers_authenticated_token() {
        let fixture = setup(|grant| grant);
        let subject_token = fixture.issue(for_user("app", ADA));
        let exchanged = fixture
            .exchange(&[("subject_token", &subject_token)])
            .unwrap();
        let resource_server = ResourceServer::new(StaticResolver::new(fixture.context.clone()));
        let authenticate = |token: &str| {
            let request: Request = http::Request::builder()
                .uri("https://api.example/")
                .header(AUTHORIZATION, format!("Bearer {token}"))
                .body(Bytes::new())
                .unwrap();
            block_on(resource_server.authenticate(&request, None)).unwrap()
        };

        assert_eq!(
            authenticate(value(&exchanged)).token.actor,
            Some(actor("agent"))
        );
        assert_eq!(authenticate(&subject_token).token.actor, None);
    }
}
