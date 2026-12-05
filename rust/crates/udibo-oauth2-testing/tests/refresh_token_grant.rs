//! The refresh token grant through the authorization server's token
//! endpoint, over the in-memory stores behind a store wrapper that can
//! override the replay-grace verdict and refuse rotations.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests fail by panicking"
)]

use std::borrow::Cow;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use futures_executor::block_on;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{Method, StatusCode};
use serde_json::Value;
use udibo_oauth2::authorization::grants::{OnTokenReuse, RefreshTokenGrant, TokenReuseEvent};
use udibo_oauth2::authorization::{
    AuthenticatedClient, AuthorizationServer, ClientAuthMethod, Endpoints, Form, Grant,
    ServerContext, TokenBinding, TokenRequest,
};
use udibo_oauth2::basic_auth::encode_basic_auth;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::error::{ErrorCode, OAuth2Error};
use udibo_oauth2::models::{Client, RefreshToken, Token, TokenConfirmation, User};
use udibo_oauth2::scope::BasicScope;
use udibo_oauth2::services::{
    ClientService, DefaultTokenPolicy, RefreshTokenStore, ResourceContext, StaticResolver,
    TokenGenerator, TokenPolicy, TokenReader, TokenStore, TokenTypeHint, async_trait,
};
use udibo_oauth2::{OAuth2Types, Request, Response};
use udibo_oauth2_testing::{MemoryContext, MemoryTokenStore};

const ISSUER: &str = "https://auth.example.com";
const START: u64 = 1_700_000_000;
const RESOURCE: &str = "https://api.example.com/workspaces/one";

#[derive(Clone, Debug)]
struct TestClient(String);

impl Client for TestClient {
    fn id(&self) -> &str {
        &self.0
    }

    fn grants(&self) -> &[String] {
        static GRANTS: std::sync::LazyLock<Vec<String>> =
            std::sync::LazyLock::new(|| vec!["refresh_token".to_owned()]);
        &GRANTS
    }
}

#[derive(Clone, Debug)]
struct TestUser(String);

impl User for TestUser {
    fn id(&self) -> Cow<'_, str> {
        Cow::Borrowed(&self.0)
    }

    fn username(&self) -> Option<Cow<'_, str>> {
        Some(Cow::Borrowed(&self.0))
    }
}

#[derive(Clone, Debug)]
struct App;

impl OAuth2Types for App {
    type Client = TestClient;
    type User = TestUser;
    type Scope = BasicScope;
}

/// A clock tests move forward.
#[derive(Debug)]
struct Now(Mutex<SystemTime>);

impl Now {
    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }

    fn rewind(&self, by: Duration) {
        *self.0.lock().unwrap() -= by;
    }
}

impl Clock for Now {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

fn start() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(START)
}

fn at(seconds: u64) -> SystemTime {
    start() + Duration::from_secs(seconds)
}

/// The in-memory store, with the replay-grace verdict and rotation
/// overridable.
struct Judging {
    inner: Arc<MemoryTokenStore<App>>,
    verdict: Mutex<Option<bool>>,
    asked: AtomicUsize,
    refuse_rotate: AtomicBool,
}

#[async_trait]
impl TokenReader<App> for Judging {
    async fn get_token(&self, access_token: &str) -> Result<Option<Token<App>>, OAuth2Error> {
        self.inner.get_token(access_token).await
    }
}

#[async_trait]
impl TokenStore<App> for Judging {
    async fn get_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, OAuth2Error> {
        self.inner.get_refresh_token(refresh_token).await
    }

    async fn save(&self, token: Token<App>) -> Result<Token<App>, OAuth2Error> {
        self.inner.save(token).await
    }

    async fn save_refresh_token(
        &self,
        token: RefreshToken<App>,
    ) -> Result<RefreshToken<App>, OAuth2Error> {
        self.inner.save_refresh_token(token).await
    }

    async fn revoke(&self, value: &str, token_type: TokenTypeHint) -> Result<bool, OAuth2Error> {
        self.inner.revoke(value, token_type).await
    }

    async fn get_revoked_refresh_token(
        &self,
        refresh_token: &str,
    ) -> Result<Option<RefreshToken<App>>, OAuth2Error> {
        self.inner.get_revoked_refresh_token(refresh_token).await
    }

    async fn revoke_family(&self, family_id: &str) -> Result<bool, OAuth2Error> {
        self.inner.revoke_family(family_id).await
    }

    async fn revoke_by_user(&self, user_id: &str) -> Result<bool, OAuth2Error> {
        self.inner.revoke_by_user(user_id).await
    }
}

#[async_trait]
impl RefreshTokenStore<App> for Judging {
    async fn rotate(
        &self,
        current: &RefreshToken<App>,
        next: RefreshToken<App>,
    ) -> Result<Option<RefreshToken<App>>, OAuth2Error> {
        if self.refuse_rotate.load(Ordering::SeqCst) {
            return Ok(None);
        }
        self.inner.rotate(current, next).await
    }

    async fn has_live_refresh_token(&self, family_id: &str) -> Result<bool, OAuth2Error> {
        self.inner.has_live_refresh_token(family_id).await
    }

    async fn is_within_replay_grace(
        &self,
        tombstone: &RefreshToken<App>,
        grace: Duration,
    ) -> Result<bool, OAuth2Error> {
        self.asked.fetch_add(1, Ordering::SeqCst);
        let verdict = *self.verdict.lock().unwrap();
        match verdict {
            Some(verdict) => Ok(verdict),
            None => self.inner.is_within_replay_grace(tombstone, grace).await,
        }
    }
}

struct TestContext {
    memory: Arc<MemoryContext<App>>,
    store: Arc<Judging>,
}

impl ResourceContext<App> for TestContext {
    type TokenReader = Judging;

    fn token_reader(&self) -> &Judging {
        &self.store
    }
}

impl ServerContext<App> for TestContext {
    type TokenStore = Judging;

    fn issuer(&self) -> Option<&str> {
        self.memory.issuer()
    }

    fn endpoints(&self) -> &Endpoints {
        self.memory.endpoints()
    }

    fn client_service(&self) -> &dyn ClientService<App> {
        self.memory.client_service()
    }

    fn token_store(&self) -> &Judging {
        &self.store
    }

    fn token_policy(&self) -> &dyn TokenPolicy<App> {
        self.memory.token_policy()
    }

    fn token_generator(&self) -> &dyn TokenGenerator<App> {
        self.memory.token_generator()
    }
}

type Context = Arc<TestContext>;

/// A reuse event: family, client, user, whether the family was revoked.
type Reuse = (String, String, Option<String>, bool);

#[derive(Default)]
struct Reuses(Mutex<Vec<Reuse>>);

struct Recorder(Arc<Reuses>, bool);

#[async_trait]
impl OnTokenReuse<App, Context> for Recorder {
    async fn on_token_reuse(
        &self,
        event: &TokenReuseEvent<App>,
        _context: &Context,
    ) -> Result<(), OAuth2Error> {
        self.0.0.lock().unwrap().push((
            event.family_id.clone(),
            event.client.0.clone(),
            event.user.as_ref().map(|user| user.0.clone()),
            event.family_revoked,
        ));
        if self.1 {
            return Err(OAuth2Error::new(ErrorCode::Server, "hook failed"));
        }
        Ok(())
    }
}

struct Fixture {
    server: AuthorizationServer<App, StaticResolver<TestContext>>,
    grant: RefreshTokenGrant<App, Context>,
    context: Context,
    clock: Arc<Now>,
    reuses: Arc<Reuses>,
}

struct Options {
    grace: Duration,
    family_cap: Option<Duration>,
    resource_indicators: bool,
    failing_hook: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            grace: Duration::ZERO,
            family_cap: None,
            resource_indicators: false,
            failing_hook: false,
        }
    }
}

fn grant_with(
    options: &Options,
    clock: &Arc<Now>,
    reuses: &Arc<Reuses>,
) -> RefreshTokenGrant<App, Context> {
    let mut grant = RefreshTokenGrant::new()
        .with_clock(clock.clone())
        .with_replay_grace(options.grace)
        .on_token_reuse(Recorder(reuses.clone(), options.failing_hook));
    if options.resource_indicators {
        grant = grant.with_resource_indicators();
    }
    grant
}

fn fixture_with(options: Options) -> Fixture {
    let clock = Arc::new(Now(Mutex::new(start())));
    let mut memory = MemoryContext::<App>::with_clock(Some(ISSUER), clock.clone());
    memory.policy = Arc::new(
        DefaultTokenPolicy::new()
            .with_clock(clock.clone())
            .with_refresh_token_lifetimes(Duration::from_secs(86_400), options.family_cap)
            .unwrap(),
    );
    memory
        .clients
        .add(TestClient("app".to_owned()), Some("secret"), None)
        .unwrap();
    memory
        .clients
        .add(TestClient("other".to_owned()), Some("other-secret"), None)
        .unwrap();
    memory
        .clients
        .add(TestClient("spa".to_owned()), None, None)
        .unwrap();
    memory
        .users
        .add(TestUser("user-1".to_owned()), "password")
        .unwrap();
    let memory = Arc::new(memory);
    let store = Arc::new(Judging {
        inner: memory.tokens.clone(),
        verdict: Mutex::new(None),
        asked: AtomicUsize::new(0),
        refuse_rotate: AtomicBool::new(false),
    });
    let resolver = StaticResolver::new(TestContext { memory, store });
    let context = block_on(
        <StaticResolver<TestContext> as udibo_oauth2::services::Resolver<App>>::resolve(
            &resolver,
            &http::Request::new(()).into_parts().0,
        ),
    )
    .unwrap();
    let reuses = Arc::new(Reuses::default());
    let server = AuthorizationServer::builder(resolver)
        .clock(clock.clone())
        .refresh_token(grant_with(&options, &clock, &reuses))
        .build()
        .unwrap();
    Fixture {
        grant: grant_with(&options, &clock, &reuses),
        server,
        context,
        clock,
        reuses,
    }
}

fn fixture() -> Fixture {
    fixture_with(Options::default())
}

/// A saved refresh token for `client`, in `family`.
fn seed(fixture: &Fixture, client: &str, value: &str, edit: impl FnOnce(&mut RefreshToken<App>)) {
    let mut token = Token::new(format!("access-{value}"), TestClient(client.to_owned()));
    token.user = Some(TestUser("user-1".to_owned()));
    token.scope = Some("read write".parse().unwrap());
    token.access_token_expires_at = Some(at(3600));
    let mut refresh = RefreshToken::new(token, value);
    refresh.refresh_token_expires_at = Some(at(86_400));
    refresh.family_id = Some("family-1".to_owned());
    refresh.family_created_at = Some(start());
    edit(&mut refresh);
    block_on(fixture.context.store.save_refresh_token(refresh)).unwrap();
}

fn request(client: Option<(&str, &str)>, body: &str) -> Request {
    let mut builder = http::Request::builder()
        .method(Method::POST)
        .uri(format!("{ISSUER}/token"))
        .header(CONTENT_TYPE, "application/x-www-form-urlencoded");
    if let Some((id, secret)) = client {
        builder = builder.header(AUTHORIZATION, encode_basic_auth(id, secret));
    }
    builder.body(Bytes::from(body.to_owned())).unwrap()
}

fn refresh(fixture: &Fixture, value: &str, extra: &str) -> (Response, Value) {
    send(
        fixture,
        &request(
            Some(("app", "secret")),
            &format!("grant_type=refresh_token&refresh_token={value}{extra}"),
        ),
    )
}

fn send(fixture: &Fixture, request: &Request) -> (Response, Value) {
    let response = block_on(fixture.server.handle_token_request(request));
    let body = serde_json::from_slice(response.body()).unwrap();
    (response, body)
}

fn assert_error(response: &Response, body: &Value, error: &str, description: &str) {
    assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], error, "{body}");
    assert_eq!(body["error_description"], description, "{body}");
}

fn live(fixture: &Fixture, value: &str) -> Option<RefreshToken<App>> {
    block_on(fixture.context.store.get_refresh_token(value)).unwrap()
}

mod refreshing {
    use super::*;

    #[test]
    fn requires_a_refresh_token_parameter() {
        let fixture = fixture();
        let (response, body) = send(
            &fixture,
            &request(Some(("app", "secret")), "grant_type=refresh_token"),
        );
        assert_error(
            &response,
            &body,
            "invalid_request",
            "refresh_token parameter required",
        );
    }

    #[test]
    fn refuses_an_unknown_refresh_token() {
        let fixture = fixture();
        let (response, body) = refresh(&fixture, "unknown", "");
        assert_error(&response, &body, "invalid_grant", "invalid refresh_token");
    }

    #[test]
    fn refuses_a_refresh_token_at_the_instant_it_expires() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |refresh| {
            refresh.refresh_token_expires_at = Some(at(60));
        });
        fixture.clock.advance(Duration::from_secs(60));
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(&response, &body, "invalid_grant", "invalid refresh_token");
        fixture.clock.rewind(Duration::from_millis(1));
        assert_eq!(refresh(&fixture, "r1", "").0.status(), StatusCode::OK);
    }

    #[test]
    fn refuses_a_refresh_token_issued_to_another_client() {
        let fixture = fixture();
        seed(&fixture, "other", "r1", |_| {});
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(
            &response,
            &body,
            "invalid_grant",
            "refresh_token was issued to another client",
        );
        assert!(live(&fixture, "r1").is_some());
    }

    #[test]
    fn rotates_to_a_new_pair_in_the_same_family() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |_| {});
        fixture.clock.advance(Duration::from_secs(10));
        let (response, body) = refresh(&fixture, "r1", "");
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "read write");
        assert_eq!(body["expires_in"], 3600);
        let next = body["refresh_token"].as_str().unwrap();
        assert_ne!(next, "r1");
        assert!(live(&fixture, "r1").is_none());
        let rotated = live(&fixture, next).unwrap();
        assert_eq!(rotated.family_id.as_deref(), Some("family-1"));
        assert_eq!(rotated.family_created_at, Some(start()));
        assert_eq!(rotated.refresh_token_expires_at, Some(at(86_410)));
        assert_eq!(rotated.token.user.unwrap().0, "user-1");
        let access = block_on(
            fixture
                .context
                .store
                .get_token(body["access_token"].as_str().unwrap()),
        )
        .unwrap()
        .unwrap();
        assert_eq!(access.access_token_expires_at, Some(at(3610)));
    }

    #[test]
    fn refreshes_a_token_with_no_expiry() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |refresh| {
            refresh.refresh_token_expires_at = None;
            refresh.token.access_token_expires_at = None;
        });
        assert_eq!(refresh(&fixture, "r1", "").0.status(), StatusCode::OK);
    }

    #[test]
    fn narrows_scope_to_a_requested_subset() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |_| {});
        let (response, body) = refresh(&fixture, "r1", "&scope=read");
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["scope"], "read");
    }

    #[test]
    fn refuses_a_scope_outside_the_original_grant() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |_| {});
        let (response, body) = refresh(&fixture, "r1", "&scope=read%20admin");
        assert_error(
            &response,
            &body,
            "invalid_scope",
            "requested scope exceeds the scope of the original grant",
        );
        seed(&fixture, "app", "r2", |refresh| refresh.token.scope = None);
        let (response, body) = refresh(&fixture, "r2", "&scope=read");
        assert_eq!(body["error"], "invalid_scope", "{body}");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(live(&fixture, "r1").is_some());
    }

    #[test]
    fn keeps_the_original_scope_for_an_absent_or_empty_scope() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |_| {});
        let (_, body) = refresh(&fixture, "r1", "&scope=");
        assert_eq!(body["scope"], "read write", "{body}");
    }

    #[test]
    fn answers_invalid_grant_when_the_store_refuses_the_rotation() {
        let fixture = fixture();
        seed(&fixture, "app", "r1", |_| {});
        fixture
            .context
            .store
            .refuse_rotate
            .store(true, Ordering::SeqCst);
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(
            &response,
            &body,
            "invalid_grant",
            "refresh_token was already consumed",
        );
    }

    #[test]
    fn refuses_a_repeated_refresh_token() {
        let fixture = fixture();
        let (response, body) = refresh(&fixture, "r1", "&refresh_token=r2");
        assert_error(
            &response,
            &body,
            "invalid_request",
            "refresh_token parameter must not be repeated",
        );
    }
}

mod reuse {
    use super::*;

    fn rotate_once(fixture: &Fixture) -> String {
        seed(fixture, "app", "r1", |_| {});
        let (_, body) = refresh(fixture, "r1", "");
        body["refresh_token"].as_str().unwrap().to_owned()
    }

    #[test]
    fn revokes_the_family_of_a_replayed_token_and_reports_it() {
        let fixture = fixture();
        let next = rotate_once(&fixture);
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(&response, &body, "invalid_grant", "invalid refresh_token");
        assert!(live(&fixture, &next).is_none());
        assert_eq!(
            *fixture.reuses.0.lock().unwrap(),
            vec![(
                "family-1".to_owned(),
                "app".to_owned(),
                Some("user-1".to_owned()),
                true
            )]
        );
    }

    #[test]
    fn keeps_invalid_grant_when_the_hook_fails() {
        let fixture = fixture_with(Options {
            failing_hook: true,
            ..Options::default()
        });
        let next = rotate_once(&fixture);
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(&response, &body, "invalid_grant", "invalid refresh_token");
        assert!(live(&fixture, &next).is_none());
        assert_eq!(fixture.reuses.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn leaves_the_family_alone_when_another_client_replays() {
        let fixture = fixture();
        let next = rotate_once(&fixture);
        let (response, _) = send(
            &fixture,
            &request(
                Some(("other", "other-secret")),
                "grant_type=refresh_token&refresh_token=r1",
            ),
        );
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(live(&fixture, &next).is_some());
        assert!(fixture.reuses.0.lock().unwrap().is_empty());
    }

    #[test]
    fn treats_a_replay_as_reuse_with_the_grace_off() {
        let fixture = fixture();
        let next = rotate_once(&fixture);
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_none());
        assert_eq!(fixture.context.store.asked.load(Ordering::SeqCst), 0);
    }

    fn graced() -> Fixture {
        fixture_with(Options {
            grace: Duration::from_secs(60),
            ..Options::default()
        })
    }

    #[test]
    fn excuses_a_replay_inside_the_grace_without_revoking() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        fixture.clock.advance(Duration::from_secs(59));
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(&response, &body, "invalid_grant", "invalid refresh_token");
        assert!(live(&fixture, &next).is_some());
        assert!(fixture.reuses.0.lock().unwrap().is_empty());
    }

    #[test]
    fn revokes_once_the_grace_has_passed() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        fixture.clock.advance(Duration::from_secs(61));
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_none());
        assert_eq!(fixture.reuses.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn treats_a_replay_inside_the_grace_as_reuse_with_no_live_successor() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        block_on(
            fixture
                .context
                .store
                .revoke(&next, TokenTypeHint::RefreshToken),
        )
        .unwrap();
        refresh(&fixture, "r1", "");
        assert_eq!(fixture.reuses.0.lock().unwrap().len(), 1);
    }

    #[test]
    fn excuses_a_replay_the_store_places_inside_after_the_grants_clock_left_it() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        *fixture.context.store.verdict.lock().unwrap() = Some(true);
        fixture.clock.advance(Duration::from_secs(60 + 299));
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_some());
        assert!(fixture.reuses.0.lock().unwrap().is_empty());
    }

    #[test]
    fn treats_a_replay_past_the_grace_and_clock_tolerance_as_reuse_whatever_the_store_says() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        *fixture.context.store.verdict.lock().unwrap() = Some(true);
        fixture.clock.advance(Duration::from_secs(60 + 301));
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_none());
    }

    #[test]
    fn treats_a_rotation_further_ahead_than_the_tolerance_as_reuse() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        *fixture.context.store.verdict.lock().unwrap() = Some(true);
        fixture.clock.rewind(Duration::from_secs(301));
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_none());
        let fixture = graced();
        let next = rotate_once(&fixture);
        *fixture.context.store.verdict.lock().unwrap() = Some(true);
        fixture.clock.rewind(Duration::from_secs(299));
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_some());
    }

    #[test]
    fn treats_a_replay_the_store_places_outside_as_reuse() {
        let fixture = graced();
        let next = rotate_once(&fixture);
        *fixture.context.store.verdict.lock().unwrap() = Some(false);
        refresh(&fixture, "r1", "");
        assert!(live(&fixture, &next).is_none());
        assert_eq!(fixture.context.store.asked.load(Ordering::SeqCst), 1);
    }
}

mod family_cap {
    use super::*;

    fn capped() -> Fixture {
        fixture_with(Options {
            family_cap: Some(Duration::from_secs(100_000)),
            ..Options::default()
        })
    }

    #[test]
    fn keeps_the_sliding_expiry_while_the_cap_is_further_out() {
        let fixture = capped();
        seed(&fixture, "app", "r1", |_| {});
        let (_, body) = refresh(&fixture, "r1", "");
        let rotated = live(&fixture, body["refresh_token"].as_str().unwrap()).unwrap();
        assert_eq!(rotated.refresh_token_expires_at, Some(at(86_400)));
    }

    #[test]
    fn clamps_both_expiries_to_the_family_cap() {
        let fixture = capped();
        seed(&fixture, "app", "r1", |_| {});
        fixture.clock.advance(Duration::from_secs(98_000));
        seed(&fixture, "app", "r2", |refresh| {
            refresh.family_id = Some("family-2".to_owned());
            refresh.refresh_token_expires_at = Some(at(98_000 + 86_400));
        });
        let (response, body) = refresh(&fixture, "r2", "");
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        assert_eq!(body["expires_in"], 2000);
        let rotated = live(&fixture, body["refresh_token"].as_str().unwrap()).unwrap();
        assert_eq!(rotated.refresh_token_expires_at, Some(at(100_000)));
        assert_eq!(rotated.token.access_token_expires_at, Some(at(100_000)));
    }

    #[test]
    fn refuses_once_the_family_cap_is_spent() {
        let fixture = capped();
        seed(&fixture, "app", "r1", |refresh| {
            refresh.refresh_token_expires_at = None;
        });
        fixture.clock.advance(Duration::from_secs(100_000));
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(
            &response,
            &body,
            "invalid_grant",
            "refresh_token family expired",
        );
        assert!(live(&fixture, "r1").is_some());
    }

    #[test]
    fn anchors_the_cap_at_the_familys_creation_not_the_last_rotation() {
        let fixture = capped();
        seed(&fixture, "app", "r1", |_| {});
        fixture.clock.advance(Duration::from_secs(50_000));
        let (_, body) = refresh(&fixture, "r1", "");
        let next = body["refresh_token"].as_str().unwrap().to_owned();
        assert_eq!(
            live(&fixture, &next).unwrap().refresh_token_expires_at,
            Some(at(100_000))
        );
    }

    #[test]
    fn leaves_a_record_without_a_family_anchor_uncapped_then_anchors_it() {
        let fixture = capped();
        seed(&fixture, "app", "r1", |refresh| {
            refresh.family_created_at = None;
            refresh.refresh_token_expires_at = None;
        });
        fixture.clock.advance(Duration::from_secs(150_000));
        let (response, body) = refresh(&fixture, "r1", "");
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        let rotated = live(&fixture, body["refresh_token"].as_str().unwrap()).unwrap();
        assert_eq!(rotated.family_created_at, Some(at(150_000)));
        assert_eq!(rotated.family_id.as_deref(), Some("family-1"));
        assert_eq!(rotated.refresh_token_expires_at, Some(at(150_000 + 86_400)));
    }
}

mod dpop {
    use super::*;

    fn bound(fixture: &Fixture, client: &str) {
        seed(fixture, client, "r1", |refresh| {
            refresh.token.confirmation = Some(TokenConfirmation {
                jkt: "key-1".to_owned(),
            });
        });
    }

    fn token(
        fixture: &Fixture,
        client: &str,
        method: ClientAuthMethod,
        jkt: Option<&str>,
    ) -> Result<RefreshToken<App>, OAuth2Error> {
        let request = request(None, "grant_type=refresh_token&refresh_token=r1");
        let form = Form::parse(request.body());
        let binding = jkt.map(|jkt| {
            TokenBinding::new(TokenConfirmation {
                jkt: jkt.to_owned(),
            })
        });
        block_on(Grant::<App, Context>::token(
            &fixture.grant,
            &TokenRequest::new(&request, &form),
            &fixture.context,
            &AuthenticatedClient::new(TestClient(client.to_owned()), method),
            binding.as_ref(),
        ))
        .map(|issued| issued.refresh_token().unwrap().clone())
    }

    #[test]
    fn requires_a_public_clients_proof_from_the_same_key() {
        let fixture = fixture();
        bound(&fixture, "spa");
        for jkt in [None, Some("key-2")] {
            let error = token(&fixture, "spa", ClientAuthMethod::None, jkt).unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidGrant);
            assert_eq!(
                error.description(),
                Some("refresh_token is bound to another DPoP key")
            );
        }
        let rotated = token(&fixture, "spa", ClientAuthMethod::None, Some("key-1")).unwrap();
        assert_eq!(rotated.token.confirmation.unwrap().jkt, "key-1");
    }

    #[test]
    fn lets_a_confidential_client_refresh_without_a_proof_or_with_a_new_key() {
        let fixture = fixture();
        bound(&fixture, "app");
        let rotated = token(&fixture, "app", ClientAuthMethod::ClientSecretBasic, None).unwrap();
        assert!(rotated.token.confirmation.is_none());
        let fixture = super::fixture();
        bound(&fixture, "app");
        let rotated = token(
            &fixture,
            "app",
            ClientAuthMethod::ClientSecretPost,
            Some("key-2"),
        )
        .unwrap();
        assert_eq!(rotated.token.confirmation.unwrap().jkt, "key-2");
    }
}

mod resource {
    use super::*;

    fn bound(fixture: &Fixture) {
        seed(fixture, "app", "r1", |refresh| {
            refresh.token.resource = Some(RESOURCE.to_owned());
        });
    }

    fn encoded(value: &str) -> String {
        url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
    }

    #[test]
    fn refuses_resource_bound_refresh_without_resource_indicators() {
        let fixture = fixture();
        bound(&fixture);
        let (response, body) = refresh(&fixture, "r1", "");
        assert_error(
            &response,
            &body,
            "invalid_target",
            "resource-bound refresh is not supported",
        );
        assert!(live(&fixture, "r1").is_some());
    }

    #[test]
    fn keeps_the_bound_resource_through_rotation() {
        let fixture = fixture_with(Options {
            resource_indicators: true,
            ..Options::default()
        });
        bound(&fixture);
        let (response, body) = refresh(&fixture, "r1", &format!("&resource={}", encoded(RESOURCE)));
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        let rotated = live(&fixture, body["refresh_token"].as_str().unwrap()).unwrap();
        assert_eq!(rotated.token.resource.as_deref(), Some(RESOURCE));
    }

    #[test]
    fn refuses_a_different_resource() {
        let fixture = fixture_with(Options {
            resource_indicators: true,
            ..Options::default()
        });
        bound(&fixture);
        let other = encoded("https://api.example.com/workspaces/two");
        let (response, body) = refresh(&fixture, "r1", &format!("&resource={other}"));
        assert_error(&response, &body, "invalid_target", "invalid resource");
        assert!(live(&fixture, "r1").is_some());
    }

    #[test]
    fn refreshes_an_unbound_token_without_inventing_a_binding() {
        let fixture = fixture_with(Options {
            resource_indicators: true,
            ..Options::default()
        });
        seed(&fixture, "app", "r1", |_| {});
        let (response, body) = refresh(&fixture, "r1", &format!("&resource={}", encoded(RESOURCE)));
        assert_error(&response, &body, "invalid_target", "invalid resource");
        let (response, body) = refresh(&fixture, "r1", "");
        assert_eq!(response.status(), StatusCode::OK, "{body}");
        let rotated = live(&fixture, body["refresh_token"].as_str().unwrap()).unwrap();
        assert!(rotated.token.resource.is_none());
    }
}
