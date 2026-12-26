//! The store contract kit: the cases every implementation of a storage
//! trait must pass, each tagged with its id from `conformance/contracts/`.
//!
//! Implement [`Fixture`] and the suite's fixture trait ([`ServicesFixture`],
//! and [`AuthorizationCodeFixture`], [`DeviceAuthorizationFixture`],
//! [`TokenStoreFixture`] or [`ClaimFixture`] for those suites;
//! [`TokenPolicyFixture`], [`TokenGeneratorFixture`],
//! [`TokenReaderFixture`] and [`DpopReplayStoreFixture`] stand alone) on a
//! type that builds fresh stores, then expand a suite's macro in a test file. Each case
//! becomes a test named after its id:
//!
//! ```ignore
//! use udibo_oauth2_testing::contract::{
//!     run_client_service_contract_tests, run_user_service_contract_tests,
//! };
//!
//! // Plain `#[test]`s, each driving its case with `block_on`.
//! run_user_service_contract_tests!(MyFixture);
//! // Async tests under the attribute you name, for a store that needs a
//! // runtime, such as a Tokio database pool.
//! run_client_service_contract_tests!(MyFixture, tokio::test);
//! ```
//!
//! The cases themselves need no particular runtime.
//!
//! The crate's own tests run every suite against the in-memory stores; see
//! [`memory_contracts.rs`](https://github.com/udibo/oauth2/blob/main/rust/crates/udibo-oauth2-testing/tests/memory_contracts.rs)
//! for a complete fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::print_stderr,
    reason = "contract cases are tests: they fail by panicking and name uncovered cases on stderr"
)]

#[cfg(feature = "client")]
pub mod auth_request_storage;
pub mod authorization_code;
pub mod client;
pub mod code_exchange;
pub mod device_authorization;
pub mod device_code_exchange;
#[cfg(feature = "client")]
pub mod discovery_cache;
pub mod dpop_replay_store;
pub mod dpop_token_storage;
#[cfg(feature = "identity")]
pub mod identity_session;
#[cfg(feature = "identity")]
pub mod identity_user_store;
#[cfg(feature = "identity")]
pub mod lockout_store;
#[cfg(feature = "identity")]
pub mod mfa_store;
#[cfg(feature = "identity")]
pub mod otp_store;
#[cfg(feature = "identity")]
pub mod passkey_store;
#[cfg(feature = "identity")]
pub mod rate_limit_store;
#[cfg(feature = "bff")]
pub mod session_store;
#[cfg(feature = "tenant")]
pub mod tenant;
pub mod token_exchange;
#[cfg(feature = "identity")]
pub mod token_flow_store;
pub mod token_generator;
pub mod token_policy;
pub mod token_reader;
pub mod token_rotation;
pub mod token_store;
pub mod user;

mod grants;

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::authorization::IssuedToken;
use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::crypto::random_token;
use udibo_oauth2::dpop::DpopReplayStore;
use udibo_oauth2::error::{ErrorCode, OAuth2Error, ServiceError};
use udibo_oauth2::models::{AuthorizationCode, DeviceAuthorization, RefreshToken, Token};
use udibo_oauth2::services::{
    AuthorizationCodeService, AuthorizationCodeTokenStore, ClientService, CodeExchange,
    DeviceAuthorizationService, DeviceCodeTokenStore, RefreshTokenStore, TokenGenerator,
    TokenPolicy, TokenReader, UserService, async_trait,
};

/// How many callers a race case runs at once.
pub const CONCURRENT_CALLERS: usize = 8;

/// What every suite's fixture does: build itself fresh for each case.
#[async_trait]
pub trait Fixture: Send + Sync + Sized + 'static {
    /// Fresh, empty stores. Each case gets its own; one case leaking state
    /// into another defeats the contract.
    async fn new() -> Self;
}

/// Builds fresh stores for each contract case and adds fixtures to them,
/// through whatever mechanism the application uses, since adding users and
/// clients is not part of the storage traits.
#[async_trait]
pub trait ServicesFixture: Fixture {
    /// The application's types.
    type Types: OAuth2Types;

    /// The user store under test.
    fn user_service(&self) -> &dyn UserService<Self::Types>;

    /// The client store under test.
    fn client_service(&self) -> &dyn ClientService<Self::Types>;

    /// Adds `user` with `password`.
    async fn add_user(&self, user: &<Self::Types as OAuth2Types>::User, password: &str);

    /// Adds `client`: confidential with `secret`, public without. Its
    /// [`get_user`](ClientService::get_user) resolves `owner_user_id`, or
    /// nothing when `None`.
    async fn add_client(
        &self,
        client: &<Self::Types as OAuth2Types>::Client,
        secret: Option<&str>,
        owner_user_id: Option<&str>,
    );

    /// A distinct user for sequence number `seq`, such as id `u{seq}` and
    /// username `user{seq}`.
    fn make_user(&self, seq: u32) -> <Self::Types as OAuth2Types>::User;

    /// The id of `user`, which [`UserService::get`] looks it up by.
    fn user_id(&self, user: &<Self::Types as OAuth2Types>::User) -> String;

    /// The username of `user`, which [`UserService::get_authenticated`]
    /// looks it up by.
    fn username(&self, user: &<Self::Types as OAuth2Types>::User) -> String;

    /// A distinct client for sequence number `seq` allowed `grant`, such as
    /// id `client-{seq}`.
    fn make_client(&self, seq: u32, grant: &str) -> <Self::Types as OAuth2Types>::Client;
}

pub(crate) struct Setup<F: ServicesFixture> {
    client: <F::Types as OAuth2Types>::Client,
    user: <F::Types as OAuth2Types>::User,
}

async fn seed<F: ServicesFixture>(fixture: &F, grant: &str) -> Setup<F> {
    let user = fixture.make_user(1);
    let client = fixture.make_client(1, grant);
    fixture.add_user(&user, "pw").await;
    fixture.add_client(&client, None, None).await;
    Setup { client, user }
}

pub(crate) async fn live<F: ClaimFixture>(fixture: &F, tokens: &[&Token<F::Types>]) -> Vec<String> {
    let mut found = Vec::new();
    for token in tokens {
        let value = token.access_token.expose_secret();
        if fixture
            .token_store()
            .get_token(value)
            .await
            .unwrap()
            .is_some()
        {
            found.push(value.to_owned());
        }
    }
    found
}

pub(crate) fn access_of<T: OAuth2Types>(token: Option<&Token<T>>) -> Option<&str> {
    token.map(|token| token.access_token.expose_secret())
}

pub(crate) fn value() -> String {
    random_token(16)
}

pub(crate) fn after(seconds: u64) -> SystemTime {
    SystemTime::now() + Duration::from_secs(seconds)
}

pub(crate) fn token<F: TokenStoreFixture>(setup: &Setup<F>) -> Token<F::Types> {
    let mut token = Token::new(value(), setup.client.clone());
    token.user = Some(setup.user.clone());
    token
}

pub(crate) fn family_member<F: TokenStoreFixture>(
    setup: &Setup<F>,
    family_id: &str,
    refresh_token_expires_at: SystemTime,
) -> RefreshToken<F::Types> {
    let mut access = token(setup);
    access.access_token_expires_at = Some(after(60));
    let mut member = RefreshToken::new(access, value());
    member.refresh_token_expires_at = Some(refresh_token_expires_at);
    member.family_id = Some(family_id.to_owned());
    member.family_created_at = Some(SystemTime::now() - Duration::from_secs(60));
    member
}

pub(crate) async fn save_member<F: TokenStoreFixture>(
    fixture: &F,
    setup: &Setup<F>,
    family_id: &str,
) -> RefreshToken<F::Types> {
    let member = family_member(setup, family_id, after(600));
    fixture
        .token_store()
        .save_refresh_token(member.clone())
        .await
        .unwrap();
    member
}

pub(crate) async fn refresh_live<F: TokenStoreFixture>(
    fixture: &F,
    token: &RefreshToken<F::Types>,
) -> bool {
    fixture
        .token_store()
        .get_refresh_token(token.refresh_token.expose_secret())
        .await
        .unwrap()
        .is_some()
}

/// A [`ServicesFixture`] that also has the authorization code store under
/// test.
pub trait AuthorizationCodeFixture: ServicesFixture {
    /// The authorization code store under test.
    fn authorization_code_service(&self) -> &dyn AuthorizationCodeService<Self::Types>;

    /// A resource indicator the store keeps exactly, when the application
    /// enables resource indicators; `None` skips that case.
    fn supported_resource(&self) -> Option<String> {
        None
    }

    /// Enable the thumbprint round trip for a store used with DPoP.
    fn supports_dpop_jkt(&self) -> bool {
        false
    }

    /// Whether the store keeps an RFC 8693 actor, as one behind an
    /// authorization server whose `AuthenticateUser` hook reports actors
    /// must; `false` skips that case.
    fn supports_actor(&self) -> bool {
        false
    }
}

/// A [`ServicesFixture`] that also has the device authorization store under
/// test.
pub trait DeviceAuthorizationFixture: ServicesFixture {
    /// The device authorization store under test.
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<Self::Types>;
}

/// A token store with every capability the grants call: what
/// [`TokenStoreFixture`] hands the token suites. Implemented for every type
/// that implements the three capability traits.
pub trait ContractTokenStore<T: OAuth2Types>:
    AuthorizationCodeTokenStore<T> + DeviceCodeTokenStore<T> + RefreshTokenStore<T>
{
}

impl<T: OAuth2Types, S> ContractTokenStore<T> for S where
    S: AuthorizationCodeTokenStore<T> + DeviceCodeTokenStore<T> + RefreshTokenStore<T> + ?Sized
{
}

/// The token `exchange_code` saved for the code `authorization_code` holds,
/// `None` when the code was claimed, or the store's refusal as an error.
pub(crate) async fn exchanged_code<T: OAuth2Types>(
    store: &dyn ContractTokenStore<T>,
    authorization_code: &AuthorizationCode<T>,
    token: Token<T>,
) -> Result<Option<Token<T>>, OAuth2Error> {
    exchanged(
        store
            .exchange_code(
                authorization_code.code.expose_secret(),
                authorization_code,
                IssuedToken::Access(token),
            )
            .await,
    )
}

/// As [`exchanged_code`], for `exchange_device_code` and the device code
/// `authorization` holds.
pub(crate) async fn exchanged_device_code<T: OAuth2Types>(
    store: &dyn ContractTokenStore<T>,
    authorization: &DeviceAuthorization<T>,
    token: Token<T>,
) -> Result<Option<Token<T>>, OAuth2Error> {
    exchanged(
        store
            .exchange_device_code(
                authorization.device_code.expose_secret(),
                authorization,
                IssuedToken::Access(token),
            )
            .await,
    )
}

fn exchanged<T: OAuth2Types>(
    outcome: Result<CodeExchange<T>, ServiceError>,
) -> Result<Option<Token<T>>, OAuth2Error> {
    match outcome? {
        CodeExchange::Exchanged(token) => Ok(Some(token.into_token())),
        CodeExchange::Claimed => Ok(None),
        CodeExchange::Refused(error) => Err(error),
    }
}

/// A [`ServicesFixture`] that also has the token store under test, for the
/// `token-store`, `dpop-token-storage` and `token-exchange` suites.
pub trait TokenStoreFixture: ServicesFixture {
    /// The token store under test.
    fn token_store(&self) -> &dyn ContractTokenStore<Self::Types>;

    /// The scope `value` names. Defaults to parsing it.
    fn make_scope(&self, value: &str) -> udibo_oauth2::scope::Scope {
        value.parse().expect("the fixture scope should parse")
    }

    /// A scope value the store keeps for the fixture client, set on the
    /// resource-bound tokens. Defaults to `read`.
    fn supported_scope(&self) -> String {
        "read".to_owned()
    }

    /// A resource indicator whose exact save and read round trip to check,
    /// when the store backs resource-bound machine tokens; `None` skips that
    /// case.
    fn supported_resource(&self) -> Option<String> {
        None
    }

    /// A resource indicator whose exact round trip through refresh tokens
    /// and rotation to check, when the store backs the code and refresh
    /// grants with resource indicators; `None` skips those cases.
    fn supported_refresh_resource(&self) -> Option<String> {
        None
    }

    /// A new rotation family id the store accepts, distinct on every call.
    /// Defaults to a random token.
    fn make_family_id(&self) -> String {
        udibo_oauth2::crypto::random_token(16)
    }

    /// `false` when the store's
    /// [`revoke_code`](AuthorizationCodeTokenStore::revoke_code) deliberately
    /// ignores its `client`: the client-check cases then pass without
    /// running, and the case naming what goes unchecked says so on stderr.
    fn revoke_code_checks_client(&self) -> bool {
        true
    }

    /// `false` when the store's
    /// [`revoke_code`](AuthorizationCodeTokenStore::revoke_code) deliberately
    /// ignores its `code_verifier_hash`, as for
    /// [`revoke_code_checks_client`](Self::revoke_code_checks_client).
    fn revoke_code_checks_verifier(&self) -> bool {
        true
    }
}

/// The point inside a store's atomic claim-and-insert step where the
/// `code-exchange`, `device-code-exchange` and `token-rotation` suites hold
/// it or fail it.
///
/// Wire a clone into a test build of the store and await
/// [`after_claim`](Self::after_claim) in
/// [`exchange_code`](AuthorizationCodeTokenStore::exchange_code),
/// [`exchange_device_code`](DeviceCodeTokenStore::exchange_device_code) and
/// [`rotate`](RefreshTokenStore::rotate), after the claim and before the
/// insert, still inside the atomic step: within the transaction and holding
/// the claimed key's lock. It returns at once unless a case is holding the
/// store there.
#[derive(Clone, Default)]
pub struct ClaimBarrier {
    armed: Arc<Mutex<Option<Hold>>>,
}

impl fmt::Debug for ClaimBarrier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimBarrier").finish_non_exhaustive()
    }
}

impl ClaimBarrier {
    /// A barrier that holds nothing until a case arms it.
    pub fn new() -> Self {
        Self::default()
    }

    /// Await this after the claim and before the insert. When it returns an
    /// error, fail the step as a failed insert would: put the claim back,
    /// persist nothing, and return the error or `None`.
    pub async fn after_claim(&self) -> Result<(), OAuth2Error> {
        let hold = guard(&self.armed).take();
        let Some(hold) = hold else {
            return Ok(());
        };
        hold.reached.set(true);
        if hold.release.wait().await {
            Ok(())
        } else {
            Err(OAuth2Error::new(ErrorCode::Server, "forced insert failure"))
        }
    }

    /// Holds the next call that reaches the barrier.
    pub(crate) fn arm(&self) -> Hold {
        let hold = Hold::default();
        *guard(&self.armed) = Some(hold.clone());
        hold
    }
}

pub(crate) fn guard<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// One armed hold: `reached` fires when a call arrives at the barrier, and
/// `release` lets it go on, or fails it.
#[derive(Clone, Default)]
pub(crate) struct Hold {
    reached: Arc<Signal>,
    release: Arc<Signal>,
}

impl Hold {
    pub(crate) fn release(&self) {
        self.release.set(true);
    }

    pub(crate) fn fail(&self) {
        self.release.set(false);
    }

    /// Drives `call` until it reaches the barrier, panicking with `unheld`
    /// when it settles first.
    pub(crate) async fn until_held<F: Future<Output = ()>>(&self, call: Pin<&mut F>, unheld: &str) {
        let reached = std::pin::pin!(self.reached.wait());
        assert!(first_of(reached, call).await, "{unheld}");
    }
}

#[derive(Default)]
struct Signal {
    state: Mutex<SignalState>,
}

#[derive(Default)]
struct SignalState {
    outcome: Option<bool>,
    wakers: Vec<Waker>,
}

impl Signal {
    fn set(&self, outcome: bool) {
        let wakers = {
            let mut state = guard(&self.state);
            state.outcome.get_or_insert(outcome);
            std::mem::take(&mut state.wakers)
        };
        for waker in wakers {
            waker.wake();
        }
    }

    fn wait(&self) -> impl Future<Output = bool> + '_ {
        std::future::poll_fn(|cx| {
            let mut state = guard(&self.state);
            match state.outcome {
                Some(outcome) => Poll::Ready(outcome),
                None => {
                    state.wakers.push(cx.waker().clone());
                    Poll::Pending
                }
            }
        })
    }
}

/// Polls both until one finishes, answering `true` when `a` finished first.
async fn first_of<A: Future, B: Future>(mut a: Pin<&mut A>, mut b: Pin<&mut B>) -> bool {
    std::future::poll_fn(|cx| {
        if a.as_mut().poll(cx).is_ready() {
            Poll::Ready(true)
        } else if b.as_mut().poll(cx).is_ready() {
            Poll::Ready(false)
        } else {
            Poll::Pending
        }
    })
    .await
}

/// Lets `call` run for up to `duration`, answering whether it settled. A
/// call still running is taken to be waiting on a held one.
pub(crate) async fn settled_within<F: Future<Output = ()>>(
    call: Pin<&mut F>,
    duration: Duration,
) -> bool {
    let timeout = std::pin::pin!(sleep(duration));
    first_of(call, timeout).await
}

/// Drives both to completion.
pub(crate) async fn finish<A, B>(mut a: Pin<&mut A>, mut b: Pin<&mut B>)
where
    A: Future<Output = ()>,
    B: Future<Output = ()>,
{
    let (mut a_done, mut b_done) = (false, false);
    std::future::poll_fn(|cx| {
        a_done = a_done || a.as_mut().poll(cx).is_ready();
        b_done = b_done || b.as_mut().poll(cx).is_ready();
        if a_done && b_done {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    })
    .await;
}

/// A [`TokenStoreFixture`] whose store can be held between its claim and its
/// insert, for the `code-exchange`, `device-code-exchange` and
/// `token-rotation` suites.
pub trait ClaimFixture: TokenStoreFixture {
    /// The barrier the token store awaits between its claim and its insert,
    /// or `None` when its exchanges and rotation never await between the
    /// two, as in [`MemoryTokenStore`](crate::MemoryTokenStore). With `None`
    /// the cases that hold or fail a call there pass without running and say
    /// so on stderr, and the rest run as overlapping calls.
    fn claim_barrier(&self) -> Option<&ClaimBarrier>;

    /// How long a case lets a call run against a held one before releasing
    /// it; a call that has not settled by then is taken to be waiting on the
    /// held one. Defaults to 100 ms. A store whose call takes longer than
    /// this to reach its lock or its read is released before the call lands
    /// and passes without a lock, so raise it well above that latency for a
    /// remote database.
    fn blocked_after(&self) -> Duration {
        Duration::from_millis(100)
    }

    /// Opens a new, independent handle onto the backing store the fixture's
    /// stores use: the stores again, each with its own connection, as a
    /// separate worker or process would build them; the suites close it
    /// with [`StoreHandle::close`].
    /// The suites then check that what one handle saved survives it closing
    /// and that several handles claiming one code or refresh token at once
    /// hand it to exactly one. Defaults to `None`, for stores with no
    /// handles of their own such as in-memory ones, and the suites name the
    /// cases they leave unchecked: a passing run without handles has not
    /// checked cross-connection behaviour. The race cases start their calls
    /// as concurrent futures on one executor, so they overlap only when the
    /// store's calls yield; a blocking driver needs its own multi-process
    /// test.
    fn open_handle(&self) -> OpenStoreHandle<'_, Self::Types> {
        Box::pin(async { None })
    }
}

/// One independent handle onto a fixture's backing store, from
/// [`ClaimFixture::open_handle`]. The suites open up to
/// [`CONCURRENT_CALLERS`] (8) at once, so size a test pool for that many
/// connections beside the fixture's own.
#[async_trait]
pub trait StoreHandle<T: OAuth2Types>: Send + Sync {
    /// Closes the handle's connections, flushing anything it buffered. The
    /// suites await it before checking what another handle sees, and on
    /// every path once they are done with the handle. Defaults to doing
    /// nothing, for a handle whose drop releases everything.
    async fn close(self: Box<Self>) {}

    /// The token store, through this handle's connection.
    fn token_store(&self) -> &dyn ContractTokenStore<T>;

    /// The authorization code store, through this handle's connection; the
    /// `code-exchange` suite needs it. Defaults to `None`.
    fn authorization_code_service(&self) -> Option<&dyn AuthorizationCodeService<T>> {
        None
    }

    /// The device authorization store, through this handle's connection; the
    /// `device-code-exchange` suite needs it. Defaults to `None`.
    fn device_authorization_service(&self) -> Option<&dyn DeviceAuthorizationService<T>> {
        None
    }
}

/// What [`ClaimFixture::open_handle`] returns: a new handle onto the backing
/// store, or `None` when the stores have none.
pub type OpenStoreHandle<'a, T> =
    std::pin::Pin<Box<dyn Future<Output = Option<Box<dyn StoreHandle<T>>>> + Send + 'a>>;

/// The fixture's barrier, or `None` after naming on stderr the case that
/// cannot run without one.
pub(crate) fn barrier_or_skip<'a, F: ClaimFixture>(
    fixture: &'a F,
    case: &str,
) -> Option<&'a ClaimBarrier> {
    let barrier = fixture.claim_barrier();
    if barrier.is_none() {
        eprintln!(
            "not covered: {case}, since the store cannot be held between its claim and its insert"
        );
    }
    barrier
}

/// What the `token-reader` suite reads: one token the reader should resolve,
/// what it should resolve to, and values it should refuse.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct TokenReaderCase {
    /// An access token the reader resolves.
    pub valid_access_token: String,
    /// The id of the client it was issued to.
    pub client_id: String,
    /// The id of the user it was issued for, or `None` for a machine token.
    pub user_id: Option<String>,
    /// The scope it grants, as a space-delimited string.
    pub scope: Option<String>,
    /// When it expires, if it expires.
    pub expires_at: Option<std::time::SystemTime>,
    /// Values the reader must resolve to `None`: unknown, malformed, expired
    /// or signed by another key, as the reader can tell.
    pub invalid_access_tokens: Vec<String>,
}

impl TokenReaderCase {
    /// A case for `valid_access_token`, issued to `client_id`, with no user,
    /// scope, expiry or invalid tokens.
    pub fn new(valid_access_token: impl Into<String>, client_id: impl Into<String>) -> Self {
        Self {
            valid_access_token: valid_access_token.into(),
            client_id: client_id.into(),
            user_id: None,
            scope: None,
            expires_at: None,
            invalid_access_tokens: Vec::new(),
        }
    }
}

/// Builds the token reader under test for the `token-reader` suite.
#[async_trait]
pub trait TokenReaderFixture: Fixture {
    /// The application's types.
    type Types: OAuth2Types;

    /// The reader under test.
    fn token_reader(&self) -> &dyn TokenReader<Self::Types>;

    /// Issues the token the cases read, and says what it should resolve to.
    async fn setup(&self) -> TokenReaderCase;

    /// The id of `user`.
    fn user_id(&self, user: &<Self::Types as OAuth2Types>::User) -> String;
}

/// What an [`AuthRequestStorage`](udibo_oauth2::client::AuthRequestStorage)'s
/// `clear` removes.
#[cfg(feature = "client")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearScope {
    /// Every record, as a store private to one user or session does.
    All,
    /// Only expired records, as a store shared between users does, so one
    /// user's sign-out does not cancel another's sign-in in progress.
    Scoped,
}

/// Builds the store under test for the `auth-request-storage` suite.
#[cfg(feature = "client")]
pub trait AuthRequestStorageFixture: Fixture {
    /// The store under test.
    fn auth_request_storage(&self) -> &dyn udibo_oauth2::client::AuthRequestStorage;

    /// What the store's `clear` removes. Defaults to [`ClearScope::All`].
    fn clear_scope(&self) -> ClearScope {
        ClearScope::All
    }

    /// Whether the store overrides `take` with an atomic claim. Defaults to
    /// `true`; a store that keeps the read-then-delete default says `false`,
    /// and the suite names the race it leaves open instead of checking it.
    fn atomic_take(&self) -> bool {
        true
    }

    /// Opens a new, independent handle (its own connection) to the backing
    /// store [`auth_request_storage`](Self::auth_request_storage) uses, as a
    /// separate worker or process would; dropping it closes it. Defaults to
    /// `None`, for a store with no handles of its own such as an in-memory
    /// one, and the suite names the case it leaves unchecked.
    fn open_handle(&self) -> OpenHandle<'_> {
        Box::pin(async { None })
    }
}

/// What [`AuthRequestStorageFixture::open_handle`] returns: a new handle to
/// the backing store, or `None` when the store has none.
#[cfg(feature = "client")]
pub type OpenHandle<'a> = std::pin::Pin<
    Box<dyn Future<Output = Option<Box<dyn udibo_oauth2::client::AuthRequestStorage>>> + Send + 'a>,
>;

/// Builds the cache under test for the `discovery-cache` suite.
#[cfg(feature = "client")]
pub trait DiscoveryCacheFixture: Fixture {
    /// The cache under test.
    fn discovery_cache(&self) -> &dyn udibo_oauth2::client::DiscoveryCache;

    /// Whether overlapping misses for one issuer share one load. Defaults to
    /// `true`; a cache that loads once per caller, as one spread over several
    /// processes may, says `false`, and the suite names the overlap it leaves
    /// unchecked instead of checking it.
    fn coalesces_loads(&self) -> bool {
        true
    }
}

/// Builds the replay store under test for the `dpop-replay-store` suite.
pub trait DpopReplayStoreFixture: Fixture {
    /// The store under test.
    fn replay_store(&self) -> &dyn DpopReplayStore;

    /// The time the store's clock reads, which expiry times in the cases are
    /// relative to. Defaults to the system clock.
    fn now(&self) -> std::time::SystemTime {
        SystemClock.now()
    }
}

/// Builds the token policy under test for the `token-policy` suite.
pub trait TokenPolicyFixture: Fixture {
    /// The application's types.
    type Types: OAuth2Types;

    /// The policy under test.
    fn token_policy(&self) -> &dyn TokenPolicy<Self::Types>;

    /// The fixture user.
    fn make_user(&self) -> <Self::Types as OAuth2Types>::User;

    /// The fixture client.
    fn make_client(&self) -> <Self::Types as OAuth2Types>::Client;

    /// The scope `value` names. Defaults to parsing it.
    fn make_scope(&self, value: &str) -> udibo_oauth2::scope::Scope {
        value.parse().expect("the fixture scope should parse")
    }

    /// A scope value the policy grants the fixture client. Defaults to
    /// `read`.
    fn supported_scope(&self) -> String {
        "read".to_owned()
    }

    /// The clock the policy reads. Defaults to the system clock.
    fn clock(&self) -> &dyn Clock {
        &SystemClock
    }
}

/// Builds the token generator under test for the `token-generator` suite.
pub trait TokenGeneratorFixture: Fixture {
    /// The application's types.
    type Types: OAuth2Types;

    /// The generator under test.
    fn token_generator(&self) -> &dyn TokenGenerator<Self::Types>;

    /// The fixture user.
    fn make_user(&self) -> <Self::Types as OAuth2Types>::User;

    /// The fixture client.
    fn make_client(&self) -> <Self::Types as OAuth2Types>::Client;
}

/// Runs a case to completion on the current thread. The suite macros call it
/// when given no test attribute; call it yourself to run a single case.
pub fn block_on<F: Future>(case: F) -> F::Output {
    futures_executor::block_on(case)
}

/// A random version 4 UUID, which a store with a `uuid` id column accepts.
#[cfg(any(feature = "identity", feature = "tenant"))]
pub(crate) fn uuid() -> String {
    let mut bytes = [0_u8; 16];
    udibo_oauth2::crypto::fill_random(&mut bytes);
    if let Some(byte) = bytes.get_mut(6) {
        *byte = (*byte & 0x0f) | 0x40;
    }
    if let Some(byte) = bytes.get_mut(8) {
        *byte = (*byte & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    for (index, byte) in bytes.iter().enumerate() {
        if matches!(index, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

/// Gives other futures a turn before continuing, on any runtime.
pub(crate) async fn yield_now() {
    let mut yielded = false;
    std::future::poll_fn(|cx: &mut Context<'_>| {
        if yielded {
            Poll::Ready(())
        } else {
            yielded = true;
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    })
    .await;
}

/// Waits `duration` without blocking the runtime: a helper thread wakes the
/// task when it has passed.
pub(crate) async fn sleep(duration: Duration) {
    let signal = Arc::new(Signal::default());
    let elapsed = signal.clone();
    std::thread::spawn(move || {
        std::thread::sleep(duration);
        elapsed.set(true);
    });
    signal.wait().await;
}

/// Runs `call` for each of [`CONCURRENT_CALLERS`] callers at once and
/// collects the results in caller order.
pub async fn race<'a, T, F>(call: impl Fn(usize) -> F) -> Vec<T>
where
    F: Future<Output = T> + 'a,
{
    futures_util::future::join_all((0..CONCURRENT_CALLERS).map(call)).await
}

#[doc(hidden)]
#[macro_export]
macro_rules! __contract_suite {
    ($module:ident, $suite:ident, ($fixture:ty), [$($case:ident),* $(,)?]) => {
        mod $module {
            #[allow(unused_imports, reason = "the fixture is named from the caller's scope")]
            use super::*;
            $(
                #[test]
                fn $case() {
                    $crate::contract::block_on(async {
                        let fixture = <$fixture as $crate::contract::Fixture>::new().await;
                        $crate::contract::$suite::$case(&fixture).await;
                    });
                }
            )*
        }
    };
    ($module:ident, $suite:ident, ($fixture:ty, $attribute:meta), [$($case:ident),* $(,)?]) => {
        mod $module {
            #[allow(unused_imports, reason = "the fixture is named from the caller's scope")]
            use super::*;
            $(
                #[$attribute]
                async fn $case() {
                    let fixture = <$fixture as $crate::contract::Fixture>::new().await;
                    $crate::contract::$suite::$case(&fixture).await;
                }
            )*
        }
    };
}

#[cfg(feature = "bff")]
pub use crate::run_session_store_contract_tests;
#[cfg(feature = "client")]
pub use crate::{run_auth_request_storage_contract_tests, run_discovery_cache_contract_tests};
pub use crate::{
    run_authorization_code_service_contract_tests, run_client_service_contract_tests,
    run_code_exchange_contract_tests, run_device_authorization_service_contract_tests,
    run_device_code_exchange_contract_tests, run_dpop_replay_store_contract_tests,
    run_dpop_token_storage_contract_tests, run_token_exchange_contract_tests,
    run_token_generator_contract_tests, run_token_policy_contract_tests,
    run_token_reader_contract_tests, run_token_rotation_contract_tests,
    run_token_store_contract_tests, run_user_service_contract_tests,
};
#[cfg(feature = "identity")]
pub use crate::{
    run_identity_user_store_contract_tests, run_listable_session_service_contract_tests,
    run_lockout_store_contract_tests, run_mfa_store_contract_tests, run_otp_store_contract_tests,
    run_passkey_challenge_store_contract_tests, run_passkey_store_contract_tests,
    run_rate_limit_store_contract_tests, run_revocable_session_service_contract_tests,
    run_token_flow_store_contract_tests,
};
#[cfg(feature = "tenant")]
pub use crate::{run_tenant_contract_tests, run_tenant_deregister_contract_tests};
#[cfg(feature = "identity")]
pub use identity_session::{
    ListableSessionServiceFixture, RevocableSessionServiceFixture, SessionState,
};
#[cfg(feature = "identity")]
pub use identity_user_store::{IdentityUserContractProfile, IdentityUserStoreFixture, ResetStep};
#[cfg(feature = "identity")]
pub use lockout_store::LockoutStoreFixture;
#[cfg(feature = "identity")]
pub use mfa_store::MfaStoreFixture;
#[cfg(feature = "identity")]
pub use otp_store::OtpStoreFixture;
#[cfg(feature = "identity")]
pub use passkey_store::{PasskeyChallengeStoreFixture, PasskeyStoreFixture};
#[cfg(feature = "identity")]
pub use rate_limit_store::RateLimitStoreFixture;
#[cfg(feature = "bff")]
pub use session_store::SessionStoreFixture;
#[cfg(feature = "tenant")]
pub use tenant::{
    TenantContractClient, TenantContractFixture, TenantContractGrant,
    TenantContractMachineClientOptions, TenantContractMachinePermission, TenantContractProfile,
    TenantContractSignInOptions, TenantContractSubject, TenantContractTokens,
    TenantDeregisterFixture,
};
#[cfg(feature = "identity")]
pub use token_flow_store::TokenFlowStoreFixture;

/// Closes every handle in `handles`, one after another.
pub(crate) async fn close_handles<T: OAuth2Types>(handles: Vec<Box<dyn StoreHandle<T>>>) {
    for handle in handles {
        handle.close().await;
    }
}
