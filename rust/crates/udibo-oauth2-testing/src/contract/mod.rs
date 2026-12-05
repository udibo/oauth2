//! The store contract kit: the cases every implementation of a storage
//! trait must pass, each tagged with its id from `conformance/contracts/`.
//!
//! Implement [`ServicesFixture`] (and [`AuthorizationCodeFixture`] or
//! [`DeviceAuthorizationFixture`] for those suites) on a type that builds
//! fresh stores, then expand a suite's macro in a test file. Each case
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
//! `tests/memory_contracts.rs` for a complete fixture.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "contract cases are tests, and fail by panicking"
)]

pub mod authorization_code;
pub mod client;
pub mod device_authorization;
pub mod user;

use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::services::{
    AuthorizationCodeService, ClientService, DeviceAuthorizationService, UserService, async_trait,
};

/// How many callers a race case runs at once.
pub const CONCURRENT_CALLERS: usize = 8;

/// Builds fresh stores for each contract case and adds fixtures to them,
/// through whatever mechanism the application uses, since adding users and
/// clients is not part of the storage traits.
#[async_trait]
pub trait ServicesFixture: Send + Sync + Sized + 'static {
    /// The application's types.
    type Types: OAuth2Types;

    /// Fresh, empty stores. Each case gets its own; one case leaking state
    /// into another defeats the contract.
    async fn new() -> Self;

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
}

/// A [`ServicesFixture`] that also has the device authorization store under
/// test.
pub trait DeviceAuthorizationFixture: ServicesFixture {
    /// The device authorization store under test.
    fn device_authorization_service(&self) -> &dyn DeviceAuthorizationService<Self::Types>;
}

/// Runs a case to completion on the current thread. The suite macros call it
/// when given no test attribute; call it yourself to run a single case.
pub fn block_on<F: Future>(case: F) -> F::Output {
    futures_executor::block_on(case)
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
pub(crate) fn sleep(duration: Duration) -> impl Future<Output = ()> {
    Sleep {
        duration,
        started: None,
    }
}

struct Sleep {
    duration: Duration,
    started: Option<std::sync::Arc<std::sync::atomic::AtomicBool>>,
}

impl Future for Sleep {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        use std::sync::atomic::Ordering;
        match &self.started {
            Some(done) if done.load(Ordering::Acquire) => Poll::Ready(()),
            Some(_) => Poll::Pending,
            None => {
                let done = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
                let (flag, waker, duration) = (done.clone(), cx.waker().clone(), self.duration);
                std::thread::spawn(move || {
                    std::thread::sleep(duration);
                    flag.store(true, Ordering::Release);
                    waker.wake();
                });
                self.started = Some(done);
                Poll::Pending
            }
        }
    }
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
                        let fixture = <$fixture as $crate::contract::ServicesFixture>::new().await;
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
                    let fixture = <$fixture as $crate::contract::ServicesFixture>::new().await;
                    $crate::contract::$suite::$case(&fixture).await;
                }
            )*
        }
    };
}

pub use crate::{
    run_authorization_code_service_contract_tests, run_client_service_contract_tests,
    run_device_authorization_service_contract_tests, run_user_service_contract_tests,
};
