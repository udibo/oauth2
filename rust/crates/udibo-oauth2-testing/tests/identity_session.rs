//! The `revocable-session-service` and `listable-session-service` suites
//! against an in-memory application store, and proof that their cases
//! reject stores with each known fault. TypeScript's `list-secret` fault has
//! no Rust form: `SessionSummary` has no field for secret material.
#![cfg(feature = "identity")]

use std::cmp::Reverse;
use std::future::Future;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Mutex, MutexGuard, PoisonError};

use futures_executor::block_on;
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::IdentityError;
use udibo_oauth2_identity::session::{
    ListableSessionService, RevocableSessionService, SessionSummary,
};
use udibo_oauth2_testing::contract::identity_session as cases;
use udibo_oauth2_testing::contract::{
    Fixture, ListableSessionServiceFixture, RevocableSessionServiceFixture, SessionState,
    run_listable_session_service_contract_tests, run_revocable_session_service_contract_tests,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fault {
    RevokeOwner,
    RevokeAdvisory,
    ListEnded,
    ListOrder,
}

fn uuid(sequence: u32) -> String {
    format!("019b0000-0000-7000-8000-{sequence:012}")
}

struct Row {
    user_id: String,
    summary: SessionSummary,
    state: SessionState,
}

struct Sessions {
    rows: Mutex<Vec<Row>>,
    fault: Option<Fault>,
}

impl Sessions {
    fn new(fault: Option<Fault>) -> Self {
        Self {
            rows: Mutex::new(Vec::new()),
            fault,
        }
    }

    fn rows(&self) -> MutexGuard<'_, Vec<Row>> {
        self.rows.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn revoke(&self, user_id: &str, keep: Option<&str>) -> u64 {
        let mut count = 0;
        for row in self.rows().iter_mut() {
            if (self.fault == Some(Fault::RevokeOwner) || row.user_id == user_id)
                && Some(row.summary.id.as_str()) != keep
                && row.state == SessionState::Live
            {
                if self.fault != Some(Fault::RevokeAdvisory) {
                    row.state = SessionState::Revoked;
                }
                count += 1;
            }
        }
        count
    }
}

#[async_trait]
impl RevocableSessionService for Sessions {
    async fn revoke_all_by_user(&self, user_id: &str) -> Result<u64, IdentityError> {
        Ok(self.revoke(user_id, None))
    }

    async fn revoke_others(
        &self,
        user_id: &str,
        keep_session_id: &str,
    ) -> Result<u64, IdentityError> {
        Ok(self.revoke(user_id, Some(keep_session_id)))
    }
}

#[async_trait]
impl ListableSessionService for Sessions {
    async fn list_by_user(&self, user_id: &str) -> Result<Vec<SessionSummary>, IdentityError> {
        let rows = self.rows();
        let mut list: Vec<SessionSummary> = rows
            .iter()
            .filter(|row| {
                row.user_id == user_id
                    && (self.fault == Some(Fault::ListEnded) || row.state == SessionState::Live)
            })
            .map(|row| row.summary.clone())
            .collect();
        if self.fault != Some(Fault::ListOrder) {
            list.sort_by_key(|summary| Reverse(summary.last_seen_at));
        }
        Ok(list)
    }
}

struct App(Sessions);

impl App {
    fn with_fault(fault: Option<Fault>) -> Self {
        Self(Sessions::new(fault))
    }
}

#[async_trait]
impl Fixture for App {
    async fn new() -> Self {
        Self::with_fault(None)
    }
}

#[async_trait]
impl RevocableSessionServiceFixture for App {
    fn revocable_session_service(&self) -> &dyn RevocableSessionService {
        &self.0
    }

    fn user_id(&self) -> String {
        uuid(1)
    }

    fn other_user_id(&self) -> String {
        uuid(2)
    }

    fn session_id(&self, sequence: u32) -> String {
        uuid(sequence + 100)
    }

    async fn add_session(&self, user_id: &str, summary: SessionSummary, state: SessionState) {
        self.0.rows().push(Row {
            user_id: user_id.to_owned(),
            summary,
            state,
        });
    }

    async fn is_live(&self, session_id: &str) -> bool {
        self.0
            .rows()
            .iter()
            .any(|row| row.summary.id == session_id && row.state == SessionState::Live)
    }
}

impl ListableSessionServiceFixture for App {
    fn listable_session_service(&self) -> &dyn ListableSessionService {
        &self.0
    }
}

run_revocable_session_service_contract_tests!(App);
run_listable_session_service_contract_tests!(App);

mod defaults {
    use super::*;

    struct Defaults(Sessions);

    #[async_trait]
    impl Fixture for Defaults {
        async fn new() -> Self {
            Self(Sessions::new(None))
        }
    }

    #[async_trait]
    impl RevocableSessionServiceFixture for Defaults {
        fn revocable_session_service(&self) -> &dyn RevocableSessionService {
            &self.0
        }

        async fn add_session(&self, user_id: &str, summary: SessionSummary, state: SessionState) {
            self.0.rows().push(Row {
                user_id: user_id.to_owned(),
                summary,
                state,
            });
        }

        async fn is_live(&self, session_id: &str) -> bool {
            self.0
                .rows()
                .iter()
                .any(|row| row.summary.id == session_id && row.state == SessionState::Live)
        }
    }

    impl ListableSessionServiceFixture for Defaults {
        fn listable_session_service(&self) -> &dyn ListableSessionService {
            &self.0
        }
    }

    run_revocable_session_service_contract_tests!(Defaults);
    run_listable_session_service_contract_tests!(Defaults, allow(dead_code));
}

fn failure<Fut: Future<Output = ()>>(case: Fut) -> String {
    let Err(payload) = catch_unwind(AssertUnwindSafe(|| block_on(case))) else {
        return String::new();
    };
    payload
        .downcast_ref::<String>()
        .cloned()
        .or_else(|| {
            payload
                .downcast_ref::<&str>()
                .map(|message| (*message).to_owned())
        })
        .unwrap_or_default()
}

#[test]
fn rejects_a_store_that_revokes_other_users_sessions() {
    let app = App::with_fault(Some(Fault::RevokeOwner));
    let message = failure(cases::revokes_all_of_the_users_sessions_once(&app));
    assert!(message.contains("and only theirs"), "{message}");
}

#[test]
fn rejects_a_store_whose_revocation_is_only_advisory() {
    let app = App::with_fault(Some(Fault::RevokeAdvisory));
    let message = failure(cases::revokes_all_of_the_users_sessions_once(&app));
    assert!(
        message.contains("revokes all of the selected user's sessions immediately"),
        "{message}"
    );
}

#[test]
fn rejects_a_store_that_lists_ended_sessions() {
    let app = App::with_fault(Some(Fault::ListEnded));
    let message = failure(cases::lists_only_the_owners_live_sessions_most_recent_first(&app));
    assert!(
        message.contains("lists must exclude foreign and ended sessions"),
        "{message}"
    );
}

#[test]
fn rejects_a_store_that_lists_out_of_order() {
    let app = App::with_fault(Some(Fault::ListOrder));
    let message = failure(cases::lists_only_the_owners_live_sessions_most_recent_first(&app));
    assert!(
        message.contains("lists must exclude foreign and ended sessions"),
        "{message}"
    );
}

#[test]
fn rejects_a_store_that_double_counts_concurrent_revocations() {
    let app = App::with_fault(Some(Fault::RevokeAdvisory));
    let message = failure(cases::does_not_double_count_concurrent_revocations(&app));
    assert!(
        message.contains("must not count a live session twice"),
        "{message}"
    );
}
