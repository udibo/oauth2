//! The `revocable-session-service` and `listable-session-service` suites
//! (`conformance/contracts/revocable-session-service.yaml` and
//! `listable-session-service.yaml`): an application's own session storage
//! revokes a user's sessions immediately, counts each one once, and lists
//! only the owner's live sessions, most recently active first.
//!
//! These are the identity crate's session traits, distinct from a BFF's
//! session store.

use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::{Clock, SystemClock};
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::session::{
    ListableSessionService, RevocableSessionService, SessionSummary,
};

use super::Fixture;

/// The state of a session the suite seeds; the fixture translates it into
/// its own storage fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum SessionState {
    /// The application still accepts the session.
    Live,
    /// The session was revoked.
    Revoked,
    /// The session passed its absolute expiry.
    Expired,
    /// The session passed its idle timeout.
    IdleTimedOut,
}

/// Builds the service under test for the `revocable-session-service` suite
/// and seeds the sessions it acts on, since adding a session is not part of
/// the trait.
#[async_trait]
pub trait RevocableSessionServiceFixture: Fixture {
    /// The service under test.
    fn revocable_session_service(&self) -> &dyn RevocableSessionService;

    /// An existing user, in the application's id format.
    fn user_id(&self) -> String {
        "user-1".to_owned()
    }

    /// A second existing user, distinct from [`user_id`](Self::user_id),
    /// whose sessions must survive operations on the first.
    fn other_user_id(&self) -> String {
        "user-2".to_owned()
    }

    /// A stable, distinct, non-secret session id for `sequence` (1 to 7 and
    /// 99), in the application's id format.
    fn session_id(&self, sequence: u32) -> String {
        format!("session-{sequence}")
    }

    /// Seeds one session owned by `user_id`, with `summary` and `state`.
    async fn add_session(&self, user_id: &str, summary: SessionSummary, state: SessionState);

    /// Whether the application would still accept the session now.
    async fn is_live(&self, session_id: &str) -> bool;

    /// The time the suite builds session timestamps from. Defaults to the
    /// system clock; pass the store's own clock when it has one.
    fn now(&self) -> SystemTime {
        SystemClock.now()
    }
}

/// Builds the service under test for the `listable-session-service` suite:
/// one service that both lists and revokes the same stored sessions.
pub trait ListableSessionServiceFixture: RevocableSessionServiceFixture {
    /// The service under test.
    fn listable_session_service(&self) -> &dyn ListableSessionService;
}

/// Expands to one test per `revocable-session-service` case, in a module
/// named `revocable_session_service_contract`, against a fresh fixture from
/// `$fixture`, a [`RevocableSessionServiceFixture`]. A second argument, such
/// as `tokio::test`, makes each case an `async fn` under that attribute.
#[macro_export]
macro_rules! run_revocable_session_service_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            revocable_session_service_contract,
            identity_session,
            ($fixture $(, $attribute)?),
            [
                reports_zero_for_users_without_sessions,
                revokes_all_of_the_users_sessions_once,
                keeps_only_the_selected_current_session,
                foreign_keep_session_id_cannot_exempt_the_users_sessions,
                does_not_double_count_concurrent_revocations,
            ]
        );
    };
}

/// Expands to one test per `listable-session-service` case, in a module
/// named `listable_session_service_contract`, against a fresh fixture from
/// `$fixture`, a [`ListableSessionServiceFixture`]. Run
/// [`run_revocable_session_service_contract_tests!`] as well for the whole
/// contract. A second argument, such as `tokio::test`, makes each case an
/// `async fn` under that attribute.
#[macro_export]
macro_rules! run_listable_session_service_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            listable_session_service_contract,
            identity_session,
            ($fixture $(, $attribute)?),
            [
                lists_nothing_for_a_user_without_live_sessions,
                lists_only_the_owners_live_sessions_most_recent_first,
                drops_revoked_sessions_from_the_list_immediately,
            ]
        );
    };
}

const SECOND: Duration = Duration::from_secs(1);

fn summary(now: SystemTime, id: String, idle: Duration) -> SessionSummary {
    SessionSummary::new(id, now - 60 * SECOND, now - idle)
}

async fn add_live<F: RevocableSessionServiceFixture>(fixture: &F, user_id: &str, sequence: u32) {
    let id = fixture.session_id(sequence);
    fixture
        .add_session(
            user_id,
            summary(fixture.now(), id, 30 * SECOND),
            SessionState::Live,
        )
        .await;
}

async fn seed<F: RevocableSessionServiceFixture>(fixture: &F) {
    let user = fixture.user_id();
    for sequence in 1..=3 {
        add_live(fixture, &user, sequence).await;
    }
    add_live(fixture, &fixture.other_user_id(), 4).await;
}

async fn revoke_all<F: RevocableSessionServiceFixture>(fixture: &F, user_id: &str) -> u64 {
    fixture
        .revocable_session_service()
        .revoke_all_by_user(user_id)
        .await
        .unwrap()
}

async fn revoke_others<F: RevocableSessionServiceFixture>(
    fixture: &F,
    user_id: &str,
    keep: u32,
) -> u64 {
    fixture
        .revocable_session_service()
        .revoke_others(user_id, &fixture.session_id(keep))
        .await
        .unwrap()
}

async fn assert_live<F: RevocableSessionServiceFixture>(fixture: &F, live: &[u32], ended: &[u32]) {
    for &sequence in live {
        assert!(
            fixture.is_live(&fixture.session_id(sequence)).await,
            "session {sequence} must stay live"
        );
    }
    for &sequence in ended {
        assert!(
            !fixture.is_live(&fixture.session_id(sequence)).await,
            "revokes all of the selected user's sessions immediately: \
             session {sequence} is still live"
        );
    }
}

async fn listed<F: ListableSessionServiceFixture>(fixture: &F, user_id: &str) -> Vec<String> {
    fixture
        .listable_session_service()
        .list_by_user(user_id)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.id)
        .collect()
}

fn ids<F: RevocableSessionServiceFixture>(fixture: &F, sequences: &[u32]) -> Vec<String> {
    sequences
        .iter()
        .map(|&sequence| fixture.session_id(sequence))
        .collect()
}

fn check_owners<F: RevocableSessionServiceFixture>(fixture: &F) {
    assert_ne!(
        fixture.user_id(),
        fixture.other_user_id(),
        "session fixture owners must be distinct"
    );
}

/// Reports zero for users without sessions.
/// [contract:revocable-session-service/reports-zero-users-without-sessions]
pub async fn reports_zero_for_users_without_sessions<F: RevocableSessionServiceFixture>(
    fixture: &F,
) {
    check_owners(fixture);
    let user = fixture.user_id();
    assert_eq!(revoke_all(fixture, &user).await, 0);
    assert_eq!(revoke_others(fixture, &user, 99).await, 0);
}

/// Revokes all of the selected user's sessions immediately and only once.
/// [contract:revocable-session-service/revokes-all-selected-users-sessions]
pub async fn revokes_all_of_the_users_sessions_once<F: RevocableSessionServiceFixture>(
    fixture: &F,
) {
    check_owners(fixture);
    seed(fixture).await;
    let user = fixture.user_id();
    assert_eq!(
        revoke_all(fixture, &user).await,
        3,
        "revokes all of the selected user's sessions, and only theirs"
    );
    assert_live(fixture, &[4], &[1, 2, 3]).await;
    assert_eq!(revoke_all(fixture, &user).await, 0);
}

/// Keeps only the selected current session and preserves another user's
/// sessions.
/// [contract:revocable-session-service/keeps-only-selected-current-session]
pub async fn keeps_only_the_selected_current_session<F: RevocableSessionServiceFixture>(
    fixture: &F,
) {
    check_owners(fixture);
    seed(fixture).await;
    let user = fixture.user_id();
    assert_eq!(revoke_others(fixture, &user, 2).await, 2);
    assert_live(fixture, &[2, 4], &[1, 3]).await;
    assert_eq!(revoke_others(fixture, &user, 2).await, 0);
}

/// A foreign `keep_session_id` cannot exempt the selected user's sessions.
/// [contract:revocable-session-service/foreign-keepsessionid-cannot-exempt-selected]
pub async fn foreign_keep_session_id_cannot_exempt_the_users_sessions<
    F: RevocableSessionServiceFixture,
>(
    fixture: &F,
) {
    check_owners(fixture);
    seed(fixture).await;
    assert_eq!(revoke_others(fixture, &fixture.user_id(), 4).await, 3);
    assert_live(fixture, &[4], &[1, 2, 3]).await;
}

/// Does not double-count concurrent revocations.
/// [contract:revocable-session-service/does-not-double-count-concurrent]
pub async fn does_not_double_count_concurrent_revocations<F: RevocableSessionServiceFixture>(
    fixture: &F,
) {
    check_owners(fixture);
    seed(fixture).await;
    let user = fixture.user_id();
    let counts = futures_util::future::join_all((0..8).map(|_| revoke_all(fixture, &user))).await;
    assert_eq!(
        counts.iter().sum::<u64>(),
        3,
        "concurrent revocation counts must not count a live session twice"
    );
    assert_live(fixture, &[4], &[1, 2, 3]).await;
}

/// Returns an empty list for a user without live sessions.
/// [contract:listable-session-service/returns-empty-list-user-without]
pub async fn lists_nothing_for_a_user_without_live_sessions<F: ListableSessionServiceFixture>(
    fixture: &F,
) {
    check_owners(fixture);
    assert_eq!(
        listed(fixture, &fixture.user_id()).await,
        Vec::<String>::new()
    );
}

/// Lists only the owner's live sessions in most-recently-active order.
/// [contract:listable-session-service/lists-only-owners-live-sessions]
pub async fn lists_only_the_owners_live_sessions_most_recent_first<
    F: ListableSessionServiceFixture,
>(
    fixture: &F,
) {
    check_owners(fixture);
    let now = fixture.now();
    let user = fixture.user_id();
    let oldest = summary(now, fixture.session_id(1), 30 * SECOND);
    let mut newest = summary(now, fixture.session_id(2), SECOND);
    newest.user_agent = Some("contract-browser".to_owned());
    newest.location = Some("Example City, US".to_owned());
    let middle = summary(now, fixture.session_id(3), 2 * SECOND);
    for value in [&oldest, &newest, &middle] {
        fixture
            .add_session(&user, value.clone(), SessionState::Live)
            .await;
    }
    for (sequence, state) in [
        (5, SessionState::Revoked),
        (6, SessionState::Expired),
        (7, SessionState::IdleTimedOut),
    ] {
        let ended = summary(now, fixture.session_id(sequence), 30 * SECOND);
        fixture.add_session(&user, ended, state).await;
    }
    add_live(fixture, &fixture.other_user_id(), 4).await;
    let rows = fixture
        .listable_session_service()
        .list_by_user(&user)
        .await
        .unwrap();
    assert_eq!(
        rows.iter().map(|row| row.id.clone()).collect::<Vec<_>>(),
        ids(fixture, &[2, 3, 1]),
        "lists must exclude foreign and ended sessions and sort by last activity"
    );
    for (row, expected) in rows.iter().zip([&newest, &middle, &oldest]) {
        assert_eq!(row.created_at, expected.created_at);
        assert_eq!(row.last_seen_at, expected.last_seen_at);
        if row.user_agent.is_some() {
            assert_eq!(row.user_agent, expected.user_agent);
        }
        if row.location.is_some() {
            assert_eq!(row.location, expected.location);
        }
    }
    assert_eq!(
        listed(fixture, &fixture.other_user_id()).await,
        ids(fixture, &[4])
    );
}

/// Removes revoked sessions from the authoritative list immediately.
/// [contract:listable-session-service/removes-revoked-sessions-from-authoritative]
pub async fn drops_revoked_sessions_from_the_list_immediately<F: ListableSessionServiceFixture>(
    fixture: &F,
) {
    check_owners(fixture);
    let user = fixture.user_id();
    add_live(fixture, &user, 1).await;
    add_live(fixture, &user, 2).await;
    add_live(fixture, &fixture.other_user_id(), 4).await;
    assert_eq!(revoke_others(fixture, &user, 1).await, 1);
    assert_eq!(listed(fixture, &user).await, ids(fixture, &[1]));
    assert!(!fixture.is_live(&fixture.session_id(2)).await);
    assert_eq!(revoke_all(fixture, &user).await, 1);
    assert_eq!(listed(fixture, &user).await, Vec::<String>::new());
    assert_eq!(
        listed(fixture, &fixture.other_user_id()).await,
        ids(fixture, &[4])
    );
}
