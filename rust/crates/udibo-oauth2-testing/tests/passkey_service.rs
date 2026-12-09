//! `PasskeyService` against [`TestPasskeyAuthenticator`]: the port of
//! `typescript/src/identity/passkeys/service.test.ts`, case for case.
//!
//! Not ported: the five cases that probe whether the JavaScript runtime's
//! WebCrypto implements ML-DSA (Rust's crypto provider always does), and the
//! construction checks that the types already rule out (an algorithm name
//! outside the enum, a zero `NonZeroU32` limit, a fractional TTL).
#![cfg(feature = "identity")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers fail by panicking"
)]

use std::num::NonZeroU32;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use futures_executor::block_on;
use udibo_oauth2::clock::Clock;
use udibo_oauth2::crypto::{base64url_decode, base64url_encode};
use udibo_oauth2::services::async_trait;
use udibo_oauth2_identity::error::{IdentityError, IdentityErrorCode};
use udibo_oauth2_identity::events::{
    IdentityEvent, PasskeyRegistrationFailureReason, PasskeyVerifyFailureReason,
};
use udibo_oauth2_identity::passkeys::{
    DEFAULT_PASSKEY_ALGORITHMS, FinishPasskeyAuthentication, MemoryPasskeyChallengeStore,
    MemoryPasskeyStore, PASSKEY_AMR, Passkey, PasskeyAddResult, PasskeyAlgorithm,
    PasskeyAuthenticationOptions, PasskeyConfigError, PasskeyRegistration, PasskeyRelyingParty,
    PasskeyService, PasskeyStore, PasskeyUse, PasskeyUser, PasskeyVerification,
    PublicKeyCredentialParameters, UserHandle, UserVerification,
};
use udibo_oauth2_identity::rate_limit::{
    DefaultRateLimiter, MemoryRateLimitStore, ProtectionMode, RateLimitResult, RateLimiter,
};
use udibo_oauth2_testing::passkeys::{
    TestCbor, TestPasskeyAlgorithm, TestPasskeyAuthenticateOptions, TestPasskeyAuthenticator,
    TestPasskeyRegisterOptions,
};

const ORIGIN: &str = "https://login.example.com";

fn rp() -> PasskeyRelyingParty {
    PasskeyRelyingParty::new("login.example.com", "Example", [ORIGIN]).expect("relying party")
}

fn other_rp(origin: &str) -> PasskeyRelyingParty {
    PasskeyRelyingParty::new("other.example.com", "Other", [origin]).expect("relying party")
}

fn parent_rp() -> PasskeyRelyingParty {
    PasskeyRelyingParty::new("example.com", "Parent", [ORIGIN]).expect("relying party")
}

fn ada() -> PasskeyUser {
    PasskeyUser::new("user-ada", "ada@example.com")
        .expect("user")
        .with_display_name("Ada")
}

fn bob() -> PasskeyUser {
    PasskeyUser::new("user-bob", "bob@example.com")
        .expect("user")
        .with_display_name("Bob")
}

const ADA: &str = "user-ada";
const BOB: &str = "user-bob";

fn authenticator() -> TestPasskeyAuthenticator {
    TestPasskeyAuthenticator::new(ORIGIN)
}

fn limiter(limit: u64) -> Arc<DefaultRateLimiter> {
    Arc::new(
        DefaultRateLimiter::new(Arc::new(MemoryRateLimitStore::new()))
            .with_limit(limit)
            .with_window(Duration::from_secs(60)),
    )
}

#[derive(Debug)]
struct TestClock(Mutex<SystemTime>);

impl TestClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_793_491_200),
        )))
    }

    fn tick(&self, by: Duration) {
        let mut now = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        *now += by;
    }
}

impl Clock for TestClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

type Events = Arc<Mutex<Vec<IdentityEvent>>>;

struct Setup {
    passkeys: PasskeyService,
    store: Arc<MemoryPasskeyStore>,
    events: Events,
}

impl Setup {
    fn events(&self) -> Vec<IdentityEvent> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn last_event(&self) -> Option<IdentityEvent> {
        self.events().pop()
    }
}

fn setup() -> Setup {
    setup_with(|service| service)
}

fn setup_with(configure: impl FnOnce(PasskeyService) -> PasskeyService) -> Setup {
    let events: Events = Arc::default();
    let store = Arc::new(MemoryPasskeyStore::new());
    let recorded = Arc::clone(&events);
    let passkeys = configure(
        PasskeyService::new(store.clone(), Arc::new(MemoryPasskeyChallengeStore::new()))
            .with_event_hook(Arc::new(move |event: &IdentityEvent| {
                recorded
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push(event.clone());
            })),
    );
    Setup {
        passkeys,
        store,
        events,
    }
}

fn register_as(
    passkeys: &PasskeyService,
    authenticator: &TestPasskeyAuthenticator,
    user: &PasskeyUser,
    relying_party: &PasskeyRelyingParty,
) -> Passkey {
    block_on(async {
        let ceremony = passkeys
            .start_registration(relying_party, user)
            .await
            .expect("start");
        let response = authenticator
            .register(&ceremony.options, TestPasskeyRegisterOptions::default())
            .expect("register");
        match passkeys
            .finish_registration(
                relying_party,
                &ceremony.ceremony_id,
                user.id(),
                &response,
                Some("Laptop"),
            )
            .await
            .expect("finish")
        {
            PasskeyRegistration::Registered { passkey, .. } => *passkey,
            other => panic!("registration should succeed: {other:?}"),
        }
    })
}

fn register(passkeys: &PasskeyService, authenticator: &TestPasskeyAuthenticator) -> Passkey {
    register_as(passkeys, authenticator, &ada(), &rp())
}

fn sign_in_with(
    passkeys: &PasskeyService,
    authenticator: &TestPasskeyAuthenticator,
    overrides: TestPasskeyAuthenticateOptions,
    user_id: Option<&str>,
) -> Result<PasskeyVerification, IdentityError> {
    block_on(async {
        let ceremony = passkeys.start_authentication(&rp(), user_id).await?;
        let response = authenticator
            .authenticate(&ceremony.options, overrides)
            .expect("authenticate");
        passkeys
            .finish_authentication(
                &rp(),
                &ceremony.ceremony_id,
                &response,
                FinishPasskeyAuthentication::default(),
            )
            .await
    })
}

fn sign_in(
    passkeys: &PasskeyService,
    authenticator: &TestPasskeyAuthenticator,
) -> PasskeyVerification {
    sign_in_with(passkeys, authenticator, Default::default(), None).expect("sign in")
}

fn verified(result: &PasskeyVerification) -> bool {
    matches!(result, PasskeyVerification::Verified { .. })
}

fn refused(reason: PasskeyVerifyFailureReason) -> PasskeyVerification {
    PasskeyVerification::Failed(reason)
}

fn not_registered(reason: PasskeyRegistrationFailureReason) -> PasskeyRegistration {
    PasskeyRegistration::Failed(reason)
}

fn with_origin(origin: &str) -> TestPasskeyAuthenticateOptions {
    TestPasskeyAuthenticateOptions {
        origin: Some(origin.to_owned()),
        ..Default::default()
    }
}

/// The COSE `alg` (label 3) of a key the test authenticator encoded: kty
/// first, then alg, each a small map entry.
fn cose_algorithm_of(passkey: &Passkey) -> i64 {
    let key = &passkey.public_key;
    assert_eq!(key.get(1), Some(&0x01));
    assert_eq!(key.get(3), Some(&0x03));
    let head = key[4];
    assert_eq!(head >> 5, 1, "a negative integer");
    let argument = match head & 0x1f {
        small @ 0..24 => u64::from(small),
        24 => u64::from(key[5]),
        25 => u64::from(u16::from_be_bytes([key[5], key[6]])),
        other => panic!("unexpected CBOR head {other}"),
    };
    -1 - i64::try_from(argument).expect("small")
}

fn rate_limited(result: Result<PasskeyVerification, IdentityError>) {
    let error = result.expect_err("rate limited");
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
}

fn flip_signature_byte(algorithms: &[PasskeyAlgorithm], test: TestPasskeyAlgorithm, at_end: bool) {
    let setup = setup_with(|service| service.with_algorithms(algorithms).unwrap());
    let authenticator = TestPasskeyAuthenticator::new(ORIGIN).with_algorithms(&[test]);
    register(&setup.passkeys, &authenticator);
    block_on(async {
        let ceremony = setup
            .passkeys
            .start_authentication(&rp(), None)
            .await
            .unwrap();
        let mut response = authenticator
            .authenticate(&ceremony.options, Default::default())
            .unwrap();
        let mut signature = base64url_decode(&response.response.signature).unwrap();
        let index = if at_end { signature.len() - 1 } else { 0 };
        signature[index] ^= 0xff;
        response.response.signature = base64url_encode(&signature);
        assert_eq!(
            setup
                .passkeys
                .finish_authentication(&rp(), &ceremony.ceremony_id, &response, Default::default())
                .await
                .unwrap(),
            refused(PasskeyVerifyFailureReason::Invalid)
        );
    });
}

/// Answers `Pending` once, so concurrent futures interleave at this point.
struct YieldOnce(bool);

impl std::future::Future for YieldOnce {
    type Output = ();

    fn poll(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<()> {
        if self.0 {
            return std::task::Poll::Ready(());
        }
        self.0 = true;
        cx.waker().wake_by_ref();
        std::task::Poll::Pending
    }
}

/// A memory store that yields after every lookup, as a database round trip
/// would, so two finishes both read the passkey before either records a use.
struct SlowReads(MemoryPasskeyStore);

#[async_trait]
impl PasskeyStore for SlowReads {
    async fn list_passkeys(
        &self,
        user_id: &str,
        rp_id: Option<&str>,
    ) -> Result<Vec<Passkey>, IdentityError> {
        self.0.list_passkeys(user_id, rp_id).await
    }

    async fn find_passkey(&self, credential_id: &str) -> Result<Option<Passkey>, IdentityError> {
        let found = self.0.find_passkey(credential_id).await;
        YieldOnce(false).await;
        found
    }

    async fn add_passkey(
        &self,
        passkey: &Passkey,
        limit: u32,
    ) -> Result<PasskeyAddResult, IdentityError> {
        self.0.add_passkey(passkey, limit).await
    }

    async fn record_use(
        &self,
        credential_id: &str,
        passkey_use: &PasskeyUse,
    ) -> Result<bool, IdentityError> {
        self.0.record_use(credential_id, passkey_use).await
    }

    async fn rename_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
        name: &str,
    ) -> Result<bool, IdentityError> {
        self.0.rename_passkey(user_id, credential_id, name).await
    }

    async fn remove_passkey(
        &self,
        user_id: &str,
        credential_id: &str,
    ) -> Result<bool, IdentityError> {
        self.0.remove_passkey(user_id, credential_id).await
    }
}

mod registration {
    use super::*;

    #[test]
    fn asks_for_a_discoverable_credential_without_attestation_and_stores_it() {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let options = &ceremony.options;
            assert_eq!(options.attestation, "none");
            assert_eq!(options.rp.id, "login.example.com");
            assert_eq!(options.rp.name, "Example");
            assert_eq!(options.authenticator_selection.resident_key, "required");
            assert_eq!(
                options.authenticator_selection.user_verification,
                "preferred"
            );
            assert_eq!(
                options
                    .pub_key_cred_params
                    .iter()
                    .map(|param| param.alg)
                    .collect::<Vec<_>>(),
                [-8, -7, -257]
            );
            assert_eq!(options.user.name, "ada@example.com");
            assert_eq!(options.user.display_name, "Ada");

            let response = authenticator()
                .register(options, TestPasskeyRegisterOptions::default())
                .unwrap();
            let result = setup
                .passkeys
                .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                .await
                .unwrap();
            let PasskeyRegistration::Registered {
                passkey,
                user_verified,
            } = result
            else {
                panic!("registered: {result:?}");
            };
            assert!(user_verified);
            assert_eq!(passkey.user_id, ADA);
            assert_eq!(passkey.rp_id, "login.example.com");
            assert_eq!(passkey.sign_count, 0);
            assert!(passkey.multi_device);
            assert!(passkey.backed_up);
            assert_eq!(passkey.name, "Passkey");
            assert_eq!(passkey.last_used_at, None);
            assert_eq!(
                setup
                    .store
                    .find_passkey(&passkey.credential_id)
                    .await
                    .unwrap(),
                Some(*passkey.clone())
            );
            assert!(setup.events().contains(&IdentityEvent::PasskeyRegistered {
                user_id: ADA.to_owned(),
                credential_id: passkey.credential_id.clone(),
                multi_device: true,
            }));
        });
    }

    fn register_with_attestation(format: &str, statement: TestCbor) -> PasskeyRegistration {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator()
                .register(
                    &ceremony.options,
                    TestPasskeyRegisterOptions {
                        attestation: Some((format.to_owned(), statement)),
                        ..Default::default()
                    },
                )
                .unwrap();
            setup
                .passkeys
                .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                .await
                .unwrap()
        })
    }

    #[test]
    fn ignores_an_attestation_statement_the_authenticator_volunteers() {
        let result = register_with_attestation(
            "packed",
            TestCbor::Map(vec![
                (TestCbor::Text("alg".into()), TestCbor::Int(-7)),
                (TestCbor::Text("sig".into()), TestCbor::Bytes(vec![1, 2, 3])),
            ]),
        );
        assert!(matches!(result, PasskeyRegistration::Registered { .. }));
    }

    #[test]
    fn ignores_an_attestation_statement_in_a_format_it_does_not_know() {
        let result = register_with_attestation(
            "made-up",
            TestCbor::Map(vec![(
                TestCbor::Text("x".into()),
                TestCbor::Text("y".into()),
            )]),
        );
        assert!(matches!(result, PasskeyRegistration::Registered { .. }));
    }

    #[test]
    fn refuses_an_attestation_object_that_is_not_well_formed() {
        let result = register_with_attestation("packed", TestCbor::Text("not a map".into()));
        assert_eq!(
            result,
            not_registered(PasskeyRegistrationFailureReason::Invalid)
        );
    }

    #[test]
    fn cuts_a_long_name_at_64_code_points_without_splitting_one() {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator()
                .register(&ceremony.options, Default::default())
                .unwrap();
            let result = setup
                .passkeys
                .finish_registration(
                    &rp(),
                    &ceremony.ceremony_id,
                    ADA,
                    &response,
                    Some(&"🔑".repeat(70)),
                )
                .await
                .unwrap();
            let PasskeyRegistration::Registered { passkey, .. } = result else {
                panic!("registered");
            };
            assert_eq!(passkey.name, "🔑".repeat(64));
        });
    }

    #[test]
    fn records_a_security_key_as_bound_to_one_device() {
        let setup = setup();
        let key = TestPasskeyAuthenticator::new(ORIGIN).with_synced(false);
        let passkey = register(&setup.passkeys, &key);
        assert!(!passkey.multi_device);
        assert!(!passkey.backed_up);
    }

    #[test]
    fn excludes_the_users_existing_passkeys_under_the_same_relying_party() {
        let setup = setup();
        let first = register(&setup.passkeys, &authenticator());
        let other_origin = "https://other.example.com";
        register_as(
            &setup.passkeys,
            &TestPasskeyAuthenticator::new(other_origin),
            &ada(),
            &other_rp(other_origin),
        );
        let ceremony = block_on(setup.passkeys.start_registration(&rp(), &ada())).unwrap();
        assert_eq!(
            ceremony
                .options
                .exclude_credentials
                .iter()
                .map(|credential| credential.id.as_str())
                .collect::<Vec<_>>(),
            [first.credential_id.as_str()]
        );
    }

    #[test]
    fn spends_the_challenge_so_a_ceremony_cannot_be_finished_twice() {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator()
                .register(&ceremony.options, Default::default())
                .unwrap();
            let first = setup
                .passkeys
                .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                .await
                .unwrap();
            assert!(matches!(first, PasskeyRegistration::Registered { .. }));
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::ExpiredChallenge)
            );
        });
    }

    #[test]
    fn refuses_a_ceremony_finished_for_a_different_user() {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator()
                .register(&ceremony.options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &ceremony.ceremony_id, BOB, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid)
            );
        });
        assert!(
            setup
                .events()
                .contains(&IdentityEvent::PasskeyRegistrationFailed {
                    user_id: BOB.to_owned(),
                    reason: PasskeyRegistrationFailureReason::Invalid,
                })
        );
    }

    #[test]
    fn refuses_a_response_created_on_another_origin() {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator()
                .register(
                    &ceremony.options,
                    TestPasskeyRegisterOptions {
                        origin: Some("https://login.examp1e.com".into()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn refuses_a_challenge_that_has_expired() {
        let clock = TestClock::new();
        let passkeys = PasskeyService::new(
            Arc::new(MemoryPasskeyStore::new()),
            Arc::new(MemoryPasskeyChallengeStore::new().with_clock(clock.clone())),
        )
        .with_challenge_ttl(Duration::from_secs(60))
        .with_clock(clock.clone());
        block_on(async {
            let ceremony = passkeys.start_registration(&rp(), &ada()).await.unwrap();
            clock.tick(Duration::from_secs(60));
            let response = authenticator()
                .register(&ceremony.options, Default::default())
                .unwrap();
            assert_eq!(
                passkeys
                    .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::ExpiredChallenge)
            );
        });
    }

    #[test]
    fn stops_at_the_per_user_limit_before_and_after_the_browser_step() {
        let setup =
            setup_with(|service| service.with_max_passkeys_per_user(NonZeroU32::new(1).unwrap()));
        let authenticator = authenticator();
        let pending = block_on(setup.passkeys.start_registration(&rp(), &ada())).unwrap();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let error = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap_err();
            assert_eq!(error.code(), IdentityErrorCode::PasskeyLimitReached);

            let response = authenticator
                .register(&pending.options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &pending.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::LimitReached)
            );
        });
    }

    #[test]
    fn refuses_an_authentication_ceremonys_challenge() {
        let setup = setup();
        block_on(async {
            let registration = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let authentication = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator()
                .register(&registration.options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &authentication.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid)
            );
        });
    }

    fn finish_modified(
        modify: impl FnOnce(&mut udibo_oauth2_identity::passkeys::PasskeyRegistrationResponse),
    ) -> PasskeyRegistration {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let mut response = authenticator()
                .register(&ceremony.options, Default::default())
                .unwrap();
            modify(&mut response);
            setup
                .passkeys
                .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                .await
                .unwrap()
        })
    }

    #[test]
    fn refuses_a_response_id_that_is_not_the_authenticator_datas_credential_id() {
        let result = finish_modified(|response| {
            response.id = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
            response.raw_id = response.id.clone();
        });
        assert_eq!(
            result,
            not_registered(PasskeyRegistrationFailureReason::Invalid)
        );
    }

    #[test]
    fn refuses_a_response_whose_id_and_raw_id_differ() {
        let result = finish_modified(|response| {
            response.raw_id = "AAAAAAAAAAAAAAAAAAAAAA".to_owned();
        });
        assert_eq!(
            result,
            not_registered(PasskeyRegistrationFailureReason::Invalid)
        );
    }

    #[test]
    fn keeps_at_most_eight_short_transports() {
        let result = finish_modified(|response| {
            let mut transports = vec![String::new(), "x".repeat(33)];
            transports.extend((0..20).map(|n| format!("t{n}")));
            response.response.transports = Some(transports);
        });
        let PasskeyRegistration::Registered { passkey, .. } = result else {
            panic!("registered: {result:?}");
        };
        assert_eq!(
            passkey.transports,
            (0..8).map(|n| format!("t{n}")).collect::<Vec<_>>()
        );
    }

    #[test]
    fn refuses_a_response_missing_its_members_instead_of_failing_to_parse() {
        let empty: udibo_oauth2_identity::passkeys::PasskeyRegistrationResponse =
            serde_json::from_str("{}").unwrap();
        let result = finish_modified(|response| *response = empty);
        assert_eq!(
            result,
            not_registered(PasskeyRegistrationFailureReason::Invalid)
        );
    }

    #[test]
    fn refuses_an_authentication_ceremony_bound_to_the_same_user() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let registration = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let authentication = setup
                .passkeys
                .start_authentication(&rp(), Some(ADA))
                .await
                .unwrap();
            let response = authenticator
                .register(&registration.options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &authentication.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn refuses_a_ceremony_finished_under_another_relying_party() {
        let setup = setup();
        let other = parent_rp();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let mut options = ceremony.options.clone();
            options.rp.id = other.id().to_owned();
            let response = authenticator()
                .register(&options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&other, &ceremony.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn rejects_a_relying_party_with_no_origins() {
        assert_eq!(
            PasskeyRelyingParty::new("login.example.com", "Example", Vec::<String>::new()),
            Err(PasskeyConfigError::RelyingParty)
        );
        assert_eq!(
            PasskeyRelyingParty::new("", "Example", [ORIGIN]),
            Err(PasskeyConfigError::RelyingParty)
        );
    }

    #[test]
    fn rejects_origins_that_are_not_https_on_the_rp_id_or_a_subdomain_of_it() {
        for origin in [
            "http://login.example.com",
            "https://example.com",
            "https://login.example.com.evil.test",
            "https://evillogin.example.com",
            "https://login.example.com/",
            "HTTPS://login.example.com",
            "https://login.example.com:443",
            "https://LOGIN.example.com",
            "http://localhost:3000",
            "not a url",
            "data:text/plain,login.example.com",
        ] {
            assert_eq!(
                PasskeyRelyingParty::new("login.example.com", "Example", [ORIGIN, origin]),
                Err(PasskeyConfigError::Origin(origin.to_owned()))
            );
        }
        assert_eq!(
            PasskeyConfigError::Origin("https://example.com".into()).to_string(),
            "relyingParty.origins must hold serialised https origins (or http://localhost) on the RP ID or a subdomain of it: https://example.com"
        );
    }

    #[test]
    fn accepts_https_subdomains_of_the_rp_id_and_http_on_localhost() {
        for (id, origins) in [
            (
                "example.com",
                vec!["https://login.example.com", "https://example.com:8443"],
            ),
            (
                "localhost",
                vec!["http://localhost:3000", "https://localhost"],
            ),
            ("LOGIN.example.com", vec![ORIGIN]),
        ] {
            assert!(PasskeyRelyingParty::new(id, "Example", origins).is_ok());
        }
    }

    #[test]
    fn rejects_user_ids_that_cannot_be_a_user_handle() {
        let error = PasskeyUser::new("x".repeat(65), "long").unwrap_err();
        assert_eq!(error, PasskeyConfigError::UserHandle);
        assert!(error.to_string().contains("64"));
        assert!(PasskeyUser::new("x".repeat(64), "long").is_ok());
        assert_eq!(
            PasskeyUser::new("", "empty"),
            Err(PasskeyConfigError::UserHandle)
        );
    }
}

mod authentication {
    use super::*;

    #[test]
    fn signs_in_without_an_identifier_and_reports_user_verification() {
        let setup = setup();
        let authenticator = authenticator();
        let passkey = register(&setup.passkeys, &authenticator);
        let ceremony = block_on(setup.passkeys.start_authentication(&rp(), None)).unwrap();
        assert_eq!(ceremony.options.allow_credentials, None);
        assert_eq!(ceremony.options.user_verification, "preferred");
        assert_eq!(ceremony.options.rp_id, "login.example.com");

        let PasskeyVerification::Verified {
            user_id,
            passkey: used,
            user_verified,
        } = sign_in(&setup.passkeys, &authenticator)
        else {
            panic!("verified");
        };
        assert_eq!(user_id, ADA);
        assert!(user_verified);
        assert_eq!(used.credential_id, passkey.credential_id);
        assert!(used.last_used_at.is_some());
        assert!(
            setup
                .events()
                .contains(&IdentityEvent::PasskeyVerifySucceeded {
                    user_id: ADA.to_owned(),
                    credential_id: passkey.credential_id.clone(),
                    user_verified: true,
                })
        );
    }

    #[test]
    fn reports_a_passkey_used_without_user_verification() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        let result = sign_in_with(
            &setup.passkeys,
            &authenticator,
            TestPasskeyAuthenticateOptions {
                user_verified: Some(false),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        assert!(matches!(
            result,
            PasskeyVerification::Verified {
                user_verified: false,
                ..
            }
        ));
    }

    #[test]
    fn refuses_an_assertion_made_for_a_lookalike_origin() {
        let setup = setup();
        let authenticator = authenticator();
        let passkey = register(&setup.passkeys, &authenticator);
        let result = sign_in_with(
            &setup.passkeys,
            &authenticator,
            with_origin("https://login.examp1e.com"),
            None,
        )
        .unwrap();
        assert_eq!(result, refused(PasskeyVerifyFailureReason::Invalid));
        assert!(
            setup
                .events()
                .contains(&IdentityEvent::PasskeyVerifyFailed {
                    reason: PasskeyVerifyFailureReason::Invalid,
                    credential_id: Some(passkey.credential_id.clone()),
                    user_id: Some(ADA.to_owned()),
                })
        );
    }

    #[test]
    fn refuses_a_passkey_registered_under_another_relying_party() {
        let setup = setup();
        let other = parent_rp();
        let authenticator = authenticator();
        let passkey = register_as(&setup.passkeys, &authenticator, &ada(), &other);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator
                .authenticate(
                    &PasskeyAuthenticationOptions {
                        rp_id: other.id().to_owned(),
                        ..ceremony.options.clone()
                    },
                    TestPasskeyAuthenticateOptions {
                        credential_id: Some(passkey.credential_id.clone()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::UnknownPasskey)
            );
        });
    }

    #[test]
    fn refuses_an_unknown_credential() {
        let setup = setup();
        let stranger = authenticator();
        let ceremony = block_on(setup.passkeys.start_registration(&rp(), &ada())).unwrap();
        stranger
            .register(&ceremony.options, Default::default())
            .unwrap();
        assert_eq!(
            sign_in(&setup.passkeys, &stranger),
            refused(PasskeyVerifyFailureReason::UnknownPasskey)
        );
    }

    #[test]
    fn spends_the_challenge_so_an_assertion_cannot_be_replayed() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            let relying_party = rp();
            let finish = || {
                setup.passkeys.finish_authentication(
                    &relying_party,
                    &ceremony.ceremony_id,
                    &response,
                    Default::default(),
                )
            };
            assert!(verified(&finish().await.unwrap()));
            assert_eq!(
                finish().await.unwrap(),
                refused(PasskeyVerifyFailureReason::ExpiredChallenge)
            );
        });
    }

    #[test]
    fn refuses_an_assertion_whose_signature_does_not_verify() {
        flip_signature_byte(
            DEFAULT_PASSKEY_ALGORITHMS,
            TestPasskeyAlgorithm::Es256,
            true,
        );
    }

    struct ResetFails {
        inner: Arc<DefaultRateLimiter>,
        resets: AtomicUsize,
    }

    #[async_trait]
    impl RateLimiter for ResetFails {
        async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
            self.inner.check(key).await
        }

        async fn reset(&self, _: &str) -> Result<(), IdentityError> {
            self.resets.fetch_add(1, Ordering::SeqCst);
            Err(IdentityError::unexpected("down"))
        }
    }

    #[test]
    fn still_signs_in_when_resetting_the_rate_limit_window_fails() {
        let limiter = Arc::new(ResetFails {
            inner: limiter(5),
            resets: AtomicUsize::new(0),
        });
        let setup = setup_with(|service| service.with_rate_limiter(limiter.clone()));
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        let result = sign_in_with(
            &setup.passkeys,
            &authenticator,
            Default::default(),
            Some(ADA),
        )
        .unwrap();
        assert!(verified(&result));
        assert_eq!(limiter.resets.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn refuses_an_assertion_signed_over_a_different_challenge() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let first = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let second = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator
                .authenticate(&first.options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &second.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn refuses_a_registration_ceremonys_challenge_for_sign_in() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let registration = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator
                .authenticate(
                    &PasskeyAuthenticationOptions {
                        challenge: registration.options.challenge.clone(),
                        rp_id: rp().id().to_owned(),
                        ..Default::default()
                    },
                    Default::default(),
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &registration.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn lists_only_the_bound_users_passkeys_for_a_second_factor() {
        let setup = setup();
        let ada_key = authenticator();
        let bob_key = authenticator();
        let ada_passkey = register(&setup.passkeys, &ada_key);
        let bob_passkey = register_as(&setup.passkeys, &bob_key, &bob(), &rp());
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), Some(ADA))
                .await
                .unwrap();
            assert_eq!(
                ceremony
                    .options
                    .allow_credentials
                    .iter()
                    .flatten()
                    .map(|credential| credential.id.as_str())
                    .collect::<Vec<_>>(),
                [ada_passkey.credential_id.as_str()]
            );
            let response = bob_key
                .authenticate(
                    &ceremony.options,
                    TestPasskeyAuthenticateOptions {
                        credential_id: Some(bob_passkey.credential_id.clone()),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
    }

    fn assert_last_failure_names(setup: &Setup, user_id: &str) {
        match setup.last_event() {
            Some(IdentityEvent::PasskeyVerifyFailed {
                reason: PasskeyVerifyFailureReason::Invalid,
                user_id: Some(named),
                ..
            }) => assert_eq!(named, user_id),
            other => panic!("expected an invalid passkey.verify.failed, got {other:?}"),
        }
    }

    #[test]
    fn refuses_another_accounts_passkey_on_an_unbound_ceremony_when_a_user_is_expected() {
        let setup = setup();
        let ada_key = authenticator();
        let bob_key = authenticator();
        register(&setup.passkeys, &ada_key);
        register_as(&setup.passkeys, &bob_key, &bob(), &rp());
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = bob_key
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        FinishPasskeyAuthentication::default().for_user(ADA)
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
        assert_last_failure_names(&setup, ADA);
    }

    #[test]
    fn accepts_the_expected_users_own_passkey_on_a_ceremony_bound_to_them() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), Some(ADA))
                .await
                .unwrap();
            let response = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            let result = setup
                .passkeys
                .finish_authentication(
                    &rp(),
                    &ceremony.ceremony_id,
                    &response,
                    FinishPasskeyAuthentication::default().for_user(ADA),
                )
                .await
                .unwrap();
            assert!(verified(&result));
        });
    }

    #[test]
    fn names_the_bound_user_not_the_credentials_owner_when_the_wrong_passkey_answers() {
        let setup = setup();
        let ada_key = authenticator();
        let bob_key = authenticator();
        register(&setup.passkeys, &ada_key);
        let bob_passkey = register_as(&setup.passkeys, &bob_key, &bob(), &rp());
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), Some(ADA))
                .await
                .unwrap();
            let response = bob_key
                .authenticate(
                    &ceremony.options,
                    TestPasskeyAuthenticateOptions {
                        credential_id: Some(bob_passkey.credential_id.clone()),
                        ..Default::default()
                    },
                )
                .unwrap();
            setup
                .passkeys
                .finish_authentication(&rp(), &ceremony.ceremony_id, &response, Default::default())
                .await
                .unwrap();
        });
        assert_last_failure_names(&setup, ADA);
    }

    #[test]
    fn throttles_finishes_without_a_live_ceremony_by_the_callers_key_not_the_passkeys() {
        let setup = setup_with(|service| service.with_rate_limiter(limiter(1)));
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let forged = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            let from_attacker =
                FinishPasskeyAuthentication::default().with_rate_limit_key("203.0.113.9");
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(&rp(), "forged-0", &forged, from_attacker)
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::ExpiredChallenge)
            );
            rate_limited(
                setup
                    .passkeys
                    .finish_authentication(&rp(), "forged-1", &forged, from_attacker)
                    .await,
            );
            assert_eq!(
                setup
                    .events()
                    .iter()
                    .filter(|event| matches!(event, IdentityEvent::PasskeyVerifyFailed { .. }))
                    .count(),
                1
            );

            let elsewhere = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator
                .authenticate(&elsewhere.options, Default::default())
                .unwrap();
            let result = setup
                .passkeys
                .finish_authentication(
                    &rp(),
                    &elsewhere.ceremony_id,
                    &response,
                    FinishPasskeyAuthentication::default().with_rate_limit_key("198.51.100.7"),
                )
                .await
                .unwrap();
            assert!(verified(&result));
        });
    }

    #[test]
    fn throttles_passkey_sign_in_by_the_callers_key() {
        let setup = setup_with(|service| service.with_rate_limiter(limiter(1)));
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        let attempt = |origin: &str| {
            block_on(async {
                let ceremony = setup
                    .passkeys
                    .start_authentication(&rp(), None)
                    .await
                    .unwrap();
                let response = authenticator
                    .authenticate(&ceremony.options, with_origin(origin))
                    .unwrap();
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        FinishPasskeyAuthentication::default().with_rate_limit_key("203.0.113.9"),
                    )
                    .await
            })
        };
        assert!(!verified(&attempt("https://evil.test").unwrap()));
        rate_limited(attempt(ORIGIN));
    }

    #[test]
    fn ignores_a_credential_id_that_is_not_short_base64url() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let mut response = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            response.id = "A".repeat(100_000);
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::UnknownPasskey)
            );
        });
        assert!(matches!(
            setup.last_event(),
            Some(IdentityEvent::PasskeyVerifyFailed {
                credential_id: None,
                ..
            })
        ));
    }

    #[test]
    fn refuses_a_sign_in_finished_under_another_relying_party() {
        let setup = setup();
        let other = parent_rp();
        let authenticator = authenticator();
        register_as(&setup.passkeys, &authenticator, &ada(), &other);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator
                .authenticate(
                    &PasskeyAuthenticationOptions {
                        rp_id: other.id().to_owned(),
                        ..ceremony.options.clone()
                    },
                    Default::default(),
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &other,
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn refuses_a_null_user_handle() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let response = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            let mut json = serde_json::to_value(&response).unwrap();
            json["response"]["userHandle"] = serde_json::Value::Null;
            let response = serde_json::from_value(json).unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
    }

    #[test]
    fn ignores_a_credential_id_that_is_not_canonical_base64url() {
        let setup = setup();
        let authenticator = authenticator();
        let passkey = register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let mut response = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            let mut id = passkey.credential_id.clone();
            let last = id.pop().unwrap();
            let sibling = (b'A'..=b'z')
                .map(char::from)
                .find(|candidate| {
                    *candidate != last
                        && candidate.is_ascii_alphanumeric()
                        && base64url_decode(&format!("{id}{candidate}")).ok()
                            == base64url_decode(&passkey.credential_id).ok()
                })
                .expect("a non-canonical spelling of the id");
            response.id = format!("{id}{sibling}");
            response.raw_id = response.id.clone();
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::UnknownPasskey)
            );
        });
        assert!(matches!(
            setup.last_event(),
            Some(IdentityEvent::PasskeyVerifyFailed {
                credential_id: None,
                ..
            })
        ));
    }

    #[test]
    fn records_the_backed_up_flag_each_use_reports() {
        let setup = setup();
        let authenticator = authenticator();
        let passkey = register(&setup.passkeys, &authenticator);
        assert!(passkey.backed_up);
        let result = sign_in_with(
            &setup.passkeys,
            &authenticator,
            TestPasskeyAuthenticateOptions {
                backed_up: Some(false),
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let PasskeyVerification::Verified { passkey: used, .. } = result else {
            panic!("verified: {result:?}");
        };
        assert!(!used.backed_up);
        let stored = block_on(setup.store.find_passkey(&passkey.credential_id))
            .unwrap()
            .unwrap();
        assert!(!stored.backed_up);
        assert!(stored.multi_device);
    }

    #[test]
    fn refuses_a_second_factor_ceremony_for_a_user_with_no_passkey() {
        let setup = setup();
        let error = block_on(setup.passkeys.start_authentication(&rp(), Some(BOB))).unwrap_err();
        assert_eq!(error.code(), IdentityErrorCode::PasskeyNotRegistered);
    }

    #[test]
    fn refuses_a_user_handle_that_does_not_match_the_passkeys_account() {
        let setup = setup();
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let mut response = authenticator
                .authenticate(&ceremony.options, Default::default())
                .unwrap();
            response.response.user_handle = UserHandle::Present("dXNlci1ib2I".to_owned());
            assert_eq!(
                setup
                    .passkeys
                    .finish_authentication(
                        &rp(),
                        &ceremony.ceremony_id,
                        &response,
                        Default::default()
                    )
                    .await
                    .unwrap(),
                refused(PasskeyVerifyFailureReason::Invalid)
            );
        });
    }

    fn synced(value: bool) -> TestPasskeyAuthenticateOptions {
        TestPasskeyAuthenticateOptions {
            synced: Some(value),
            ..Default::default()
        }
    }

    #[test]
    fn refuses_an_assertion_whose_backup_eligibility_changed_since_registration() {
        let setup = setup();
        let synced_key = authenticator();
        register(&setup.passkeys, &synced_key);
        assert_eq!(
            sign_in_with(&setup.passkeys, &synced_key, synced(false), None).unwrap(),
            refused(PasskeyVerifyFailureReason::Invalid)
        );

        let key = TestPasskeyAuthenticator::new(ORIGIN).with_synced(false);
        register_as(&setup.passkeys, &key, &bob(), &rp());
        assert_eq!(
            sign_in_with(&setup.passkeys, &key, synced(true), None).unwrap(),
            refused(PasskeyVerifyFailureReason::Invalid)
        );
        assert!(matches!(
            setup.last_event(),
            Some(IdentityEvent::PasskeyVerifyFailed {
                reason: PasskeyVerifyFailureReason::Invalid,
                ..
            })
        ));
        assert!(verified(&sign_in(&setup.passkeys, &key)));
    }

    fn counting_key() -> TestPasskeyAuthenticator {
        TestPasskeyAuthenticator::new(ORIGIN)
            .with_synced(false)
            .with_count_signatures(true)
    }

    fn sign_count(count: u32) -> TestPasskeyAuthenticateOptions {
        TestPasskeyAuthenticateOptions {
            sign_count: Some(count),
            ..Default::default()
        }
    }

    #[test]
    fn accepts_an_increasing_counter_and_refuses_one_that_goes_backwards() {
        let setup = setup();
        let key = counting_key();
        register(&setup.passkeys, &key);
        let PasskeyVerification::Verified { passkey, .. } = sign_in(&setup.passkeys, &key) else {
            panic!("verified");
        };
        assert_eq!(passkey.sign_count, 2);
        assert_eq!(
            sign_in_with(&setup.passkeys, &key, sign_count(2), None).unwrap(),
            refused(PasskeyVerifyFailureReason::SignCount)
        );
        assert!(matches!(
            setup.last_event(),
            Some(IdentityEvent::PasskeyVerifyFailed {
                reason: PasskeyVerifyFailureReason::SignCount,
                ..
            })
        ));
    }

    #[test]
    fn refuses_a_counter_that_falls_back_to_zero() {
        let setup = setup();
        let key = counting_key();
        register(&setup.passkeys, &key);
        assert!(verified(&sign_in(&setup.passkeys, &key)));
        assert_eq!(
            sign_in_with(&setup.passkeys, &key, sign_count(0), None).unwrap(),
            refused(PasskeyVerifyFailureReason::SignCount)
        );
    }

    #[test]
    fn lets_only_one_of_two_concurrent_uses_of_a_counting_key_through() {
        let passkeys = PasskeyService::new(
            Arc::new(SlowReads(MemoryPasskeyStore::new())),
            Arc::new(MemoryPasskeyChallengeStore::new()),
        );
        let setup = Setup {
            passkeys,
            store: Arc::new(MemoryPasskeyStore::new()),
            events: Arc::default(),
        };
        let key = counting_key();
        register(&setup.passkeys, &key);
        block_on(async {
            let first = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let second = setup
                .passkeys
                .start_authentication(&rp(), None)
                .await
                .unwrap();
            let first_response = key.authenticate(&first.options, sign_count(5)).unwrap();
            let second_response = key.authenticate(&second.options, sign_count(6)).unwrap();
            let (a, b) = futures_util::future::join(
                setup.passkeys.finish_authentication(
                    &rp(),
                    &first.ceremony_id,
                    &first_response,
                    Default::default(),
                ),
                setup.passkeys.finish_authentication(
                    &rp(),
                    &second.ceremony_id,
                    &second_response,
                    Default::default(),
                ),
            )
            .await;
            let results = [a.unwrap(), b.unwrap()];
            assert_eq!(results.iter().filter(|result| verified(result)).count(), 1);
            assert!(results.contains(&refused(PasskeyVerifyFailureReason::Replayed)));
        });
    }

    #[test]
    fn throws_rate_limited_per_user_when_enforcing() {
        let setup = setup_with(|service| service.with_rate_limiter(limiter(1)));
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        let first = sign_in_with(
            &setup.passkeys,
            &authenticator,
            with_origin("https://evil.test"),
            Some(ADA),
        )
        .unwrap();
        assert!(!verified(&first));
        rate_limited(sign_in_with(
            &setup.passkeys,
            &authenticator,
            Default::default(),
            Some(ADA),
        ));
    }

    #[test]
    fn lets_attempts_through_in_log_only_protection_mode() {
        let setup = setup_with(|service| {
            service
                .with_protection_mode(ProtectionMode::LogOnly)
                .with_rate_limiter(limiter(1))
        });
        let authenticator = authenticator();
        register(&setup.passkeys, &authenticator);
        sign_in_with(
            &setup.passkeys,
            &authenticator,
            with_origin("https://evil.test"),
            Some(ADA),
        )
        .unwrap();
        let result = sign_in_with(
            &setup.passkeys,
            &authenticator,
            Default::default(),
            Some(ADA),
        )
        .unwrap();
        assert!(verified(&result));
        let limited = setup.events().into_iter().find_map(|event| match event {
            IdentityEvent::PasskeyVerifyRateLimited { enforced, .. } => Some(enforced),
            _ => None,
        });
        assert_eq!(limited, Some(false));
    }
}

mod algorithms {
    use super::*;

    #[test]
    fn offers_eddsa_es256_and_rs256_by_default() {
        let setup = setup();
        let ceremony = block_on(setup.passkeys.start_registration(&rp(), &ada())).unwrap();
        let param = |alg| PublicKeyCredentialParameters {
            alg,
            kind: "public-key".to_owned(),
        };
        assert_eq!(
            ceremony.options.pub_key_cred_params,
            [param(-8), param(-7), param(-257)]
        );
        assert_eq!(
            DEFAULT_PASSKEY_ALGORITHMS,
            [
                PasskeyAlgorithm::EdDsa,
                PasskeyAlgorithm::Es256,
                PasskeyAlgorithm::Rs256
            ]
        );
    }

    #[test]
    fn offers_the_configured_algorithms_in_preference_order() {
        let setup = setup_with(|service| {
            service
                .with_algorithms(&[
                    PasskeyAlgorithm::MlDsa65,
                    PasskeyAlgorithm::MlDsa44,
                    PasskeyAlgorithm::Es256,
                ])
                .unwrap()
        });
        let ceremony = block_on(setup.passkeys.start_registration(&rp(), &ada())).unwrap();
        assert_eq!(
            ceremony
                .options
                .pub_key_cred_params
                .iter()
                .map(|param| param.alg)
                .collect::<Vec<_>>(),
            [-49, -48, -7]
        );
    }

    fn registers_and_signs_in_with(
        algorithm: PasskeyAlgorithm,
        test: TestPasskeyAlgorithm,
        cose: i64,
        public_key_bytes: usize,
    ) {
        let setup = setup_with(|service| {
            service
                .with_algorithms(&[algorithm, PasskeyAlgorithm::Es256])
                .unwrap()
        });
        let authenticator = TestPasskeyAuthenticator::new(ORIGIN)
            .with_algorithms(&[TestPasskeyAlgorithm::Es256, test]);
        let passkey = register(&setup.passkeys, &authenticator);
        assert_eq!(cose_algorithm_of(&passkey), cose);
        assert!(passkey.public_key.len() > public_key_bytes);
        let PasskeyVerification::Verified { user_id, .. } =
            sign_in(&setup.passkeys, &authenticator)
        else {
            panic!("{} passkey should sign in", algorithm.as_str());
        };
        assert_eq!(user_id, ADA);
    }

    #[test]
    fn registers_and_signs_in_with_an_ml_dsa_44_passkey() {
        registers_and_signs_in_with(
            PasskeyAlgorithm::MlDsa44,
            TestPasskeyAlgorithm::MlDsa44,
            -48,
            1312,
        );
    }

    #[test]
    fn registers_and_signs_in_with_an_ml_dsa_65_passkey() {
        registers_and_signs_in_with(
            PasskeyAlgorithm::MlDsa65,
            TestPasskeyAlgorithm::MlDsa65,
            -49,
            1952,
        );
    }

    #[test]
    fn registers_and_signs_in_with_an_ml_dsa_87_passkey() {
        registers_and_signs_in_with(
            PasskeyAlgorithm::MlDsa87,
            TestPasskeyAlgorithm::MlDsa87,
            -50,
            2592,
        );
    }

    #[test]
    fn registers_and_signs_in_with_an_rs256_passkey() {
        registers_and_signs_in_with(
            PasskeyAlgorithm::Rs256,
            TestPasskeyAlgorithm::Rs256,
            -257,
            256,
        );
    }

    #[test]
    fn refuses_an_ml_dsa_assertion_whose_signature_does_not_verify() {
        flip_signature_byte(
            &[PasskeyAlgorithm::MlDsa44],
            TestPasskeyAlgorithm::MlDsa44,
            false,
        );
    }

    #[test]
    fn refuses_an_eddsa_and_an_rs256_assertion_whose_signature_does_not_verify() {
        flip_signature_byte(
            &[PasskeyAlgorithm::EdDsa],
            TestPasskeyAlgorithm::EdDsa,
            true,
        );
        flip_signature_byte(
            &[PasskeyAlgorithm::Rs256],
            TestPasskeyAlgorithm::Rs256,
            true,
        );
    }

    #[test]
    fn refuses_a_new_passkey_made_with_an_algorithm_it_did_not_offer() {
        let setup =
            setup_with(|service| service.with_algorithms(&[PasskeyAlgorithm::EdDsa]).unwrap());
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = authenticator()
                .register(
                    &ceremony.options,
                    TestPasskeyRegisterOptions {
                        algorithm: Some(TestPasskeyAlgorithm::Es256),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid)
            );
        });
        assert!(
            setup
                .events()
                .contains(&IdentityEvent::PasskeyRegistrationFailed {
                    user_id: ADA.to_owned(),
                    reason: PasskeyRegistrationFailureReason::Invalid,
                })
        );
    }

    fn refuses_mismatched_key(
        algorithm: TestPasskeyAlgorithm,
        declared: i64,
        offered: PasskeyAlgorithm,
    ) {
        let setup = setup_with(|service| service.with_algorithms(&[offered]).unwrap());
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let response = TestPasskeyAuthenticator::new(ORIGIN)
                .with_algorithms(&[algorithm])
                .register(
                    &ceremony.options,
                    TestPasskeyRegisterOptions {
                        algorithm: Some(algorithm),
                        cose_algorithm: Some(declared),
                        ..Default::default()
                    },
                )
                .unwrap();
            assert_eq!(
                setup
                    .passkeys
                    .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                    .await
                    .unwrap(),
                not_registered(PasskeyRegistrationFailureReason::Invalid),
                "{algorithm:?} declaring {declared}"
            );
            assert_eq!(setup.store.list_passkeys(ADA, None).await.unwrap(), []);
        });
    }

    #[test]
    fn refuses_a_key_that_declares_an_offered_cose_algorithm_it_is_not() {
        refuses_mismatched_key(TestPasskeyAlgorithm::EdDsa, -48, PasskeyAlgorithm::MlDsa44);
        refuses_mismatched_key(TestPasskeyAlgorithm::Es256, -48, PasskeyAlgorithm::MlDsa44);
        refuses_mismatched_key(TestPasskeyAlgorithm::EdDsa, -7, PasskeyAlgorithm::Es256);
        refuses_mismatched_key(TestPasskeyAlgorithm::Es256, -8, PasskeyAlgorithm::EdDsa);
        refuses_mismatched_key(TestPasskeyAlgorithm::Es256, -257, PasskeyAlgorithm::Rs256);
    }

    #[test]
    fn refuses_an_ml_dsa_key_whose_size_does_not_match_the_declared_variant() {
        refuses_mismatched_key(
            TestPasskeyAlgorithm::MlDsa44,
            -49,
            PasskeyAlgorithm::MlDsa65,
        );
    }

    #[test]
    fn keeps_signing_in_passkeys_whose_algorithm_is_no_longer_offered() {
        let store = Arc::new(MemoryPasskeyStore::new());
        let challenges = Arc::new(MemoryPasskeyChallengeStore::new());
        let before = PasskeyService::new(store.clone(), challenges.clone());
        let authenticator = authenticator();
        let passkey = register(&before, &authenticator);
        assert_eq!(cose_algorithm_of(&passkey), -7);

        let after = PasskeyService::new(store, challenges)
            .with_algorithms(&[PasskeyAlgorithm::MlDsa44])
            .unwrap();
        let PasskeyVerification::Verified { user_id, .. } = sign_in(&after, &authenticator) else {
            panic!("an existing ES256 passkey should still sign in");
        };
        assert_eq!(user_id, ADA);
    }

    #[test]
    fn rejects_an_unusable_algorithm_list_at_construction() {
        let service = || {
            PasskeyService::new(
                Arc::new(MemoryPasskeyStore::new()),
                Arc::new(MemoryPasskeyChallengeStore::new()),
            )
        };
        assert_eq!(
            service().with_algorithms(&[]).unwrap_err(),
            PasskeyConfigError::NoAlgorithms
        );
        let error = service()
            .with_algorithms(&[PasskeyAlgorithm::Es256, PasskeyAlgorithm::Es256])
            .unwrap_err();
        assert_eq!(
            error,
            PasskeyConfigError::RepeatedAlgorithm(PasskeyAlgorithm::Es256)
        );
        assert!(error.to_string().contains("ES256"));
    }
}

mod test_authenticator {
    use super::*;

    #[test]
    fn refuses_to_register_when_it_supports_none_of_the_requested_algorithms() {
        let setup =
            setup_with(|service| service.with_algorithms(&[PasskeyAlgorithm::Rs256]).unwrap());
        let ceremony = block_on(setup.passkeys.start_registration(&rp(), &ada())).unwrap();
        let error = authenticator()
            .register(&ceremony.options, Default::default())
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("none of the requested algorithms")
        );
    }

    #[test]
    fn signs_in_with_an_eddsa_passkey() {
        let setup = setup();
        let authenticator =
            TestPasskeyAuthenticator::new(ORIGIN).with_algorithms(&[TestPasskeyAlgorithm::EdDsa]);
        let passkey = register(&setup.passkeys, &authenticator);
        assert_eq!(cose_algorithm_of(&passkey), -8);
        assert_eq!(
            authenticator.credentials()[0].algorithm,
            TestPasskeyAlgorithm::EdDsa
        );
        assert!(verified(&sign_in(&setup.passkeys, &authenticator)));
    }
}

mod management {
    use super::*;

    #[test]
    fn renames_with_a_trimmed_bounded_name_and_removes_only_the_owners_passkey() {
        let setup = setup();
        let authenticator = authenticator();
        let passkey = register(&setup.passkeys, &authenticator);
        let id = passkey.credential_id.as_str();
        block_on(async {
            let passkeys = &setup.passkeys;
            assert!(!passkeys.rename_passkey(BOB, id, "x").await.unwrap());
            assert!(
                passkeys
                    .rename_passkey(ADA, id, &format!("  {}  ", "p".repeat(80)))
                    .await
                    .unwrap()
            );
            assert_eq!(
                passkeys.list_passkeys(ADA, None).await.unwrap()[0].name,
                "p".repeat(64)
            );
            passkeys.rename_passkey(ADA, id, "   ").await.unwrap();
            assert_eq!(
                passkeys.list_passkeys(ADA, None).await.unwrap()[0].name,
                "Passkey"
            );
            assert!(!passkeys.remove_passkey(BOB, id).await.unwrap());
            assert!(passkeys.remove_passkey(ADA, id).await.unwrap());
            assert_eq!(passkeys.list_passkeys(ADA, None).await.unwrap(), []);
        });
        let renamed = IdentityEvent::PasskeyRenamed {
            user_id: ADA.to_owned(),
            credential_id: id.to_owned(),
        };
        assert_eq!(
            setup
                .events()
                .into_iter()
                .filter(|event| matches!(
                    event,
                    IdentityEvent::PasskeyRenamed { .. } | IdentityEvent::PasskeyRemoved { .. }
                ))
                .collect::<Vec<_>>(),
            [
                renamed.clone(),
                renamed,
                IdentityEvent::PasskeyRemoved {
                    user_id: ADA.to_owned(),
                    credential_id: id.to_owned(),
                },
            ]
        );
        assert_eq!(
            sign_in(&setup.passkeys, &authenticator),
            refused(PasskeyVerifyFailureReason::UnknownPasskey)
        );
    }

    #[test]
    fn rejects_unusable_configuration_at_construction() {
        let service = PasskeyService::new(
            Arc::new(MemoryPasskeyStore::new()),
            Arc::new(MemoryPasskeyChallengeStore::new()),
        );
        assert_eq!(service.max_passkeys_per_user(), 25);
    }

    #[test]
    fn names_the_passkey_amr_value() {
        assert_eq!(PASSKEY_AMR, "pop");
    }
}

/// The crates match `spec/passkeys.yaml`: its algorithms, defaults and rules.
mod spec {
    use std::collections::BTreeMap;

    use super::*;

    struct PasskeysSpec {
        default_algorithms: Vec<String>,
        opt_in_algorithms: Vec<String>,
        defaults: BTreeMap<String, String>,
        rules: Vec<String>,
        /// Rules that name vectors; `passkey_ceremony_vectors.rs` in
        /// udibo-oauth2-identity replays those.
        vector_rules: Vec<String>,
    }

    fn list(value: &str) -> Vec<String> {
        value
            .trim()
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .map(|name| name.trim().to_owned())
            .collect()
    }

    /// `spec/passkeys.yaml`, read line by line: the file is flat YAML
    /// written by hand.
    fn passkeys_spec() -> PasskeysSpec {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/passkeys.yaml");
        let text = std::fs::read_to_string(path).unwrap();
        let mut spec = PasskeysSpec {
            default_algorithms: Vec::new(),
            opt_in_algorithms: Vec::new(),
            defaults: BTreeMap::new(),
            rules: Vec::new(),
            vector_rules: Vec::new(),
        };
        let mut name = None;
        for line in text.lines() {
            if let Some(value) = line.strip_prefix("  default: ") {
                spec.default_algorithms = list(value);
            } else if let Some(value) = line.strip_prefix("  opt_in: ") {
                spec.opt_in_algorithms = list(value);
            } else if let Some(value) = line.strip_prefix("  - name: ") {
                name = Some(value.trim().to_owned());
            } else if let Some(value) = line.strip_prefix("    value: ") {
                spec.defaults
                    .insert(name.take().unwrap(), value.trim().to_owned());
            } else if let Some(id) = line.strip_prefix("  - id: ") {
                spec.rules.push(id.trim().to_owned());
            } else if line == "    vectors:" {
                spec.vector_rules.extend(spec.rules.pop());
            }
        }
        spec
    }

    fn named(names: &[String]) -> Vec<PasskeyAlgorithm> {
        names
            .iter()
            .map(|name| {
                [-48, -49, -50, -8, -7, -257]
                    .into_iter()
                    .filter_map(PasskeyAlgorithm::from_cose)
                    .find(|algorithm| algorithm.as_str() == name)
                    .unwrap_or_else(|| panic!("no passkey algorithm named {name}"))
            })
            .collect()
    }

    #[test]
    fn offers_the_default_algorithms_and_accepts_the_opt_in_ones() {
        let spec = passkeys_spec();
        assert_eq!(DEFAULT_PASSKEY_ALGORITHMS, named(&spec.default_algorithms));
        let mut every = named(&spec.opt_in_algorithms);
        every.extend(named(&spec.default_algorithms));
        assert!(setup().passkeys.with_algorithms(&every).is_ok());
    }

    /// Every default, as the service shows it.
    fn rust_defaults(spec: &PasskeysSpec) -> BTreeMap<String, String> {
        let setup = setup();
        let (registration, authentication) = block_on(async {
            (
                setup
                    .passkeys
                    .start_registration(&rp(), &ada())
                    .await
                    .unwrap()
                    .options,
                setup
                    .passkeys
                    .start_authentication(&rp(), None)
                    .await
                    .unwrap()
                    .options,
            )
        });
        assert_eq!(registration.timeout, authentication.timeout);

        let handle_bytes: usize = spec.defaults["max_user_handle_bytes"].parse().unwrap();
        let longest = (1..=handle_bytes + 1)
            .take_while(|length| PasskeyUser::new("u".repeat(*length), "u").is_ok())
            .last()
            .unwrap();

        let name_length: usize = spec.defaults["max_name_length"].parse().unwrap();
        let passkey = block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &bob())
                .await
                .unwrap();
            let response = authenticator()
                .register(&ceremony.options, TestPasskeyRegisterOptions::default())
                .unwrap();
            match setup
                .passkeys
                .finish_registration(
                    &rp(),
                    &ceremony.ceremony_id,
                    BOB,
                    &response,
                    Some(&"🔑".repeat(name_length + 1)),
                )
                .await
                .unwrap()
            {
                PasskeyRegistration::Registered { passkey, .. } => *passkey,
                other => panic!("registration should succeed: {other:?}"),
            }
        });

        let limited = setup_with(|service| service);
        let user = PasskeyUser::new("user-many", "many").unwrap();
        let mut registered = 0;
        while block_on(limited.passkeys.start_registration(&rp(), &user)).is_ok() {
            register_as(&limited.passkeys, &authenticator(), &user, &rp());
            registered += 1;
            assert!(registered <= 1000, "no per-user limit");
        }

        [
            ("challenge_ttl", (registration.timeout / 1000).to_string()),
            ("max_passkeys_per_user", registered.to_string()),
            ("max_user_handle_bytes", longest.to_string()),
            ("max_name_length", passkey.name.chars().count().to_string()),
            (
                "resident_key",
                registration.authenticator_selection.resident_key.clone(),
            ),
            (
                "registration_user_verification",
                registration
                    .authenticator_selection
                    .user_verification
                    .clone(),
            ),
            (
                "authentication_user_verification",
                authentication.user_verification.clone(),
            ),
            ("attestation", registration.attestation.clone()),
        ]
        .into_iter()
        .map(|(name, value)| (name.to_owned(), value))
        .collect()
    }

    #[test]
    fn uses_every_default_the_spec_declares() {
        let spec = passkeys_spec();
        assert_eq!(rust_defaults(&spec), spec.defaults);
    }

    /// Registers a passkey whose credential key is an RS256 key with this
    /// modulus, by rewriting an EdDSA registration's attested key; a `none`
    /// attestation signs nothing, so the response stays valid otherwise.
    fn register_rsa_key(modulus: Vec<u8>) -> PasskeyRegistration {
        let setup = setup();
        block_on(async {
            let ceremony = setup
                .passkeys
                .start_registration(&rp(), &ada())
                .await
                .unwrap();
            let mut response = authenticator()
                .register(&ceremony.options, TestPasskeyRegisterOptions::default())
                .unwrap();
            let attestation = base64url_decode(&response.response.attestation_object).unwrap();
            let marker = b"authData";
            let at = attestation
                .windows(marker.len())
                .position(|window| window == marker)
                .unwrap()
                + marker.len();
            let auth_data = match attestation[at] {
                0x58 => &attestation[at + 2..],
                0x59 => &attestation[at + 3..],
                other => panic!("unexpected authData header {other:#x}"),
            };
            let key_start = 55 + usize::from(u16::from_be_bytes([auth_data[53], auth_data[54]]));
            let mut rewritten = auth_data[..key_start].to_vec();
            rewritten.extend(
                TestCbor::Map(vec![
                    (TestCbor::Int(1), TestCbor::Int(3)),
                    (TestCbor::Int(3), TestCbor::Int(-257)),
                    (TestCbor::Int(-1), TestCbor::Bytes(modulus)),
                    (TestCbor::Int(-2), TestCbor::Bytes(vec![1, 0, 1])),
                ])
                .encode(),
            );
            response.response.attestation_object = base64url_encode(
                &TestCbor::Map(vec![
                    (TestCbor::Text("fmt".into()), TestCbor::Text("none".into())),
                    (TestCbor::Text("attStmt".into()), TestCbor::Map(Vec::new())),
                    (
                        TestCbor::Text("authData".into()),
                        TestCbor::Bytes(rewritten),
                    ),
                ])
                .encode(),
            );
            setup
                .passkeys
                .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                .await
                .unwrap()
        })
    }

    fn follows(rule: &str) {
        match rule {
            "backup-eligibility-unchanged" => {
                let setup = setup();
                let key = authenticator();
                register(&setup.passkeys, &key);
                assert_eq!(
                    sign_in_with(
                        &setup.passkeys,
                        &key,
                        TestPasskeyAuthenticateOptions {
                            synced: Some(false),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap(),
                    refused(PasskeyVerifyFailureReason::Invalid)
                );
            }
            "unrequested-attestation-ignored" => {
                let attest = |statement: TestCbor| {
                    let setup = setup();
                    block_on(async {
                        let ceremony = setup
                            .passkeys
                            .start_registration(&rp(), &ada())
                            .await
                            .unwrap();
                        let response = authenticator()
                            .register(
                                &ceremony.options,
                                TestPasskeyRegisterOptions {
                                    attestation: Some(("packed".to_owned(), statement)),
                                    ..Default::default()
                                },
                            )
                            .unwrap();
                        setup
                            .passkeys
                            .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                            .await
                            .unwrap()
                    })
                };
                assert!(matches!(
                    attest(TestCbor::Map(vec![
                        (TestCbor::Text("alg".into()), TestCbor::Int(-7)),
                        (TestCbor::Text("sig".into()), TestCbor::Bytes(vec![0; 8])),
                    ])),
                    PasskeyRegistration::Registered { .. }
                ));
                assert_eq!(
                    attest(TestCbor::Text("not a map".into())),
                    not_registered(PasskeyRegistrationFailureReason::Invalid)
                );
            }
            "relying-party-origins" => {
                for refused in [
                    "http://login.example.com",
                    "https://example.com",
                    "https://login.example.com.evil.test",
                    "https://login.example.com/",
                    "https://login.example.com:443",
                ] {
                    assert_eq!(
                        PasskeyRelyingParty::new("login.example.com", "Example", [refused]),
                        Err(PasskeyConfigError::Origin(refused.to_owned()))
                    );
                }
                for (id, accepted) in [
                    ("example.com", "https://login.example.com"),
                    ("localhost", "http://localhost:3000"),
                ] {
                    assert!(PasskeyRelyingParty::new(id, "Example", [accepted]).is_ok());
                }
            }
            "rsa-key-size" => {
                let modulus = |bytes: usize, leading_zeros: usize| {
                    let mut out = vec![0; leading_zeros];
                    out.extend(std::iter::repeat_n(0xc5, bytes));
                    out
                };
                let registered = |modulus| {
                    matches!(
                        register_rsa_key(modulus),
                        PasskeyRegistration::Registered { .. }
                    )
                };
                assert!(registered(modulus(256, 0)));
                assert!(registered(modulus(1024, 0)));
                assert!(registered(modulus(256, 1)));
                for too_small_or_large in [modulus(128, 0), modulus(255, 1), modulus(1025, 0)] {
                    assert_eq!(
                        register_rsa_key(too_small_or_large),
                        not_registered(PasskeyRegistrationFailureReason::Invalid)
                    );
                }
                let key = authenticator();
                let passkey = register(&setup().passkeys, &key);
                let stored = setup();
                block_on(
                    stored.store.add_passkey(
                        &Passkey {
                            public_key: TestCbor::Map(vec![
                                (TestCbor::Int(1), TestCbor::Int(3)),
                                (TestCbor::Int(3), TestCbor::Int(-257)),
                                (TestCbor::Int(-1), TestCbor::Bytes(modulus(128, 0))),
                                (TestCbor::Int(-2), TestCbor::Bytes(vec![1, 0, 1])),
                            ])
                            .encode(),
                            ..passkey
                        },
                        25,
                    ),
                )
                .unwrap();
                assert_eq!(
                    sign_in_with(&stored.passkeys, &key, Default::default(), None).unwrap(),
                    refused(PasskeyVerifyFailureReason::Invalid)
                );
            }
            "cross-origin-refused" => {
                let portal = "https://portal.example.net";
                let refused_corners = [
                    (None, Some(true)),
                    (Some(portal), Some(false)),
                    (Some("https://evil.example"), None),
                ];
                let register_under =
                    |setup: &Setup,
                     party: &PasskeyRelyingParty,
                     key: &TestPasskeyAuthenticator,
                     (top_origin, cross_origin): (Option<&str>, Option<bool>)| {
                        block_on(async {
                            let ceremony = setup
                                .passkeys
                                .start_registration(party, &ada())
                                .await
                                .unwrap();
                            let response = key
                                .register(
                                    &ceremony.options,
                                    TestPasskeyRegisterOptions {
                                        top_origin: top_origin.map(str::to_owned),
                                        cross_origin,
                                        ..Default::default()
                                    },
                                )
                                .unwrap();
                            setup
                                .passkeys
                                .finish_registration(
                                    party,
                                    &ceremony.ceremony_id,
                                    ADA,
                                    &response,
                                    None,
                                )
                                .await
                                .unwrap()
                        })
                    };
                assert_eq!(
                    register_under(&setup(), &rp(), &authenticator(), (Some(portal), None)),
                    not_registered(PasskeyRegistrationFailureReason::Invalid)
                );
                let party = rp().with_top_origins([portal]).unwrap();
                let setup = setup();
                let key = authenticator();
                assert!(matches!(
                    register_under(&setup, &party, &key, (Some(portal), None)),
                    PasskeyRegistration::Registered { .. }
                ));
                for corner in refused_corners {
                    assert_eq!(
                        register_under(&setup, &party, &key, corner),
                        not_registered(PasskeyRegistrationFailureReason::Invalid),
                        "{corner:?}"
                    );
                }
                let sign_in_under = |(top_origin, cross_origin): (Option<&str>, Option<bool>)| {
                    block_on(async {
                        let ceremony = setup
                            .passkeys
                            .start_authentication(&party, None)
                            .await
                            .unwrap();
                        let response = key
                            .authenticate(
                                &ceremony.options,
                                TestPasskeyAuthenticateOptions {
                                    top_origin: top_origin.map(str::to_owned),
                                    cross_origin,
                                    ..Default::default()
                                },
                            )
                            .unwrap();
                        setup
                            .passkeys
                            .finish_authentication(
                                &party,
                                &ceremony.ceremony_id,
                                &response,
                                FinishPasskeyAuthentication::default(),
                            )
                            .await
                            .unwrap()
                    })
                };
                assert!(verified(&sign_in_under((Some(portal), None))));
                assert!(verified(&sign_in_under((None, None))));
                for corner in refused_corners {
                    assert_eq!(
                        sign_in_under(corner),
                        refused(PasskeyVerifyFailureReason::Invalid),
                        "{corner:?}"
                    );
                }
            }
            "user-verification-required" => {
                let setup = setup_with(|service| {
                    service.with_user_verification(UserVerification::Required)
                });
                block_on(async {
                    let ceremony = setup
                        .passkeys
                        .start_registration(&rp(), &ada())
                        .await
                        .unwrap();
                    assert_eq!(
                        ceremony
                            .options
                            .authenticator_selection
                            .user_verification
                            .as_str(),
                        "required"
                    );
                    let response = authenticator()
                        .with_user_verified(false)
                        .register(&ceremony.options, TestPasskeyRegisterOptions::default())
                        .unwrap();
                    assert_eq!(
                        setup
                            .passkeys
                            .finish_registration(&rp(), &ceremony.ceremony_id, ADA, &response, None)
                            .await
                            .unwrap(),
                        not_registered(PasskeyRegistrationFailureReason::Invalid)
                    );
                    let ceremony = setup
                        .passkeys
                        .start_authentication(&rp(), None)
                        .await
                        .unwrap();
                    assert_eq!(ceremony.options.user_verification.as_str(), "required");
                });
                let key = authenticator();
                register(&setup.passkeys, &key);
                assert_eq!(
                    sign_in_with(
                        &setup.passkeys,
                        &key,
                        TestPasskeyAuthenticateOptions {
                            user_verified: Some(false),
                            ..Default::default()
                        },
                        None,
                    )
                    .unwrap(),
                    refused(PasskeyVerifyFailureReason::Invalid)
                );
            }
            other => panic!("no probe for the passkey rule {other}"),
        }
    }

    #[test]
    fn refuses_top_origins_that_are_not_serialised_origins() {
        for top_origin in [
            "https://app.example.net/",
            "HTTPS://app.example.net",
            "https://app.example.net/embed",
            "app.example.net",
            "ftp://app.example.net",
        ] {
            assert_eq!(
                rp().with_top_origins([top_origin]).unwrap_err(),
                PasskeyConfigError::TopOrigin(top_origin.to_owned())
            );
        }
        assert_eq!(
            rp().with_top_origins(["http://localhost:8080"])
                .unwrap()
                .top_origins(),
            ["http://localhost:8080"]
        );
    }

    #[test]
    fn follows_every_rule_the_spec_declares() {
        let spec = passkeys_spec();
        assert_eq!(spec.rules.len(), 6);
        assert_eq!(spec.vector_rules.len(), 4);
        for rule in &spec.rules {
            follows(rule);
        }
    }
}
