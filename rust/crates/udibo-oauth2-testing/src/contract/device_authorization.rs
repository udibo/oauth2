//! The `device-authorization-service` suite
//! (`conformance/contracts/device-authorization-service.yaml`):
//! [`DeviceAuthorizationService`](udibo_oauth2::services::DeviceAuthorizationService) storage, lookups by either code, final
//! decisions and single-winner revocation.

use std::time::{Duration, SystemTime};

use udibo_oauth2::OAuth2Types;
use udibo_oauth2::models::{Client as _, DeviceAuthorization};
use udibo_oauth2::services::DeviceAuthorizationKey;

use super::{CONCURRENT_CALLERS, DeviceAuthorizationFixture, ServicesFixture, race};

const GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";

/// Expands to one test per `device-authorization-service` case, in a
/// module named `device_authorization_service_contract`, against fresh
/// stores from `$fixture`, a
/// [`DeviceAuthorizationFixture`](crate::contract::DeviceAuthorizationFixture).
/// A second argument, such as `tokio::test`, makes each case an `async fn`
/// under that attribute.
#[macro_export]
macro_rules! run_device_authorization_service_contract_tests {
    ($fixture:ty $(, $attribute:meta)?) => {
        $crate::__contract_suite!(
            device_authorization_service_contract,
            device_authorization,
            ($fixture $(, $attribute)?),
            [
                generate_device_code_generate_user_code_produce_unique_strings,
                save_lookup_device_code,
                save_lookup_user_code,
                get_by_device_code_get_by_user_code_return_undefined_unknown,
                approve_marks_authorization_approving_user,
                deny_marks_authorization_denied,
                update_last_polled_records_poll_time,
                revoke_deletes_object_string,
                revoke_answers_true_only_call,
                revoke_full_record_clears_both,
                revoke_raw_device_code_clears,
                revoke_accepts_record_get_by_device_code_returns,
                revoke_accepts_record_get_by_user_code_returns,
                revoke_answers_true_once_across,
                revoke_answers_true_exactly_n,
                revoke_user_code_hydrated_record,
                approve_accepts_record_get_by_user_code_returns,
                approve_accepts_record_get_by_device_code_returns,
                deny_accepts_record_get_by_user_code_returns,
                approve_refuses_authorization_was_already,
                deny_refuses_authorization_was_already,
                approve_refuses_authorization_user_already,
                approve_refuses_denied_authorization_which,
                deny_refuses_approved_authorization_which,
                approve_refuses_expired_authorization,
                deny_refuses_expired_authorization,
                approve_takes_effect_exactly_n,
                approve_racing_claim_never_restores,
                update_last_polled_accepts_record_get_by_device_code_returns,
            ]
        );
    };
}

type Types<F> = <F as ServicesFixture>::Types;
type Authorization<F> = DeviceAuthorization<Types<F>>;
type User<F> = <Types<F> as OAuth2Types>::User;

struct Setup<T: OAuth2Types> {
    client: T::Client,
    user: T::User,
}

struct Saved<T: OAuth2Types> {
    auth: DeviceAuthorization<T>,
    by_device_code: DeviceAuthorization<T>,
    by_user_code: DeviceAuthorization<T>,
}

impl<T: OAuth2Types> Saved<T> {
    fn record(&self, shape: Shape, caller: usize) -> &DeviceAuthorization<T> {
        match shape {
            Shape::DeviceCode => &self.by_device_code,
            Shape::UserCode => &self.by_user_code,
            Shape::Alternating if caller.is_multiple_of(2) => &self.by_device_code,
            Shape::Alternating => &self.by_user_code,
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum Shape {
    DeviceCode,
    UserCode,
    Alternating,
}

const SHAPES: [Shape; 3] = [Shape::DeviceCode, Shape::UserCode, Shape::Alternating];

async fn setup<F: DeviceAuthorizationFixture>(fixture: &F) -> Setup<Types<F>> {
    let user = fixture.make_user(1);
    let client = fixture.make_client(1, GRANT);
    fixture.add_user(&user, "pw").await;
    fixture.add_client(&client, None, None).await;
    Setup { client, user }
}

async fn make_device_auth<F: DeviceAuthorizationFixture>(
    fixture: &F,
    setup: &Setup<Types<F>>,
) -> Authorization<F> {
    let devices = fixture.device_authorization_service();
    DeviceAuthorization::new(
        devices
            .generate_device_code(&setup.client, None)
            .await
            .unwrap(),
        devices
            .generate_user_code(&setup.client, None)
            .await
            .unwrap(),
        devices.expires_at(&setup.client, None).await.unwrap(),
        setup.client.clone(),
        devices.interval(),
    )
}

async fn save_device_auth<F: DeviceAuthorizationFixture>(
    fixture: &F,
    setup: &Setup<Types<F>>,
) -> Saved<Types<F>> {
    let auth = make_device_auth(fixture, setup).await;
    save_and_read(fixture, auth).await
}

async fn save_and_read<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: Authorization<F>,
) -> Saved<Types<F>> {
    let devices = fixture.device_authorization_service();
    devices.save(auth.clone()).await.unwrap();
    let by_device_code = devices
        .get_by_device_code(auth.device_code.expose_secret())
        .await
        .unwrap()
        .expect("get_by_device_code should resolve what was saved");
    let by_user_code = devices
        .get_by_user_code(auth.user_code.expose_secret())
        .await
        .unwrap()
        .expect("get_by_user_code should resolve what was saved");
    Saved {
        auth,
        by_device_code,
        by_user_code,
    }
}

async fn by_device_code<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: &Authorization<F>,
) -> Option<Authorization<F>> {
    fixture
        .device_authorization_service()
        .get_by_device_code(auth.device_code.expose_secret())
        .await
        .unwrap()
}

async fn by_user_code<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: &Authorization<F>,
) -> Option<Authorization<F>> {
    fixture
        .device_authorization_service()
        .get_by_user_code(auth.user_code.expose_secret())
        .await
        .unwrap()
}

async fn assert_unreachable_by_either_code<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: &Authorization<F>,
    context: &str,
) {
    assert!(
        by_device_code(fixture, auth).await.is_none(),
        "{context}: a revoked authorization must not resolve by its device code"
    );
    assert!(
        by_user_code(fixture, auth).await.is_none(),
        "{context}: a revoked authorization must not resolve by its user code"
    );
}

async fn revoke<F: DeviceAuthorizationFixture>(fixture: &F, auth: &Authorization<F>) -> bool {
    fixture
        .device_authorization_service()
        .revoke(DeviceAuthorizationKey::of(auth))
        .await
        .unwrap()
}

async fn revoke_device_code<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: &Authorization<F>,
) -> bool {
    fixture
        .device_authorization_service()
        .revoke(DeviceAuthorizationKey::DeviceCode(
            auth.device_code.expose_secret(),
        ))
        .await
        .unwrap()
}

async fn approve<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: &Authorization<F>,
    user: &User<F>,
) -> Option<Authorization<F>> {
    fixture
        .device_authorization_service()
        .approve(DeviceAuthorizationKey::of(auth), user.clone(), None)
        .await
        .ok()
}

async fn deny<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: &Authorization<F>,
) -> Option<Authorization<F>> {
    fixture
        .device_authorization_service()
        .deny(DeviceAuthorizationKey::of(auth))
        .await
        .ok()
}

fn user_id_of<F: DeviceAuthorizationFixture>(
    fixture: &F,
    auth: Option<&Authorization<F>>,
) -> Option<String> {
    auth.and_then(|auth| auth.user.as_ref())
        .map(|user| fixture.user_id(user))
}

/// `generate_device_code` and `generate_user_code` return unique strings.
/// [contract:device-authorization-service/generatedevicecode-generateusercode-produce-unique-strings]
pub async fn generate_device_code_generate_user_code_produce_unique_strings<
    F: DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let devices = fixture.device_authorization_service();
    let d1 = devices
        .generate_device_code(&setup.client, None)
        .await
        .unwrap();
    let d2 = devices
        .generate_device_code(&setup.client, None)
        .await
        .unwrap();
    let u1 = devices
        .generate_user_code(&setup.client, None)
        .await
        .unwrap();
    let u2 = devices
        .generate_user_code(&setup.client, None)
        .await
        .unwrap();
    assert_ne!(d1, d2, "device codes should not collide");
    assert_ne!(u1, u2, "user codes should not collide");
}

/// `save`, then `get_by_device_code` finds the authorization.
/// [contract:device-authorization-service/save-lookup-device-code]
pub async fn save_lookup_device_code<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let auth = make_device_auth(fixture, &setup).await;
    fixture
        .device_authorization_service()
        .save(auth.clone())
        .await
        .unwrap();
    let fetched = by_device_code(fixture, &auth).await.unwrap();
    assert_eq!(fetched.device_code, auth.device_code);
    assert_eq!(fetched.client.id(), setup.client.id());
}

/// `save`, then `get_by_user_code` finds the authorization.
/// [contract:device-authorization-service/save-lookup-user-code]
pub async fn save_lookup_user_code<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let auth = make_device_auth(fixture, &setup).await;
    fixture
        .device_authorization_service()
        .save(auth.clone())
        .await
        .unwrap();
    let fetched = by_user_code(fixture, &auth).await.unwrap();
    assert_eq!(fetched.user_code, auth.user_code);
}

/// Both lookups return nothing for unknown codes.
/// [contract:device-authorization-service/getbydevicecode-getbyusercode-return-undefined-unknown]
pub async fn get_by_device_code_get_by_user_code_return_undefined_unknown<
    F: DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    setup(fixture).await;
    let devices = fixture.device_authorization_service();
    assert!(
        devices
            .get_by_device_code("missing")
            .await
            .unwrap()
            .is_none()
    );
    assert!(devices.get_by_user_code("missing").await.unwrap().is_none());
}

/// `approve` marks the authorization approved by the user.
/// [contract:device-authorization-service/approve-marks-authorization-approving-user]
pub async fn approve_marks_authorization_approving_user<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let auth = make_device_auth(fixture, &setup).await;
    fixture
        .device_authorization_service()
        .save(auth.clone())
        .await
        .unwrap();
    let approved = approve(fixture, &auth, &setup.user).await.unwrap();
    assert!(approved.authorized);
    assert_eq!(
        user_id_of(fixture, Some(&approved)),
        Some(fixture.user_id(&setup.user))
    );
    assert!(by_device_code(fixture, &auth).await.unwrap().authorized);
}

/// `deny` marks the authorization denied.
/// [contract:device-authorization-service/deny-marks-authorization-denied]
pub async fn deny_marks_authorization_denied<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let auth = make_device_auth(fixture, &setup).await;
    fixture
        .device_authorization_service()
        .save(auth.clone())
        .await
        .unwrap();
    let denied = deny(fixture, &auth).await.unwrap();
    assert!(denied.denied);
    assert!(by_device_code(fixture, &auth).await.unwrap().denied);
}

/// `update_last_polled` records a poll time.
/// [contract:device-authorization-service/updatelastpolled-records-poll-time]
pub async fn update_last_polled_records_poll_time<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let auth = make_device_auth(fixture, &setup).await;
    let devices = fixture.device_authorization_service();
    devices.save(auth.clone()).await.unwrap();
    let updated = devices
        .update_last_polled(DeviceAuthorizationKey::of(&auth), devices.interval())
        .await
        .unwrap();
    assert!(updated.last_polled.is_some());
    assert!(
        by_device_code(fixture, &auth)
            .await
            .unwrap()
            .last_polled
            .is_some()
    );
}

/// `revoke` deletes by record and by device code.
/// [contract:device-authorization-service/revoke-deletes-object-string]
pub async fn revoke_deletes_object_string<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let devices = fixture.device_authorization_service();
    let auth1 = make_device_auth(fixture, &setup).await;
    devices.save(auth1.clone()).await.unwrap();
    assert!(revoke(fixture, &auth1).await);
    assert!(by_device_code(fixture, &auth1).await.is_none());
    let auth2 = make_device_auth(fixture, &setup).await;
    devices.save(auth2.clone()).await.unwrap();
    assert!(revoke_device_code(fixture, &auth2).await);
    assert!(by_device_code(fixture, &auth2).await.is_none());
}

/// `revoke` answers `true` only for the call that removed a live
/// authorization.
/// [contract:device-authorization-service/revoke-answers-true-only-call]
pub async fn revoke_answers_true_only_call<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let auth = make_device_auth(fixture, &setup).await;
    fixture
        .device_authorization_service()
        .save(auth.clone())
        .await
        .unwrap();
    assert!(revoke(fixture, &auth).await);
    assert!(!revoke(fixture, &auth).await);
    assert!(!revoke_device_code(fixture, &auth).await);
}

/// `revoke` by full record clears both lookups.
/// [contract:device-authorization-service/revoke-full-record-clears-both]
pub async fn revoke_full_record_clears_both<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke(fixture, &saved.auth).await);
    assert_unreachable_by_either_code(fixture, &saved.auth, "full record").await;
}

/// `revoke` by raw device code clears both lookups.
/// [contract:device-authorization-service/revoke-raw-device-code-clears]
pub async fn revoke_raw_device_code_clears<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke_device_code(fixture, &saved.auth).await);
    assert_unreachable_by_either_code(fixture, &saved.auth, "device code").await;
}

/// `revoke` accepts the record `get_by_device_code` returns and clears both
/// lookups.
/// [contract:device-authorization-service/revoke-accepts-record-getbydevicecode-returns]
pub async fn revoke_accepts_record_get_by_device_code_returns<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke(fixture, &saved.by_device_code).await);
    assert_unreachable_by_either_code(fixture, &saved.auth, "device-code record").await;
}

/// `revoke` accepts the record `get_by_user_code` returns and clears both
/// lookups.
/// [contract:device-authorization-service/revoke-accepts-record-getbyusercode-returns]
pub async fn revoke_accepts_record_get_by_user_code_returns<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke(fixture, &saved.by_user_code).await);
    assert_unreachable_by_either_code(fixture, &saved.auth, "user-code record").await;
}

/// `revoke` answers `true` once across the records both lookups return.
/// [contract:device-authorization-service/revoke-answers-true-once-across]
pub async fn revoke_answers_true_once_across<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke(fixture, &saved.by_device_code).await);
    assert!(!revoke(fixture, &saved.by_user_code).await);
}

/// `revoke` answers `true` to exactly one of several concurrent claims,
/// whichever record each caller holds.
/// [contract:device-authorization-service/revoke-answers-true-exactly-n]
pub async fn revoke_answers_true_exactly_n<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    for shape in SHAPES {
        let saved = save_device_auth(fixture, &setup).await;
        let saved = &saved;
        let claims = race(|caller| async move {
            let copy = saved.record(shape, caller).clone();
            revoke(fixture, &copy).await
        })
        .await;
        assert_eq!(
            claims.iter().filter(|claimed| **claimed).count(),
            1,
            "{shape:?}: every caller told it claimed the device code mints its own tokens"
        );
        assert_unreachable_by_either_code(fixture, &saved.auth, &format!("{shape:?}")).await;
    }
}

/// `revoke` of a record from `get_by_user_code` consumes the device code.
/// [contract:device-authorization-service/revoke-user-code-hydrated-record]
pub async fn revoke_user_code_hydrated_record<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    approve(fixture, &saved.by_user_code, &setup.user)
        .await
        .expect("approving a pending authorization should succeed");
    assert!(
        revoke(fixture, &saved.by_user_code).await,
        "revoking by the user-code record should claim the authorization"
    );
    assert!(
        by_device_code(fixture, &saved.auth).await.is_none(),
        "a cancelled authorization must not stay redeemable by its device code"
    );
}

/// `approve` accepts the record `get_by_user_code` returns.
/// [contract:device-authorization-service/approve-accepts-record-getbyusercode-returns]
pub async fn approve_accepts_record_get_by_user_code_returns<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    let approved = approve(fixture, &saved.by_user_code, &setup.user)
        .await
        .unwrap();
    assert!(approved.authorized);
    let refetched = by_device_code(fixture, &saved.auth).await;
    assert!(refetched.as_ref().is_some_and(|auth| auth.authorized));
    assert_eq!(
        user_id_of(fixture, refetched.as_ref()),
        Some(fixture.user_id(&setup.user))
    );
}

/// `approve` accepts the record `get_by_device_code` returns.
/// [contract:device-authorization-service/approve-accepts-record-getbydevicecode-returns]
pub async fn approve_accepts_record_get_by_device_code_returns<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    approve(fixture, &saved.by_device_code, &setup.user)
        .await
        .expect("approving by the device-code record should succeed");
    assert!(
        by_user_code(fixture, &saved.auth)
            .await
            .is_some_and(|auth| auth.authorized)
    );
}

/// `deny` accepts the record `get_by_user_code` returns.
/// [contract:device-authorization-service/deny-accepts-record-getbyusercode-returns]
pub async fn deny_accepts_record_get_by_user_code_returns<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    let denied = deny(fixture, &saved.by_user_code).await.unwrap();
    assert!(denied.denied);
    assert!(
        by_device_code(fixture, &saved.auth)
            .await
            .is_some_and(|auth| auth.denied)
    );
}

/// `approve` refuses an authorization already claimed, without restoring it.
/// [contract:device-authorization-service/approve-refuses-authorization-was-already]
pub async fn approve_refuses_authorization_was_already<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke(fixture, &saved.auth).await);
    assert!(
        approve(fixture, &saved.by_user_code, &setup.user)
            .await
            .is_none(),
        "approving a claimed or cancelled authorization must fail"
    );
    assert_unreachable_by_either_code(fixture, &saved.auth, "approve after claim").await;
}

/// `deny` refuses an authorization already claimed, without restoring it.
/// [contract:device-authorization-service/deny-refuses-authorization-was-already]
pub async fn deny_refuses_authorization_was_already<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    assert!(revoke(fixture, &saved.auth).await);
    assert!(
        deny(fixture, &saved.by_user_code).await.is_none(),
        "denying a claimed or cancelled authorization must fail"
    );
    assert_unreachable_by_either_code(fixture, &saved.auth, "deny after claim").await;
}

/// `approve` refuses an authorization already approved, keeping the first
/// approval.
/// [contract:device-authorization-service/approve-refuses-authorization-user-already]
pub async fn approve_refuses_authorization_user_already<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    let other = fixture.make_user(2);
    fixture.add_user(&other, "pw").await;
    approve(fixture, &saved.by_user_code, &setup.user)
        .await
        .expect("the first approval should succeed");
    assert!(
        approve(fixture, &saved.by_user_code, &other)
            .await
            .is_none(),
        "a second approval must not re-bind the device to another user"
    );
    let refetched = by_device_code(fixture, &saved.auth).await;
    assert_eq!(
        user_id_of(fixture, refetched.as_ref()),
        Some(fixture.user_id(&setup.user))
    );
}

/// `approve` refuses a denied authorization, which stays denied.
/// [contract:device-authorization-service/approve-refuses-denied-authorization-which]
pub async fn approve_refuses_denied_authorization_which<F: DeviceAuthorizationFixture>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    deny(fixture, &saved.by_user_code)
        .await
        .expect("denying a pending authorization should succeed");
    assert!(
        approve(fixture, &saved.by_user_code, &setup.user)
            .await
            .is_none(),
        "a decision is final: approve after deny must fail"
    );
    let refetched = by_device_code(fixture, &saved.auth).await.unwrap();
    assert!(refetched.denied);
    assert!(!refetched.authorized);
}

/// `deny` refuses an approved authorization, which stays approved.
/// [contract:device-authorization-service/deny-refuses-approved-authorization-which]
pub async fn deny_refuses_approved_authorization_which<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    approve(fixture, &saved.by_user_code, &setup.user)
        .await
        .expect("approving a pending authorization should succeed");
    assert!(
        deny(fixture, &saved.by_user_code).await.is_none(),
        "a decision is final: deny after approve must fail; cancel with revoke"
    );
    let refetched = by_device_code(fixture, &saved.auth).await.unwrap();
    assert!(refetched.authorized);
    assert!(!refetched.denied);
}

struct Expired<T: OAuth2Types> {
    auth: DeviceAuthorization<T>,
    by_user_code: DeviceAuthorization<T>,
}

async fn save_expired<F: DeviceAuthorizationFixture>(
    fixture: &F,
    setup: &Setup<Types<F>>,
) -> Expired<Types<F>> {
    let mut auth = make_device_auth(fixture, setup).await;
    auth.expires_at = SystemTime::now() - Duration::from_secs(1);
    let devices = fixture.device_authorization_service();
    devices.save(auth.clone()).await.unwrap();
    let by_user_code = devices
        .get_by_user_code(auth.user_code.expose_secret())
        .await
        .unwrap()
        .expect("get_by_user_code should resolve what was saved");
    Expired { auth, by_user_code }
}

/// `approve` refuses an expired authorization.
/// [contract:device-authorization-service/approve-refuses-expired-authorization]
pub async fn approve_refuses_expired_authorization<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_expired(fixture, &setup).await;
    assert!(
        approve(fixture, &saved.by_user_code, &setup.user)
            .await
            .is_none(),
        "an expired authorization must not be approved"
    );
    assert!(
        !by_device_code(fixture, &saved.auth)
            .await
            .is_some_and(|auth| auth.authorized)
    );
}

/// `deny` refuses an expired authorization.
/// [contract:device-authorization-service/deny-refuses-expired-authorization]
pub async fn deny_refuses_expired_authorization<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let saved = save_expired(fixture, &setup).await;
    assert!(
        deny(fixture, &saved.by_user_code).await.is_none(),
        "an expired authorization must not be denied"
    );
    assert!(
        !by_device_code(fixture, &saved.auth)
            .await
            .is_some_and(|auth| auth.denied)
    );
}

/// `approve` takes effect for exactly one of several concurrent approvals,
/// and the stored approval is the one `approve` reported.
/// [contract:device-authorization-service/approve-takes-effect-exactly-n]
pub async fn approve_takes_effect_exactly_n<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let other = fixture.make_user(2);
    fixture.add_user(&other, "pw").await;
    for shape in SHAPES {
        let saved = save_device_auth(fixture, &setup).await;
        let (saved, setup, other) = (&saved, &setup, &other);
        let results = race(|caller| async move {
            let copy = saved.record(shape, caller).clone();
            let user = if caller % 4 < 2 { &setup.user } else { other };
            approve(fixture, &copy, user).await
        })
        .await;
        let approved: Vec<_> = results.iter().flatten().collect();
        assert_eq!(
            approved.len(),
            1,
            "{shape:?}: approval must be one conditional write on a pending record"
        );
        let refetched = by_device_code(fixture, &saved.auth).await;
        assert_eq!(
            user_id_of(fixture, refetched.as_ref()),
            user_id_of(fixture, approved.first().copied()),
            "{shape:?}: the stored approval must be the one approve reported"
        );
    }
}

#[derive(Clone, Copy, Debug)]
enum Lag {
    None,
    Yield,
    Millis(u64),
}

/// `approve` racing a claim never brings the claimed authorization back.
/// [contract:device-authorization-service/approve-racing-claim-never-restores]
pub async fn approve_racing_claim_never_restores<F: DeviceAuthorizationFixture>(fixture: &F) {
    let setup = setup(fixture).await;
    let approvals = CONCURRENT_CALLERS / 2;
    for lag in [Lag::None, Lag::Yield, Lag::Millis(1), Lag::Millis(3)] {
        let saved = save_device_auth(fixture, &setup).await;
        let (saved, setup) = (&saved, &setup);
        let claims = race(|caller| async move {
            if caller < approvals {
                let copy = saved.by_user_code.clone();
                approve(fixture, &copy, &setup.user).await;
                return false;
            }
            match lag {
                Lag::None => {}
                Lag::Yield => super::yield_now().await,
                Lag::Millis(millis) => super::sleep(Duration::from_millis(millis)).await,
            }
            let copy = saved.by_device_code.clone();
            revoke(fixture, &copy).await
        })
        .await;
        assert_eq!(
            claims.iter().filter(|claimed| **claimed).count(),
            1,
            "{lag:?}: exactly one revoke claims the authorization"
        );
        assert_unreachable_by_either_code(fixture, &saved.auth, &format!("{lag:?}")).await;
    }
}

/// `update_last_polled` accepts the record `get_by_device_code` returns.
/// [contract:device-authorization-service/updatelastpolled-accepts-record-getbydevicecode-returns]
pub async fn update_last_polled_accepts_record_get_by_device_code_returns<
    F: DeviceAuthorizationFixture,
>(
    fixture: &F,
) {
    let setup = setup(fixture).await;
    let saved = save_device_auth(fixture, &setup).await;
    let devices = fixture.device_authorization_service();
    let updated = devices
        .update_last_polled(
            DeviceAuthorizationKey::of(&saved.by_device_code),
            devices.interval(),
        )
        .await
        .unwrap();
    assert!(updated.last_polled.is_some());
    assert!(
        by_device_code(fixture, &saved.auth)
            .await
            .is_some_and(|auth| auth.last_polled.is_some()),
        "the poll time must be visible to the next read"
    );
}
