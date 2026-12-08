//! `describe("IdentityService bring-your-own protections")` and
//! `describe("IdentityService per-flow rate limiters")`. TypeScript's two
//! "offers no ... on the otp option" cases check option types with
//! `@ts-expect-error`; `sign_in_codes(store, codes)` takes no limiter or
//! mode, so there is nothing to call.

use std::time::{SystemTime, UNIX_EPOCH};

use super::passwordless::make_passwordless_service;
use super::*;
use crate::lockout::{AccountLockout, LockoutFailureResult, LockoutStatus};
use crate::rate_limit::{RateLimitResult, RateLimiter};

#[derive(Default)]
struct LimiterLog {
    checked: Vec<String>,
    cleared: Vec<String>,
}

/// `recordingLimiter`: logs every key; denies with a 60 s retry when
/// `allowed` is false.
#[derive(Clone)]
struct RecordingLimiter {
    allowed: bool,
    log: Arc<Mutex<LimiterLog>>,
}

impl RecordingLimiter {
    fn new() -> Self {
        Self::with_allowed(true)
    }

    fn with_allowed(allowed: bool) -> Self {
        Self {
            allowed,
            log: Arc::default(),
        }
    }

    fn limiter(&self) -> Option<Arc<dyn RateLimiter>> {
        Some(Arc::new(self.clone()))
    }

    fn checked(&self) -> Vec<String> {
        self.log.lock().unwrap().checked.clone()
    }

    fn cleared(&self) -> Vec<String> {
        self.log.lock().unwrap().cleared.clone()
    }
}

#[async_trait]
impl RateLimiter for RecordingLimiter {
    async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
        self.log.lock().unwrap().checked.push(key.to_owned());
        let retry = if self.allowed {
            Duration::ZERO
        } else {
            Duration::from_secs(60)
        };
        Ok(RateLimitResult::new(self.allowed, 0, UNIX_EPOCH, retry))
    }

    async fn reset(&self, key: &str) -> Result<(), IdentityError> {
        self.log.lock().unwrap().cleared.push(key.to_owned());
        Ok(())
    }
}

fn limited(
    rate_limiter: Option<Arc<dyn RateLimiter>>,
    rate_limiters: IdentityRateLimiters,
) -> super::passwordless::Passwordless {
    make_passwordless_service(
        |builder| {
            let builder = builder.rate_limiters(rate_limiters);
            match rate_limiter {
                Some(limiter) => builder.rate_limiter(limiter),
                None => builder,
            }
        },
        SignInCodes::default(),
    )
}

/// `runEveryFlow`: each flow once, outcomes ignored.
fn run_every_flow(service: &IdentityService<Store>, user_id: &str) {
    let _ = run(service.sign_in("a@b.co", "hunter2hunter2"));
    let _ = run(service.request_password_reset("a@b.co"));
    let _ = run(service.request_email_verification(user_id, "a@b.co"));
    let _ = run(service.request_account_unlock(user_id, "a@b.co"));
    let _ = run(service.request_sign_in_link("a@b.co", SignInLinkRequest::new()));
    let _ = run(service.request_sign_in_code("a@b.co"));
}

fn strings(keys: &[&str]) -> Vec<String> {
    keys.iter().map(|key| (*key).to_owned()).collect()
}

#[test]
fn drives_a_caller_rate_limiter_from_sign_in() {
    #[derive(Default)]
    struct DenySecond(Mutex<LimiterLog>);

    #[async_trait]
    impl RateLimiter for DenySecond {
        async fn check(&self, key: &str) -> Result<RateLimitResult, IdentityError> {
            let mut log = self.0.lock().unwrap();
            log.checked.push(key.to_owned());
            let allowed = log.checked.len() < 2;
            let retry = if allowed {
                Duration::ZERO
            } else {
                Duration::from_secs(90)
            };
            Ok(RateLimitResult::new(allowed, 0, UNIX_EPOCH, retry))
        }

        async fn reset(&self, key: &str) -> Result<(), IdentityError> {
            self.0.lock().unwrap().cleared.push(key.to_owned());
            Ok(())
        }
    }

    let store = Store::new();
    let limiter = Arc::new(DenySecond::default());
    let service = builder(&store)
        .rate_limiter(limiter.clone())
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));

    assert!(sign_in(&service, "a@b.co", "hunter2hunter2").is_some());
    {
        let log = limiter.0.lock().unwrap();
        assert_eq!(log.checked, strings(&["signin:a@b.co"]));
        assert_eq!(log.cleared, strings(&["signin:a@b.co"]));
    }

    let error = run(service.sign_in("a@b.co", "hunter2hunter2")).unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_secs(90)));
}

#[test]
fn drives_a_caller_lockout_from_sign_in() {
    #[derive(Default)]
    struct State {
        failures: u32,
        locked_until: Option<SystemTime>,
    }

    #[derive(Default)]
    struct TwoStrikes(Mutex<State>);

    #[async_trait]
    impl AccountLockout for TwoStrikes {
        async fn status(&self, _user_id: &str) -> Result<LockoutStatus, IdentityError> {
            let state = self.0.lock().unwrap();
            let locked = state
                .locked_until
                .is_some_and(|until| until > SystemTime::now());
            Ok(LockoutStatus::new(
                locked,
                state.failures,
                state.locked_until.filter(|_| locked),
            ))
        }

        async fn reserve_attempt(
            &self,
            _user_id: &str,
        ) -> Result<LockoutFailureResult, IdentityError> {
            let mut state = self.0.lock().unwrap();
            state.failures += 1;
            let just_locked = state.failures == 2;
            if just_locked {
                state.locked_until = Some(SystemTime::now() + Duration::from_secs(60));
            }
            Ok(LockoutFailureResult::new(
                state.failures,
                state.locked_until.is_some(),
                just_locked,
                state.locked_until,
            ))
        }

        async fn release_attempt(&self, _user_id: &str) -> Result<bool, IdentityError> {
            self.0.lock().unwrap().failures -= 1;
            Ok(true)
        }

        async fn reset(&self, _user_id: &str) -> Result<(), IdentityError> {
            *self.0.lock().unwrap() = State::default();
            Ok(())
        }
    }

    let store = Store::new();
    let events = Events::default();
    let lockout = Arc::new(TwoStrikes::default());
    let service = builder(&store)
        .lockout(lockout.clone())
        .event_hook(events.hook())
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));

    for _ in 0..2 {
        assert_eq!(sign_in(&service, "a@b.co", "wrong"), None);
    }
    assert_eq!(lockout.0.lock().unwrap().failures, 2);
    events.last("lockout");

    assert_eq!(sign_in(&service, "a@b.co", "hunter2hunter2"), None);
    events.last("sign_in.locked");
}

#[test]
fn routes_each_flow_to_its_own_configured_limiter() {
    let shared = RecordingLimiter::new();
    let per_flow: [RecordingLimiter; 6] = std::array::from_fn(|_| RecordingLimiter::new());
    let [sign_in_l, reset, verify, unlock, link, otp] = &per_flow;
    let made = limited(
        shared.limiter(),
        IdentityRateLimiters {
            sign_in: sign_in_l.limiter(),
            password_reset: reset.limiter(),
            email_verification: verify.limiter(),
            account_unlock: unlock.limiter(),
            sign_in_link: link.limiter(),
            sign_in_code: otp.limiter(),
        },
    );
    let user = made.sign_up();

    run_every_flow(&made.service, &user.id);

    assert!(shared.checked().is_empty());
    assert_eq!(sign_in_l.checked(), strings(&["signin:a@b.co"]));
    assert_eq!(reset.checked(), strings(&["pwreset:a@b.co"]));
    assert_eq!(verify.checked(), vec![format!("verifyemail:{}", user.id)]);
    assert_eq!(unlock.checked(), vec![format!("unlock:{}", user.id)]);
    assert_eq!(link.checked(), strings(&["pwless:a@b.co"]));
    assert_eq!(otp.checked(), strings(&["otp:signin:a@b.co"]));
}

#[test]
fn falls_back_to_the_shared_limiter_for_every_unset_flow() {
    let shared = RecordingLimiter::new();
    let made = limited(shared.limiter(), IdentityRateLimiters::default());
    let user = made.sign_up();

    run_every_flow(&made.service, &user.id);

    assert_eq!(
        shared.checked(),
        vec![
            "signin:a@b.co".to_owned(),
            "pwreset:a@b.co".to_owned(),
            format!("verifyemail:{}", user.id),
            format!("unlock:{}", user.id),
            "pwless:a@b.co".to_owned(),
            "otp:signin:a@b.co".to_owned(),
        ]
    );
}

#[test]
fn case_folds_every_email_addressed_key_so_casing_variants_share_a_window() {
    let shared = RecordingLimiter::new();
    let made = limited(shared.limiter(), IdentityRateLimiters::default());
    let user = made.sign_up();

    run(made.service.request_password_reset("A@B.co")).unwrap();
    run(made
        .service
        .request_sign_in_link("A@B.co", SignInLinkRequest::new()))
    .unwrap();
    run(made.service.request_sign_in_code("A@B.co")).unwrap();
    run(made.service.request_email_verification(&user.id, "A@B.co")).unwrap();

    assert_eq!(
        shared.checked(),
        vec![
            "pwreset:a@b.co".to_owned(),
            "pwless:a@b.co".to_owned(),
            "otp:signin:a@b.co".to_owned(),
            format!("verifyemail:{}", user.id),
        ]
    );
}

#[test]
fn keys_the_sign_in_window_on_the_trimmed_lower_cased_identifier() {
    let shared = RecordingLimiter::new();
    let made = limited(shared.limiter(), IdentityRateLimiters::default());
    made.sign_up();

    sign_in(&made.service, "A@b.co", "x");
    sign_in(&made.service, " a@b.co ", "x");

    assert_eq!(
        shared.checked(),
        strings(&["signin:a@b.co", "signin:a@b.co"])
    );
}

#[test]
fn falls_back_per_flow_overriding_only_the_keys_that_are_set() {
    let shared = RecordingLimiter::new();
    let reset = RecordingLimiter::new();
    let made = limited(
        shared.limiter(),
        IdentityRateLimiters {
            password_reset: reset.limiter(),
            ..IdentityRateLimiters::default()
        },
    );
    let user = made.sign_up();

    run_every_flow(&made.service, &user.id);

    assert_eq!(reset.checked(), strings(&["pwreset:a@b.co"]));
    assert_eq!(
        shared.checked(),
        vec![
            "signin:a@b.co".to_owned(),
            format!("verifyemail:{}", user.id),
            format!("unlock:{}", user.id),
            "pwless:a@b.co".to_owned(),
            "otp:signin:a@b.co".to_owned(),
        ]
    );
}

#[test]
fn throttles_an_email_sending_flow_while_sign_in_stays_allowed() {
    let made = limited(
        Some(limiter(10)),
        IdentityRateLimiters {
            password_reset: Some(limiter(1)),
            ..IdentityRateLimiters::default()
        },
    );
    made.sign_up();

    run(made.service.request_password_reset("a@b.co")).unwrap();
    assert_eq!(
        code(run(made.service.request_password_reset("a@b.co"))),
        IdentityErrorCode::RateLimited
    );

    for _ in 0..3 {
        assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    }
}

#[test]
fn runs_a_code_request_through_the_sign_in_code_limiter_once_known_email_or_not() {
    let otp = RecordingLimiter::new();
    let made = limited(
        None,
        IdentityRateLimiters {
            sign_in_code: otp.limiter(),
            ..IdentityRateLimiters::default()
        },
    );
    made.sign_up();

    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    run(made.service.request_sign_in_code("nobody@b.co")).unwrap();

    assert_eq!(
        otp.checked(),
        strings(&["otp:signin:a@b.co", "otp:signin:nobody@b.co"])
    );
    assert_eq!(made.codes.all().len(), 1);
}

#[test]
fn applies_a_per_flow_limiter_with_no_shared_limiter_configured() {
    let reset = RecordingLimiter::new();
    let made = limited(
        None,
        IdentityRateLimiters {
            password_reset: reset.limiter(),
            ..IdentityRateLimiters::default()
        },
    );
    let user = made.sign_up();

    run_every_flow(&made.service, &user.id);

    assert_eq!(reset.checked(), strings(&["pwreset:a@b.co"]));
}

#[test]
fn resets_the_sign_in_window_on_the_sign_in_limiter_not_the_shared_one() {
    let shared = RecordingLimiter::new();
    let sign_in_l = RecordingLimiter::new();
    let made = limited(
        shared.limiter(),
        IdentityRateLimiters {
            sign_in: sign_in_l.limiter(),
            ..IdentityRateLimiters::default()
        },
    );
    made.sign_up();

    assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    run(made.service.reset_sign_in_throttle("a@b.co")).unwrap();

    assert_eq!(
        sign_in_l.cleared(),
        strings(&["signin:a@b.co", "signin:a@b.co"])
    );
    assert!(shared.cleared().is_empty());
}

#[test]
fn resets_the_sign_in_code_window_on_the_sign_in_code_limiter() {
    let shared = RecordingLimiter::new();
    let otp = RecordingLimiter::new();
    let made = limited(
        shared.limiter(),
        IdentityRateLimiters {
            sign_in_code: otp.limiter(),
            ..IdentityRateLimiters::default()
        },
    );
    let user = made.sign_up();

    run(made.service.request_sign_in_code("a@b.co")).unwrap();
    assert_eq!(
        made.verify(&made.code(0)),
        VerifySignInCodeResult::Success { user_id: user.id }
    );

    assert_eq!(otp.cleared(), strings(&["otp:signin:a@b.co"]));
    assert!(shared.cleared().is_empty());
}

#[test]
fn blocks_a_flow_whose_own_limiter_denies_even_when_the_shared_one_allows() {
    let shared = RecordingLimiter::new();
    let link = RecordingLimiter::with_allowed(false);
    let made = limited(
        shared.limiter(),
        IdentityRateLimiters {
            sign_in_link: link.limiter(),
            ..IdentityRateLimiters::default()
        },
    );
    made.sign_up();

    let error = run(made
        .service
        .request_sign_in_link("a@b.co", SignInLinkRequest::new()))
    .unwrap_err();
    assert_eq!(error.code(), IdentityErrorCode::RateLimited);
    assert_eq!(error.retry_after(), Some(Duration::from_secs(60)));
    run(made.service.request_password_reset("a@b.co")).unwrap();
}

#[test]
fn bounds_the_mail_flows_per_address_when_no_limiter_is_configured() {
    let made = limited(None, IdentityRateLimiters::default());
    made.sign_up();

    for _ in 0..10 {
        run(made.service.request_password_reset("a@b.co")).unwrap();
    }
    assert_eq!(
        code(run(made.service.request_password_reset("A@B.co"))),
        IdentityErrorCode::RateLimited
    );
    run(made.service.request_password_reset("other@b.co")).unwrap();
    for _ in 0..12 {
        assert!(sign_in(&made.service, "a@b.co", "wrong").is_none());
    }
}
