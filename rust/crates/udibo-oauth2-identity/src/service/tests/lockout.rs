//! `describe("IdentityService lockout")`.

use std::num::NonZeroU32;

use super::*;
use crate::lockout::{DefaultAccountLockout, MemoryLockoutStore};

pub(in crate::service) fn account_lockout(max_attempts: u32) -> Arc<dyn AccountLockout> {
    Arc::new(
        DefaultAccountLockout::new(Arc::new(MemoryLockoutStore::new()))
            .with_max_attempts(NonZeroU32::new(max_attempts).unwrap())
            .with_lock_duration(Duration::from_secs(60)),
    )
}

struct LockoutService {
    service: IdentityService<Store>,
    events: Events,
    unlocks: Outbox,
}

fn make_lockout_service(mode: ProtectionMode) -> LockoutService {
    let store = Store::new();
    let events = Events::default();
    let unlocks = Outbox::default();
    let mut delivery = hooks();
    delivery.send_account_unlock = Some(unlocks.hook());
    let service = builder(&store)
        .tokens(tokens())
        .lockout(account_lockout(3))
        .protection_mode(mode)
        .delivery(delivery)
        .base_url("https://app.example")
        .event_hook(events.hook())
        .build()
        .unwrap();
    LockoutService {
        service,
        events,
        unlocks,
    }
}

fn sign_up_alice(service: &IdentityService<Store>) -> TestUser {
    sign_up(service, "hunter2hunter2", email("a@b.co"))
}

#[test]
fn locks_after_repeated_failures_and_rejects_even_the_correct_password() {
    let made = make_lockout_service(ProtectionMode::Enforce);
    let user = sign_up_alice(&made.service);
    for _ in 0..3 {
        assert_eq!(sign_in(&made.service, "a@b.co", "wrong"), None);
    }
    assert!(matches!(
        made.events.last("lockout"),
        IdentityEvent::Lockout { user_id, failures: 3, enforced: true, .. } if user_id == user.id
    ));
    assert_eq!(sign_in(&made.service, "a@b.co", "hunter2hunter2"), None);
    made.events.last("sign_in.locked");
}

#[test]
fn resets_the_failure_count_on_a_successful_sign_in() {
    let made = make_lockout_service(ProtectionMode::Enforce);
    sign_up_alice(&made.service);
    for _ in 0..2 {
        sign_in(&made.service, "a@b.co", "wrong");
        sign_in(&made.service, "a@b.co", "wrong");
        assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    }
    assert!(made.events.of("lockout").is_empty());
}

#[test]
fn log_only_mode_records_lockout_events_but_never_blocks() {
    let made = make_lockout_service(ProtectionMode::LogOnly);
    sign_up_alice(&made.service);
    for _ in 0..4 {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    assert!(matches!(
        made.events.last("lockout"),
        IdentityEvent::Lockout {
            enforced: false,
            ..
        }
    ));
    assert!(matches!(
        made.events.last("sign_in.locked"),
        IdentityEvent::SignInLocked {
            enforced: false,
            ..
        }
    ));
    assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
}

#[test]
fn log_only_mode_emits_rate_limited_without_failing() {
    let store = Store::new();
    let events = Events::default();
    let service = builder(&store)
        .rate_limiter(limiter(1))
        .protection_mode(ProtectionMode::LogOnly)
        .event_hook(events.hook())
        .build()
        .unwrap();
    sign_in(&service, "ghost@b.co", "x");
    sign_in(&service, "ghost@b.co", "x");
    assert!(matches!(
        events.last("sign_in.rate_limited"),
        IdentityEvent::SignInRateLimited {
            enforced: false,
            ..
        }
    ));
}

#[test]
fn unlock_account_clears_the_lock_via_the_emailed_single_use_token() {
    let made = make_lockout_service(ProtectionMode::Enforce);
    let user = sign_up_alice(&made.service);
    for _ in 0..3 {
        sign_in(&made.service, "a@b.co", "wrong");
    }
    assert_eq!(sign_in(&made.service, "a@b.co", "hunter2hunter2"), None);
    run(made.service.request_account_unlock(&user.id, "a@b.co")).unwrap();
    let token = made.unlocks.token(0);
    assert_eq!(
        made.unlocks.all()[0].url.as_deref(),
        Some(format!("https://app.example/unlock-account?token={token}").as_str())
    );
    made.events.last("account_unlock.requested");
    assert_eq!(
        run(made.service.unlock_account(&token)).unwrap(),
        UnlockAccountResult::Success {
            user_id: user.id.clone()
        }
    );
    made.events.last("account_unlock.completed");
    assert!(sign_in(&made.service, "a@b.co", "hunter2hunter2").is_some());
    assert_eq!(
        run(made.service.unlock_account(&token)).unwrap(),
        UnlockAccountResult::Invalid
    );
    assert_eq!(
        run(made.service.unlock_account("garbage")).unwrap(),
        UnlockAccountResult::Invalid
    );
}

#[test]
fn reset_password_clears_an_active_lockout() {
    let store = Store::new();
    let resets = Outbox::default();
    let mut delivery = hooks();
    delivery.send_password_reset = Some(resets.hook());
    let service = builder(&store)
        .tokens(tokens())
        .lockout(account_lockout(3))
        .delivery(delivery)
        .build()
        .unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    for _ in 0..3 {
        sign_in(&service, "a@b.co", "wrong");
    }
    assert_eq!(sign_in(&service, "a@b.co", "hunter2hunter2"), None);
    run(service.request_password_reset("a@b.co")).unwrap();
    assert!(
        run(service.reset_password(&resets.token(0), "brand-new-pass-1"))
            .unwrap()
            .is_some()
    );
    assert!(sign_in(&service, "a@b.co", "brand-new-pass-1").is_some());
}

#[test]
fn reset_sign_in_throttle_clears_one_identifiers_rate_window() {
    let store = Store::new();
    let service = builder(&store).rate_limiter(limiter(2)).build().unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    sign_in(&service, "a@b.co", "wrong");
    sign_in(&service, "a@b.co", "wrong");
    assert!(run(service.sign_in("a@b.co", "hunter2hunter2")).is_err());
    run(service.reset_sign_in_throttle("a@b.co")).unwrap();
    assert!(sign_in(&service, "a@b.co", "hunter2hunter2").is_some());
}

#[test]
fn reset_sign_in_throttle_clears_the_window_an_untrimmed_identifier_filled() {
    let store = Store::new();
    let service = builder(&store).rate_limiter(limiter(2)).build().unwrap();
    sign_up(&service, "hunter2hunter2", email("a@b.co"));
    sign_in(&service, " a@b.co ", "wrong");
    sign_in(&service, "a@b.co", "wrong");
    assert!(
        run(service.sign_in("a@b.co ", "hunter2hunter2")).is_err(),
        "whitespace variants must share one sign-in window"
    );
    run(service.reset_sign_in_throttle("  a@b.co  ")).unwrap();
    assert!(
        sign_in(&service, "a@b.co", "hunter2hunter2").is_some(),
        "the reset must clear the very window sign-in filled"
    );
}
