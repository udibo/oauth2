//! [`Clock`], the source of the current time for expiry checks.

use std::fmt::Debug;
use std::time::{Duration, SystemTime};

/// The source of the current time. Services take one so tests can fix the
/// time; production code uses [`SystemClock`].
pub trait Clock: Debug + Send + Sync {
    /// The current time.
    fn now(&self) -> SystemTime;
}

/// The operating system's clock. On `wasm32-unknown-unknown`, where
/// [`SystemTime::now`] panics, it reads JavaScript's `Date.now()`.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    #[cfg(not(all(target_family = "wasm", target_os = "unknown")))]
    fn now(&self) -> SystemTime {
        SystemTime::now()
    }

    #[cfg(all(target_family = "wasm", target_os = "unknown"))]
    fn now(&self) -> SystemTime {
        let millis = js_sys::Date::now();
        std::time::Duration::try_from_secs_f64(millis / 1000.0)
            .ok()
            .and_then(|since| SystemTime::UNIX_EPOCH.checked_add(since))
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }
}

/// Whole seconds since the Unix epoch, as JWT `iat`, `exp` and `nbf` claims
/// use; 0 for a time before the epoch.
pub fn epoch_seconds(clock: &(impl Clock + ?Sized)) -> u64 {
    clock
        .now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

/// Whether a stored expiry time has passed (`spec/expiry.yaml`,
/// `stored-expiry-inclusive`): `now >= expires_at + skew`, both compared in
/// whole milliseconds since the Unix epoch. Use it for an access token's,
/// refresh token's, refresh token family's, authorization code's or device
/// code's expiry; a credential with no expiry never expires by time.
pub fn is_stored_expired(now: SystemTime, expires_at: SystemTime, skew: Duration) -> bool {
    let skew = i128::try_from(skew.as_millis()).unwrap_or(i128::MAX);
    epoch_millis(now) >= epoch_millis(expires_at).saturating_add(skew)
}

/// Whether a JWT has expired by its `exp` claim (`spec/expiry.yaml`,
/// `jwt-exp-whole-seconds` and `jwt-exp-required`): when
/// `floor(now in milliseconds / 1000) >= exp + skew`. A fractional `exp` is
/// compared as is. An `exp` that is not a number, or whose sum with `skew`
/// is not finite, has expired. A missing `exp` has expired when `required`,
/// which it is for access tokens and ID tokens; only a general JWT reader
/// (for example, an `id_token_hint`) or an explicit issuer exception passes `false`.
pub fn is_jwt_expired(
    now: SystemTime,
    exp: Option<&serde_json::Value>,
    skew: Duration,
    required: bool,
) -> bool {
    let Some(exp) = exp else {
        return required;
    };
    let Some(exp) = exp.as_f64() else {
        return true;
    };
    let limit = exp + skew.as_secs_f64();
    if !limit.is_finite() {
        return true;
    }
    #[expect(
        clippy::cast_precision_loss,
        reason = "epoch seconds stay far below 2^53"
    )]
    let now = epoch_millis(now).div_euclid(1000) as f64;
    now >= limit
}

pub(crate) fn epoch_millis(time: SystemTime) -> i128 {
    match time.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(since) => i128::try_from(since.as_millis()).unwrap_or(i128::MAX),
        Err(before) => {
            let before = before.duration();
            let millis = i128::try_from(before.as_millis()).unwrap_or(i128::MAX);
            if before.subsec_nanos() % 1_000_000 == 0 {
                -millis
            } else {
                -millis - 1
            }
        }
    }
}

impl<C: Clock + ?Sized> Clock for std::sync::Arc<C> {
    fn now(&self) -> SystemTime {
        (**self).now()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(
        dead_code,
        clippy::unwrap_used,
        clippy::panic,
        clippy::indexing_slicing,
        reason = "tests fail by panicking, and each feature's tests use a part of the clocks"
    )]

    use std::sync::{Arc, Mutex};

    use super::*;

    /// A clock that never moves.
    #[derive(Debug)]
    pub(crate) struct Fixed(pub(crate) SystemTime);

    impl Clock for Fixed {
        fn now(&self) -> SystemTime {
            self.0
        }
    }

    /// A clock that moves only when a test moves it.
    #[derive(Debug)]
    pub(crate) struct ManualClock(Mutex<SystemTime>);

    impl ManualClock {
        pub(crate) fn new() -> Arc<Self> {
            Self::at(1_700_000_000)
        }

        pub(crate) fn at(seconds: u64) -> Arc<Self> {
            Arc::new(Self(Mutex::new(
                SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
            )))
        }

        pub(crate) fn advance(&self, by: Duration) {
            *self.0.lock().unwrap() += by;
        }

        pub(crate) fn set_millis(&self, millis: u64) {
            *self.0.lock().unwrap() = SystemTime::UNIX_EPOCH + Duration::from_millis(millis);
        }
    }

    impl Clock for ManualClock {
        fn now(&self) -> SystemTime {
            *self.0.lock().unwrap()
        }
    }

    #[test]
    fn system_clock_reads_the_current_time() {
        let before = SystemTime::now();
        let now = SystemClock.now();
        assert!(now >= before);
        assert!(now <= SystemTime::now());
    }

    #[test]
    fn epoch_seconds_rounds_down() {
        let clock = Fixed(SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_999));
        assert_eq!(epoch_seconds(&clock), 1_700_000_000);
        let before = Fixed(SystemTime::UNIX_EPOCH - Duration::from_secs(1));
        assert_eq!(epoch_seconds(&before), 0);
    }

    #[test]
    fn a_shared_clock_is_a_clock() {
        let time = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let clock: Arc<dyn Clock> = Arc::new(Fixed(time));
        assert_eq!(clock.now(), time);
    }

    /// Each case of `spec/expiry.yaml` as `key: value` pairs. The file is flat
    /// YAML written by hand, so a line reader is enough.
    fn spec_cases() -> Vec<std::collections::HashMap<String, String>> {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../spec/expiry.yaml");
        let text = std::fs::read_to_string(path).unwrap();
        let cases = text.split("\ncases:").nth(1).unwrap();
        cases
            .split("\n  - ")
            .skip(1)
            .map(|block| {
                block
                    .lines()
                    .filter_map(|line| line.trim().split_once(": "))
                    .map(|(key, value)| (key.to_owned(), value.to_owned()))
                    .collect()
            })
            .collect()
    }

    fn at_millis(millis: i64) -> SystemTime {
        let magnitude = Duration::from_millis(millis.unsigned_abs());
        if millis < 0 {
            SystemTime::UNIX_EPOCH - magnitude
        } else {
            SystemTime::UNIX_EPOCH + magnitude
        }
    }

    #[test]
    fn expiry_follows_every_spec_case() {
        let cases = spec_cases();
        assert!(cases.len() >= 16);
        for case in &cases {
            let now = at_millis(case["now_ms"].parse().unwrap());
            let skew =
                Duration::from_secs(case.get("skew_seconds").map_or(0, |s| s.parse().unwrap()));
            let expected: bool = case["expired"].parse().unwrap();
            let actual = match case["kind"].as_str() {
                "jwt" => {
                    let exp = case
                        .get("exp")
                        .map(|text| serde_json::from_str::<serde_json::Value>(text).unwrap());
                    let required = case.get("required").is_none_or(|r| r == "true");
                    is_jwt_expired(now, exp.as_ref(), skew, required)
                }
                "stored" => {
                    let expires_at = at_millis(case["expires_at_ms"].parse().unwrap());
                    is_stored_expired(now, expires_at, skew)
                }
                kind => panic!("unknown case kind {kind}"),
            };
            assert_eq!(actual, expected, "{case:?}");
        }
    }

    #[test]
    fn stored_expiry_truncates_to_the_millisecond() {
        let expires_at = SystemTime::UNIX_EPOCH + Duration::from_millis(1_000_000);
        let just_before = expires_at - Duration::from_nanos(100);
        assert!(!is_stored_expired(just_before, expires_at, Duration::ZERO));
        let within_the_millisecond = expires_at + Duration::from_nanos(999_900);
        let later_expiry = expires_at + Duration::from_nanos(500_000);
        assert!(is_stored_expired(
            within_the_millisecond,
            later_expiry,
            Duration::ZERO
        ));
    }

    #[test]
    fn stored_expiry_handles_times_before_the_epoch() {
        let expires_at = SystemTime::UNIX_EPOCH - Duration::from_millis(10);
        let now = SystemTime::UNIX_EPOCH - Duration::from_nanos(10_500_000);
        assert!(!is_stored_expired(now, expires_at, Duration::ZERO));
        assert!(is_stored_expired(
            SystemTime::UNIX_EPOCH - Duration::from_nanos(9_500_000),
            expires_at,
            Duration::ZERO
        ));
    }

    #[test]
    fn the_largest_jwt_exp_has_not_expired() {
        let exp = serde_json::json!(f64::MAX);
        let skew = Duration::from_secs(u64::MAX);
        assert!(!is_jwt_expired(SystemTime::now(), Some(&exp), skew, true));
    }

    #[test]
    fn a_jwt_exp_that_is_not_a_number_has_expired() {
        let now = SystemTime::UNIX_EPOCH;
        for exp in [
            serde_json::json!(true),
            serde_json::json!([1]),
            serde_json::json!({}),
        ] {
            assert!(
                is_jwt_expired(now, Some(&exp), Duration::ZERO, false),
                "{exp}"
            );
        }
    }
}
