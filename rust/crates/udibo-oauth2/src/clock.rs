//! [`Clock`], the source of the current time for expiry checks.

use std::fmt::Debug;
use std::time::SystemTime;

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

impl<C: Clock + ?Sized> Clock for std::sync::Arc<C> {
    fn now(&self) -> SystemTime {
        (**self).now()
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;

    #[derive(Debug)]
    struct Fixed(SystemTime);

    impl Clock for Fixed {
        fn now(&self) -> SystemTime {
            self.0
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
}
