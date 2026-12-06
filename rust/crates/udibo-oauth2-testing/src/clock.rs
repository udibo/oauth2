//! [`ManualClock`], a clock tests move by hand.

use std::sync::{Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::{Clock, SystemClock};

/// A [`Clock`] that stands still until a test moves it. Share one instance
/// with every server, service and client under test so they agree on the
/// time, then call [`advance`](Self::advance) to cross an expiry without
/// waiting.
///
/// ```
/// use std::sync::Arc;
/// use std::time::{Duration, SystemTime};
///
/// use udibo_oauth2::clock::Clock;
/// use udibo_oauth2_testing::clock::ManualClock;
///
/// let start = SystemTime::UNIX_EPOCH + Duration::from_secs(1_900_000_000);
/// let clock = Arc::new(ManualClock::new(start));
/// let shared: Arc<dyn Clock> = clock.clone();
///
/// clock.advance(Duration::from_secs(60));
/// assert_eq!(shared.now(), start + Duration::from_secs(60));
/// ```
#[derive(Debug)]
pub struct ManualClock {
    now: Mutex<SystemTime>,
}

impl ManualClock {
    /// A clock stopped at `start`.
    pub fn new(start: SystemTime) -> Self {
        Self {
            now: Mutex::new(start),
        }
    }

    /// Moves the clock forward by `by`.
    ///
    /// # Panics
    ///
    /// If the new time is past what [`SystemTime`] can hold, as
    /// `SystemTime + Duration` does; the clock keeps its time.
    #[allow(clippy::panic, reason = "a test helper fails the test that misuses it")]
    pub fn advance(&self, by: Duration) {
        let mut now = self.now.lock().unwrap_or_else(PoisonError::into_inner);
        match now.checked_add(by) {
            Some(later) => *now = later,
            None => {
                drop(now);
                panic!("ManualClock::advance({by:?}) passes the latest SystemTime")
            }
        }
    }

    /// Sets the clock to `time`. Unlike [`advance`](Self::advance) it may
    /// move backwards, to test a clock that jumps.
    pub fn set(&self, time: SystemTime) {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner) = time;
    }
}

impl Default for ManualClock {
    /// A clock stopped at the system time when it is created.
    fn default() -> Self {
        Self::new(SystemClock.now())
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn start() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_900_000_000)
    }

    #[test]
    fn stands_still_until_moved() {
        let clock = ManualClock::new(start());
        assert_eq!(clock.now(), start());
        assert_eq!(clock.now(), start());
    }

    #[test]
    fn advance_moves_forward_by_the_duration() {
        let clock = ManualClock::new(start());
        clock.advance(Duration::from_millis(1_500));
        clock.advance(Duration::from_secs(2));
        assert_eq!(clock.now(), start() + Duration::from_millis(3_500));
    }

    #[test]
    fn set_may_move_backwards() {
        let clock = ManualClock::new(start());
        clock.set(start() - Duration::from_secs(10));
        assert_eq!(clock.now(), start() - Duration::from_secs(10));
    }

    #[test]
    #[should_panic(expected = "passes the latest SystemTime")]
    fn advance_panics_past_the_latest_time() {
        ManualClock::new(start()).advance(Duration::MAX);
    }

    #[test]
    fn a_failed_advance_keeps_the_time() {
        let clock = ManualClock::new(start());
        let advanced = std::panic::catch_unwind(|| clock.advance(Duration::MAX));
        assert!(advanced.is_err());
        assert_eq!(clock.now(), start());
    }

    #[test]
    fn default_starts_at_the_system_time() {
        let before = SystemClock.now();
        let clock = ManualClock::default();
        assert!(clock.now() >= before && clock.now() <= SystemClock.now());
    }
}
