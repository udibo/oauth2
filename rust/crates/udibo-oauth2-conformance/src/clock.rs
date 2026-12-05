//! The control-API clock both harnesses share (`conformance/HARNESS.md`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::Value;
use udibo_oauth2::clock::Clock;

/// The seed's default `clock`, 2026-01-01T00:00:00Z.
pub const DEFAULT_CLOCK_SECONDS: u64 = 1_767_225_600;

/// A clock that stands still until the control API moves it. Clones share
/// the same time.
#[derive(Clone, Debug)]
pub struct HarnessClock(Arc<Mutex<SystemTime>>);

impl HarnessClock {
    /// A clock at `seconds` since the Unix epoch.
    pub fn at(seconds: u64) -> Self {
        Self(Arc::new(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(seconds),
        )))
    }

    /// Whole seconds since the Unix epoch.
    pub fn seconds(&self) -> u64 {
        udibo_oauth2::clock::epoch_seconds(self)
    }

    /// Applies a `POST /__conformance/clock` body, `{ "set" }` or
    /// `{ "advance" }` in epoch seconds.
    ///
    /// # Errors
    ///
    /// Why the body was refused.
    pub fn apply(&self, body: &Value) -> Result<(), &'static str> {
        const SHAPE: &str =
            "the body is { set: <epoch seconds> } or { advance: <positive seconds> }";
        let set = body.get("set");
        let advance = body.get("advance");
        let mut now = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        match (set.and_then(Value::as_u64), advance.and_then(Value::as_u64)) {
            (Some(seconds), None) if advance.is_none() => {
                *now = SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
                Ok(())
            }
            (None, Some(seconds)) if set.is_none() && seconds > 0 => {
                *now += Duration::from_secs(seconds);
                Ok(())
            }
            _ => Err(SHAPE),
        }
    }
}

impl Clock for HarnessClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, reason = "tests fail by panicking")]

    use serde_json::json;

    use super::*;

    #[test]
    fn set_moves_to_an_epoch_second_and_advance_adds_seconds() {
        let clock = HarnessClock::at(DEFAULT_CLOCK_SECONDS);
        clock.apply(&json!({ "set": 100 })).unwrap();
        assert_eq!(clock.seconds(), 100);
        clock.apply(&json!({ "advance": 20 })).unwrap();
        assert_eq!(clock.seconds(), 120);
    }

    #[test]
    fn refuses_both_fields_a_zero_or_negative_advance_and_fractions() {
        let clock = HarnessClock::at(DEFAULT_CLOCK_SECONDS);
        for body in [
            json!({ "set": 1, "advance": 1 }),
            json!({ "advance": 0 }),
            json!({ "advance": -5 }),
            json!({ "set": 1.5 }),
            json!({}),
            json!(null),
        ] {
            assert!(clock.apply(&body).is_err(), "{body}");
        }
        assert_eq!(clock.seconds(), DEFAULT_CLOCK_SECONDS);
    }
}
