//! The control-API clock both harnesses share (`conformance/HARNESS.md`).

use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};

use serde_json::Value;
use udibo_oauth2::clock::Clock;

/// The seed's default `clock`, 2026-01-01T00:00:00Z.
pub const DEFAULT_CLOCK_SECONDS: i64 = 1_767_225_600;

const OUT_OF_RANGE: &str = "the time is out of range";

/// A clock that stands still until the control API moves it. Clones share
/// the same time.
#[derive(Clone, Debug)]
pub struct HarnessClock(Arc<Mutex<SystemTime>>);

impl HarnessClock {
    /// A clock at `seconds` since the Unix epoch, negative before it.
    ///
    /// # Errors
    ///
    /// When the platform cannot represent that time.
    pub fn at(seconds: i64) -> Result<Self, &'static str> {
        let now = epoch_plus(seconds).ok_or(OUT_OF_RANGE)?;
        Ok(Self(Arc::new(Mutex::new(now))))
    }

    /// Whole seconds since the Unix epoch, negative before it.
    pub fn seconds(&self) -> i64 {
        let now = self.now();
        match now.duration_since(SystemTime::UNIX_EPOCH) {
            Ok(after) => i64::try_from(after.as_secs()).unwrap_or(i64::MAX),
            Err(before) => i64::try_from(before.duration().as_secs()).map_or(i64::MIN, |s| -s),
        }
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
        match (set.and_then(integer), advance.and_then(integer)) {
            (Some(seconds), None) if advance.is_none() => {
                *now = epoch_plus(seconds).ok_or(OUT_OF_RANGE)?;
                Ok(())
            }
            (None, Some(seconds)) if set.is_none() && seconds > 0 => {
                *now = now
                    .checked_add(Duration::from_secs(seconds.unsigned_abs()))
                    .ok_or(OUT_OF_RANGE)?;
                Ok(())
            }
            _ => Err(SHAPE),
        }
    }
}

/// A JSON integer, as JavaScript's `Number.isInteger` reads one: `1.0`
/// counts, `1.5` does not.
fn integer(value: &Value) -> Option<i64> {
    const SAFE: f64 = 9_007_199_254_740_991.0;
    value.as_i64().or_else(|| {
        value
            .as_f64()
            .filter(|float| float.fract() == 0.0 && float.abs() <= SAFE)
            .map(|float| float as i64)
    })
}

fn epoch_plus(seconds: i64) -> Option<SystemTime> {
    let offset = Duration::from_secs(seconds.unsigned_abs());
    if seconds >= 0 {
        SystemTime::UNIX_EPOCH.checked_add(offset)
    } else {
        SystemTime::UNIX_EPOCH.checked_sub(offset)
    }
}

impl Default for HarnessClock {
    /// A clock at [`DEFAULT_CLOCK_SECONDS`].
    fn default() -> Self {
        let now = epoch_plus(DEFAULT_CLOCK_SECONDS).unwrap_or(SystemTime::UNIX_EPOCH);
        Self(Arc::new(Mutex::new(now)))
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
        let clock = HarnessClock::at(DEFAULT_CLOCK_SECONDS).unwrap();
        clock.apply(&json!({ "set": 100 })).unwrap();
        assert_eq!(clock.seconds(), 100);
        clock.apply(&json!({ "advance": 20 })).unwrap();
        assert_eq!(clock.seconds(), 120);
        clock.apply(&json!({ "set": -5 })).unwrap();
        assert_eq!(clock.seconds(), -5);
        clock.apply(&json!({ "advance": 1.0 })).unwrap();
        assert_eq!(clock.seconds(), -4);
    }

    #[test]
    fn refuses_both_fields_a_zero_or_negative_advance_and_fractions() {
        let clock = HarnessClock::at(DEFAULT_CLOCK_SECONDS).unwrap();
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
