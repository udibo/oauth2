use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::Clock;

#[derive(Debug)]
pub(crate) struct ManualClock(Mutex<SystemTime>);

impl ManualClock {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        )))
    }

    #[allow(dead_code, reason = "not every module's tests set the time")]
    pub(crate) fn set(&self, to: SystemTime) {
        *self.0.lock().unwrap() = to;
    }

    pub(crate) fn advance(&self, by: Duration) {
        let mut now = self.0.lock().unwrap();
        *now += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}
