use super::*;
use crate::clock::SystemClock;

#[derive(Debug)]
struct ManualClock(Mutex<SystemTime>);

impl ManualClock {
    fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new(
            SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000),
        )))
    }

    fn advance(&self, by: Duration) {
        *self.0.lock().unwrap() += by;
    }
}

impl Clock for ManualClock {
    fn now(&self) -> SystemTime {
        *self.0.lock().unwrap()
    }
}

fn memo(max_entries: usize) -> RotatedCookies {
    RotatedCookies::new(Duration::from_secs(10), max_entries, Arc::new(SystemClock))
}

#[test]
fn leads_a_replaced_cookie_to_the_one_that_replaced_it() {
    let memo = memo(10);
    memo.remember("c0", "c1");
    assert_eq!(memo.successor("c0").as_deref(), Some("c1"));
    assert_eq!(memo.successor("c1"), None);
}

#[test]
fn forgets_a_replacement_once_its_window_has_passed() {
    let clock = ManualClock::new();
    let memo = RotatedCookies::new(Duration::from_secs(10), 10, clock.clone());
    memo.remember("c0", "c1");
    clock.advance(Duration::from_millis(9_999));
    assert_eq!(memo.successor("c0").as_deref(), Some("c1"));
    clock.advance(Duration::from_millis(1));
    assert_eq!(memo.successor("c0"), None);
}

#[test]
fn drops_the_oldest_replacement_beyond_max_entries() {
    let memo = memo(2);
    memo.remember("a0", "a1");
    memo.remember("b0", "b1");
    memo.remember("c0", "c1");
    assert_eq!(memo.successor("a0"), None);
    assert_eq!(memo.successor("b0").as_deref(), Some("b1"));
    assert_eq!(memo.successor("c0").as_deref(), Some("c1"));
}

#[test]
fn forgets_the_whole_chain_a_cookie_belongs_to_from_either_end() {
    for ended in ["c0", "c1", "c2"] {
        let memo = memo(10);
        memo.remember("c0", "c1");
        memo.remember("c1", "c2");
        memo.remember("other0", "other1");
        memo.forget(ended);
        assert_eq!(memo.successor("c0"), None, "{ended}");
        assert_eq!(memo.successor("c1"), None, "{ended}");
        assert_eq!(
            memo.successor("other0").as_deref(),
            Some("other1"),
            "{ended}"
        );
    }
}

#[test]
fn does_not_remember_a_replacement_whose_chain_was_forgotten_while_it_was_pending() {
    let memo = memo(10);
    memo.remember("c0", "c1");
    let pending = memo.start("c1");
    memo.forget("c0");
    memo.finish(&pending, Some("c2"));
    assert_eq!(memo.successor("c1"), None);
}
