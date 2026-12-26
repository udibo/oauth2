# udibo-oauth2-testing

[Rust guides](https://www.udibo.com/docs/oauth2/rust) · [API reference](https://docs.rs/udibo-oauth2-testing/latest/)

Test helpers for applications built on [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2):

- In-memory stores for every server trait, and `MemoryAuthorizationServer`: a real authorization server over them, built in one call and reached in-process as an `HttpClient`.
- `ManualClock`, a clock tests move by hand.
- Contract suites, one macro per storage trait, that prove a store you implement behaves like every other implementation.
- `create_test_session` (`bff` feature), which seeds a BFF session and returns its cookie.
- `FakeTenant` (`tenant` feature), a stand-in for a Udibo Identity tenant for testing an app that signs in with one.

## Test an expiry boundary without sleeping

Use the same clock for the issuer and verifier. Start a binary project
with `cargo new check-expiry` and replace its dependencies section.

```toml
[dependencies]
udibo-oauth2 = "0.10"
udibo-oauth2-testing = "0.10"
```

Save this as `src/main.rs` and run `cargo run`. Advance the clock to one
second before expiry. The next second reaches the exact cutoff.

```rust
use std::time::{Duration, SystemTime};

use udibo_oauth2::clock::Clock;
use udibo_oauth2_testing::clock::ManualClock;

fn main() {
    let clock = ManualClock::new(SystemTime::UNIX_EPOCH);
    let expires_at = clock.now() + Duration::from_secs(60);
    clock.advance(Duration::from_secs(59));
    assert!(clock.now() < expires_at);
    clock.advance(Duration::from_secs(1));
    assert_eq!(clock.now(), expires_at);
}
```

## Test a complete integration


See [test your integration](https://www.udibo.com/docs/oauth2/rust/guides/testing).

For production, [compare where to run the issuer](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
