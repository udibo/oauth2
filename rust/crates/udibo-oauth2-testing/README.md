# udibo-oauth2-testing

Test helpers for applications built on [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2):

- In-memory stores for every server trait, and `MemoryAuthorizationServer`: a real authorization server over them, built in one call and reached in-process as an `HttpClient`.
- `ManualClock`, a clock tests move by hand.
- Contract suites, one macro per storage trait, that prove a store you implement behaves like every other implementation.
- `create_test_session` (`bff` feature), which seeds a BFF session and returns its cookie.
- `FakeTenant` (`tenant` feature), a stand-in for a Udibo Identity tenant for testing an app that signs in with one.

See [test your integration](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/testing.md).

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
