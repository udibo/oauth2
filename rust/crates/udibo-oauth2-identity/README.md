# udibo-oauth2-identity

[Rust guides](https://www.udibo.com/docs/oauth2/rust) · [API reference](https://docs.rs/udibo-oauth2-identity/latest/)

Sign-in for apps that host their own authorization server with [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2): one `IdentityService` over your user store for sign-up, password sign-in and reset, email verification, sign-in links and one-time codes, TOTP and recovery codes, passkeys (WebAuthn) as a first or second factor, sign-in with external OpenID providers, and verifying imported password hashes so users move over at their next sign-in. Lockout, rate limiting, CAPTCHA and breached-password checks plug in as hooks.

## Check a sign-up policy

Test the minimum length before connecting a user store. Start a binary
project with `cargo new check-policy` and replace its dependencies section.

```toml
[dependencies]
tokio = { version = "1", features = ["macros", "rt"] }
udibo-oauth2-identity = "0.11"
```

Save this as `src/main.rs` and run `cargo run`. These generated ASCII
inputs exercise the boundary. The length check counts UTF-16 code units.

```rust
use udibo_oauth2_identity::error::IdentityErrorCode;
use udibo_oauth2_identity::password_policy::{PasswordPolicy, assert_password_policy};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let policy = PasswordPolicy::new().with_min_length(15);
    let rejected = assert_password_policy(&"a".repeat(14), &policy).await;
    assert!(matches!(rejected, Err(error) if error.code() == IdentityErrorCode::WeakPassword));
    assert!(assert_password_policy(&"a".repeat(15), &policy).await.is_ok());
}
```

## Choose a backend


It always uses the `aws-lc-rs` crypto backend; enable `fips` for its FIPS 140-3 validated module, and `argon2`, `bcrypt` or `scrypt` to verify imported hashes of that kind.

Guides: [add login over your database](https://www.udibo.com/docs/oauth2/rust/guides/add-login), [MFA](https://www.udibo.com/docs/oauth2/rust/guides/add-mfa), [passkeys](https://www.udibo.com/docs/oauth2/rust/guides/add-passkeys), [passwordless sign-in](https://www.udibo.com/docs/oauth2/rust/guides/passwordless), [external sign-in](https://www.udibo.com/docs/oauth2/rust/guides/social-sign-in) and [password migration](https://www.udibo.com/docs/oauth2/rust/guides/migrate-passwords).

If you would rather not run sign-in yourself, Udibo's identity service does it for you; see [use Udibo's identity service](https://www.udibo.com/docs/oauth2/rust/guides/use-udibo). The [`app-with-own-auth` example](https://github.com/udibo/oauth2/blob/main/rust/examples/app-with-own-auth/) uses this crate for its sign-in, sign-up, password reset and email verification pages.

Before deploying, [compare who manages sign-in and recovery](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
