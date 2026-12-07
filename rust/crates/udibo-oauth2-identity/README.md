# udibo-oauth2-identity

Sign-in for apps that host their own authorization server with [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2): one `IdentityService` over your user store for sign-up, password sign-in and reset, email verification, sign-in links and one-time codes, TOTP and recovery codes, passkeys (WebAuthn) as a first or second factor, sign-in with external OpenID providers, and verifying imported password hashes so users move over at their next sign-in. Lockout, rate limiting, CAPTCHA and breached-password checks plug in as hooks.

It always uses the `aws-lc-rs` crypto backend; enable `fips` for its FIPS 140-3 validated module, and `argon2`, `bcrypt` or `scrypt` to verify imported hashes of that kind.

Guides: [add login over your database](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-login.md), [MFA](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-mfa.md), [passkeys](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/add-passkeys.md), [passwordless sign-in](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/passwordless.md), [external sign-in](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/social-sign-in.md) and [password migration](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/migrate-passwords.md).

If you would rather not run sign-in yourself, Udibo's identity service does it for you; see [use Udibo's identity service](https://github.com/udibo/oauth2/blob/main/rust/docs/guides/use-udibo.md). The [`app-with-own-auth` example](https://github.com/udibo/oauth2/blob/main/rust/examples/app-with-own-auth/) uses this crate for its sign-in, sign-up, password reset and email verification pages.

This crate is part of the Rust port of [`@udibo/oauth2`](https://github.com/udibo/oauth2) and is still 0.x: minor releases may change the API before 1.0.

Licensed under the [MIT License](https://github.com/udibo/oauth2/blob/main/LICENSE).
