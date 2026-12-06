# Rust documentation

Guides for the `udibo-oauth2` crates. Every Rust example in them compiles and
runs in CI (`crates/udibo-oauth2-docs`), so they stay in step with the code.

| You want to                                         | Read                                                              |
| --------------------------------------------------- | ----------------------------------------------------------------- |
| Accept access tokens in an API                      | [Protect an API](guides/protect-an-api.md)                        |
| Sign users in to a browser app, tokens on the server | [Sign users in with a backend-for-frontend](guides/add-sign-in.md) |
| Let Udibo run sign-in for you                       | [Use Udibo's identity service](guides/use-udibo.md)               |
| Issue tokens from your own app                      | [Host an authorization server](guides/host-an-authorization-server.md) |
| Let users sign up and sign in with a password       | [Add login over your database](guides/add-login.md)               |
| Add a second factor                                 | [Add MFA](guides/add-mfa.md)                                      |
| Sign in with passkeys                               | [Add passkeys](guides/add-passkeys.md)                            |
| Sign in with an emailed link or code                | [Passwordless sign-in](guides/passwordless.md)                    |
| Sign in with Google, Apple, GitHub or any OpenID provider | [External sign-in](guides/social-sign-in.md)                |
| Bring users over with their old password hashes     | [Migrate passwords](guides/migrate-passwords.md)                  |
| Test any of the above                               | [Test your integration](guides/testing.md)                        |
| Develop against a provider on your machine          | [Run a local identity provider](guides/run-a-local-identity-provider.md) |

The protocol behavior matches the TypeScript package, checked by the shared
[conformance suite](../../conformance/), so its
[concept guides](../../typescript/docs/index.md) (deployment, hardening,
known limitations) apply to Rust too; only the code differs.
[`EXPORTS.md`](../EXPORTS.md) maps each TypeScript export to its Rust
counterpart.

The API reference is the crates' rustdoc:
`cargo doc --workspace --all-features --open` from `rust/`, and docs.rs once
the crates are published.
