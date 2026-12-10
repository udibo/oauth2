# Java documentation

Guides for the Java artifacts. Every Java code block in them compiles in CI
(`./gradlew :docs:test` from `java/`), so they stay in step with the code.
The guides land one by one under
[#751](https://github.com/udibo/oauth2/issues/751); until a guide is here,
the [Rust guide](../../rust/docs/index.md) of the same name describes the same
behavior, and [`EXPORTS.md`](../EXPORTS.md) names the Java type for each
concept.

| You want to                                         | Read                                                              |
| --------------------------------------------------- | ----------------------------------------------------------------- |
| Accept access tokens in an API                      | [Protect an API](guides/protect-an-api.md)                        |
| Sign users in to a browser app, tokens on the server | [Sign users in with a backend-for-frontend](guides/add-sign-in.md) |
| Issue tokens from your own app                      | [Host an authorization server](guides/host-an-authorization-server.md) |
| Let users sign up and sign in with a password       | [Add login over your database](guides/add-login.md)               |
| Add a second factor                                 | [Add MFA](guides/add-mfa.md)                                      |
| Sign in with passkeys                               | [Add passkeys](guides/add-passkeys.md)                            |
| Sign in with an emailed link or code                | [Passwordless sign-in](guides/passwordless.md)                    |
| Sign in with Google, Apple, GitHub or any OpenID provider | [External sign-in](guides/social-sign-in.md) |
| Move users and their password hashes from another system | [Migrate existing passwords](guides/migrate-passwords.md) |
| Move an app off another OAuth library without changing provider | [Adopt with your current provider](guides/adopt-with-your-current-provider.md) |
| Sign in locally and in CI without a hosted provider | [Run a local identity provider](guides/run-a-local-identity-provider.md) |
| Let Udibo run sign-in and issue tokens | [Use Udibo's identity service](guides/use-udibo.md) |
| Test any of the above                               | [Test your integration](guides/testing.md)                        |

Reference:

- [Extension reference](extension-points.md): every hook and store
  interface, and whether it can stop a flow.
- [Versions and compatibility](stability.md): what a release may change and
  which Java versions are supported.

Before you deploy, read the guides every language shares:

| Task                                              | Guide                                                                  |
| ------------------------------------------------- | ---------------------------------------------------------------------- |
| Run in production                                 | [Deploy your application](../../docs/production-deployment.md)         |
| Check the boundaries you enabled                  | [Deployment checklist](../../docs/hardening-checklist.md)              |
| Configure local, preview and production           | [Environments](../../docs/deploy-across-environments.md)               |
| Rotate keys or move to ML-DSA                     | [Change signing algorithms](../../docs/change-signing-algorithms.md)   |
| Finish a flow a failing store left half done      | [Recover from partial failures](../../docs/recover-from-partial-failures.md) |
| Know what the library does not do                 | [Known limitations](../../docs/known-limitations.md)                   |

The protocol behavior matches the TypeScript package, checked by the shared
[conformance suite](../../conformance/).
[`EXPORTS.md`](../EXPORTS.md) maps each TypeScript export to its Java
counterpart, and [`PORTING.md`](../PORTING.md) records each Java-specific
decision with its reason.

The API reference is the Javadoc: `./gradlew javadoc` from `java/` writes it
to each project's `build/docs/javadoc`.
