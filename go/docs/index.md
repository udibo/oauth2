# Go documentation

Guides for the `github.com/udibo/oauth2/go` module. Every code block marked as tested is copied from an example that `go test ./docs ./bff` runs, so the guides stay in step with the code.

Updating an existing application? Follow the [Go upgrade steps](stability.md#upgrade-an-existing-application).

New here? The [quick start](quickstart.md) runs an authorization server, a client and a protected API in one `go test` command. The [runnable examples](../examples/README.md) are three small programs: an API that accepts tokens, a web app that signs in at an outside provider, and a web app that is its own provider.

| You want to | Read |
| --- | --- |
| Accept access tokens in an API | [Protect an API](guides/protect-an-api.md) |
| Sign users in to a browser app, tokens on the server | [Sign users in with a backend-for-frontend](guides/add-sign-in.md) |
| Let Udibo run sign-in for you | [Use Udibo's identity service](guides/use-udibo.md) |
| Issue tokens from your own service | [Host an authorization server](guides/host-an-authorization-server.md) |
| Let users sign up and sign in with a password | [Add login over your database](guides/add-login.md) |
| Add a second factor | [Add MFA](guides/add-mfa.md) |
| Sign in with passkeys | [Add passkeys](guides/add-passkeys.md) |
| Sign in with an emailed link or code | [Sign in with email links and codes](guides/passwordless.md) |
| Sign in with Google, Apple, Microsoft, GitHub or any OpenID provider | [External sign-in](guides/social-sign-in.md) |
| Bring users over with their old password hashes | [Migrate passwords](guides/migrate-passwords.md) |
| Test any of the above | [Test your integration](guides/testing.md) |
| Develop against a provider on your machine | [Run a local identity provider](guides/run-a-local-identity-provider.md) |
| Replace another OAuth library, keeping your provider | [Adopt the module with your current provider](guides/adopt-with-your-current-provider.md) |

Before you deploy, read the guides every language shares:

| Task | Guide |
| --- | --- |
| Run in production | [Deploy your application](../../docs/production-deployment.md) |
| Check the boundaries you enabled | [Deployment checklist](../../docs/hardening-checklist.md) |
| Configure local, preview and production | [Environments](../../docs/deploy-across-environments.md) |
| Rotate keys or move to ML-DSA | [Change signing algorithms](../../docs/change-signing-algorithms.md) |
| Finish a flow a failing store left half done | [Recover from partial failures](../../docs/recover-from-partial-failures.md) |
| Know what the library does not do | [Known limitations](../../docs/known-limitations.md) |

The protocol behavior matches the TypeScript package and the Rust crates. The shared [conformance suite](../../conformance/) and a nightly differential run against the TypeScript server check it.

Reference:

- [Extension reference](extension-points.md): every interface and hook you implement, and what each may do.
- [Versions and compatibility](stability.md): releases, the minimum Go version, and what counts as breaking.
- [Porting notes](../PORTING.md): where Go differs from TypeScript and why.
- [`llms.txt`](../llms.txt): an index of these pages for coding agents.

The API reference is the package documentation: `go doc github.com/udibo/oauth2/go` or [pkg.go.dev](https://pkg.go.dev/github.com/udibo/oauth2/go).
