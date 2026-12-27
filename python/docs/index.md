# Python documentation

Guides for the `udibo-oauth2` Python package. Every Python example in them is
type-checked with strict pyright and mypy, and the ones that need no network
run, in CI (`scripts/doc_check.py` and `tests/test_docs.py`), so they stay in
step with the code.

Updating an existing application? Follow the [Python upgrade steps](stability.md#upgrade-an-existing-application).

New here? The [quick start](quickstart.md) runs sign-in, a BFF and a
protected API on your machine in a few minutes, from the
[examples](../examples/README.md).

| You want to                                         | Read                                                              |
| --------------------------------------------------- | ----------------------------------------------------------------- |
| Accept access tokens in an API                      | [Protect an API](guides/protect-an-api.md)                        |
| Sign users in to a browser app, tokens on the server | [Sign users in with a backend-for-frontend](guides/add-sign-in.md) |
| Let Udibo run sign-in for you                       | [Use Udibo's identity service](guides/use-udibo.md)               |
| Issue tokens from your own app                      | [Host an authorization server](guides/host-an-authorization-server.md) |
| Test discovery on a mounted ASGI app               | [FastAPI OAuth2 server](guides/fastapi.md)                        |
| Keep an existing token URL and CSRF-protected forms | [Django token endpoint](guides/django.md)                         |
| Require a scope on an APIView                       | [Django REST Framework](guides/django-rest-framework.md)          |
| Issue and revoke a token on a blueprint             | [Flask OAuth2 server](guides/flask.md)                            |
| Let users sign up and sign in with a password       | [Add login over your database](guides/add-login.md)               |
| Add a second factor                                 | [Add MFA](guides/add-mfa.md)                                      |
| Sign in with passkeys                               | [Add passkeys](guides/add-passkeys.md)                            |
| Sign in with an emailed link or code                | [Passwordless sign-in](guides/passwordless.md)                    |
| Sign in with Google, Apple, Microsoft, GitHub or any OpenID provider | [External sign-in](guides/social-sign-in.md)                |
| Bring users over with their old password hashes     | [Migrate passwords](guides/migrate-passwords.md)                  |
| Test any of the above                               | [Test your integration](guides/testing.md)                        |
| Develop against a provider on your machine          | [Run a local identity provider](guides/run-a-local-identity-provider.md) |
| Replace another OAuth library, keeping your provider | [Adopt the package with your current provider](guides/adopt-with-your-current-provider.md) |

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
[`EXPORTS.md`](../EXPORTS.md) maps each TypeScript export to its Python
counterpart, and [`PORTING.md`](../PORTING.md) records where the Python API
differs and why.

Reference:

- [Extension reference](extension-points.md): every Protocol and hook you
  implement, and whether it can stop a flow.
- [Versions and compatibility](stability.md): semver, supported Python
  versions, extras, and what counts as breaking.

The API reference is the package's docstrings: `python -m pydoc udibo.oauth2`,
or your editor's hover.
