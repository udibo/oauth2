# Udibo OAuth2

Udibo OAuth2 provides eight [MIT-licensed](../LICENSE) implementations of
OAuth 2.0 and OpenID Connect. JavaScript and TypeScript share one npm
package. You can build a client, protect an API or run your own
authorization server. Start by deciding who issues the tokens.

- **Another service issues them.** Your web application can sign users in
  through a backend that keeps tokens out of the browser. Your API checks
  the access token and decides which records the caller can use.
- **Your application issues them.** Embed the open-source authorization
  server in your app. Connect your client registry, storage and access
  policy. For interactive sign-in, connect the login flow to your users.
  For a background worker, start with [a machine client](#issue-a-token-for-a-worker).

Every language follows one shared [spec](../spec/) and passes one shared
[conformance suite](../conformance/), so the protocol behavior is the same
whichever you pick. Each language's API is idiomatic to that language, so each
has its own guides.

Already using the library? Follow the [ordered upgrade notes](upgrades/README.md) for your language before installing a newer minor release.

## Choose your language

| Language                  | Install                                    | Guides                                               | API reference                                               |
| ------------------------- | ------------------------------------------ | ---------------------------------------------------- | ----------------------------------------------------------- |
| TypeScript and JavaScript | `npm install @udibo/oauth2`                | [TypeScript and JavaScript](../typescript/README.md) | [JSR](https://jsr.io/@udibo/oauth2/doc)                     |
| Rust                      | `cargo add udibo-oauth2`                   | [Rust](../rust/README.md)                            | [docs.rs](https://docs.rs/udibo-oauth2)                     |
| Go                        | `go get github.com/udibo/oauth2/go@latest` | [Go](../go/README.md)                                | [pkg.go.dev](https://pkg.go.dev/github.com/udibo/oauth2/go) |
| Python                    | `pip install udibo-oauth2`                 | [Python](../python/README.md)                        | [Read the Docs](https://udibo-oauth2.readthedocs.io/)       |
| Java                      | `com.udibo:udibo-oauth2` (Maven Central)   | [Java](../java/README.md)                            | [javadoc.io](https://javadoc.io/doc/com.udibo/udibo-oauth2) |
| C#                        | `dotnet add package Udibo.OAuth2`          | [C#](../csharp/README.md)                            | [GitHub Pages](https://udibo.github.io/oauth2/csharp/)      |
| PHP                       | `composer require udibo/oauth2`            | [PHP](../php/README.md)                              | [GitHub Pages](https://udibo.github.io/oauth2/php/)         |
| Ruby                      | `bundle add udibo-oauth2`                  | [Ruby](../ruby/README.md)                            | [RubyDoc.info](https://www.rubydoc.info/gems/udibo-oauth2)  |

## Start with what your application needs

| Your application needs                         | Guide in each language                     |
| ---------------------------------------------- | ------------------------------------------ |
| An API that accepts access tokens              | Protect an API                             |
| Users signing in through an OpenID issuer      | Add sign-in, or Use Udibo's identity service |
| Its own users, login and authorization server  | Quickstart, then Host an authorization server and Add login |
| To replace a provider SDK or OAuth library     | Adopt with your current provider           |

Udibo's managed identity service hosts sign-in for you, so your application
only handles the callback, its session and its API. It requires a Udibo
account, which you can [create here](https://www.udibo.com/create-account). Everything
else here runs in your own application without an account.

## Issue a token for a worker

A nightly report job needs to read invoices without a user present. Give
the worker a confidential client registration for the client credentials
grant. Keep its credentials on the backend. Configure the issuer to permit
`reports:read` for this client and the reports API to require that scope.
A read grant alone must never authorize a write.

These examples use different client registrations and scope names. Pick
the step you want to test in your language's server guide.

| Step | Implementation |
| --- | --- |
| Mount the issuer and check its routes | [Go](../go/docs/guides/host-an-authorization-server.md#check-the-routes-on-a-shared-http-server), [C#](../csharp/docs/guides/host-an-authorization-server.md#check-aspnet-core-routes) |
| Supply application storage and services | [Rust](../rust/docs/guides/host-an-authorization-server.md#a-context-over-your-stores), [TypeScript](../typescript/docs/guides/host-an-authorization-server.md#construct-the-server) |
| Inspect the supported grants in metadata | [Ruby](../ruby/docs/guides/host-an-authorization-server.md#wire-the-services) |
| Request a read token and check a refused write scope | [Java](../java/docs/guides/host-an-authorization-server.md#test-client-credentials-in-java), [PHP](../php/docs/guides/host-an-authorization-server.md#exercise-the-machine-grant), [Python](../python/docs/guides/host-an-authorization-server.md#test-client-credentials-in-python) |

In the last examples, the token endpoint rejects the request for a write
scope with `invalid_scope`. If your issuer supports writes for other
clients, also check the scope actually granted to this worker. Verify its
read request succeeds and its write request fails at the [protected API](hardening-checklist.md#check-a-read-only-worker).
Before deploying, check [which state your instances must share](production-deployment.md#the-multi-instance-rule).

## Shared guides

These guides apply across languages. Match the deployment checks to your
integration and use the examples for your language where available.

| Task                                                 | Guide                                                             |
| ---------------------------------------------------- | ----------------------------------------------------------------- |
| Deploy an OAuth client or issuer across instances    | [OAuth deployment guide](production-deployment.md)                |
| Clean up expired PHP and Go SQL records             | [SQL maintenance](sql-maintenance.md)                             |
| Verify API access, sign-in and token storage         | [OAuth security checklist](hardening-checklist.md)                |
| Configure local, preview and production environments | [Environments](deploy-across-environments.md)                     |
| Rotate keys, move to ML-DSA, switch token formats    | [Change signing algorithms](change-signing-algorithms.md)         |
| Finish a flow a failing store left half done         | [Recover from partial failures](recover-from-partial-failures.md) |
| Know the limits and what stays your responsibility   | [Known limitations](known-limitations.md)                         |

## Writing these docs

[`languages.json`](languages.json) lists every port. The documentation site
reads it to list languages, build each language's URLs and choose code tabs,
so a new port adds itself there with status `unreleased` and moves to
`preview` or `parity` when it ships. Guides that exist in several languages
use the file names in its `guides` list, so a reader switching language lands
on the same guide.

In a shared guide, a run of code blocks in different languages, separated only
by blank lines and an `In <Language>:` line, shows on the site as one set of
tabs that opens on the reader's language.
