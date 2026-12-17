# Udibo OAuth2

OAuth 2.0 and OpenID Connect for your own applications, in several languages.
Protect an API with access tokens, sign users in through a backend that keeps
tokens off the browser, and, when you need one, run your own authorization
server with login, MFA and passkeys over your own database.

Every language follows one shared [spec](../spec/) and passes one shared
[conformance suite](../conformance/), so the protocol behavior is the same
whichever you pick. Each language's API is idiomatic to that language, so each
has its own guides.

## Choose your language

| Language   | Install                                    | Guides                                 | API reference                                                   |
| ---------- | ------------------------------------------ | -------------------------------------- | --------------------------------------------------------------- |
| TypeScript | `npm install @udibo/oauth2`                | [TypeScript](../typescript/README.md)  | [JSR](https://jsr.io/@udibo/oauth2/doc)                         |
| Rust       | `cargo add udibo-oauth2`                   | [Rust](../rust/README.md)              | [docs.rs](https://docs.rs/udibo-oauth2)                         |
| Go         | `go get github.com/udibo/oauth2/go@latest` | [Go](../go/README.md)                  | [pkg.go.dev](https://pkg.go.dev/github.com/udibo/oauth2/go)     |
| Python     | `pip install udibo-oauth2`                 | [Python](../python/README.md)          | [Read the Docs](https://udibo-oauth2.readthedocs.io/)           |
| Java       | `com.udibo:udibo-oauth2` (Maven Central)   | [Java](../java/README.md)              | [javadoc.io](https://javadoc.io/doc/com.udibo/udibo-oauth2)     |
| C#         | `dotnet add package Udibo.OAuth2`          | [C#](../csharp/README.md)              | [GitHub Pages](https://udibo.github.io/oauth2/csharp/)          |
| PHP        | `composer require udibo/oauth2`            | [PHP](../php/README.md)                | [GitHub Pages](https://udibo.github.io/oauth2/php/)             |
| Ruby       | `bundle add udibo-oauth2`                  | [Ruby](../ruby/README.md)              | [RubyDoc.info](https://www.rubydoc.info/gems/udibo-oauth2)      |

## Start with what your application needs

| Your application needs                         | Guide in each language                     |
| ---------------------------------------------- | ------------------------------------------ |
| An API that accepts access tokens              | Protect an API                             |
| Users signing in through an OpenID issuer      | Add sign-in, or Use Udibo's identity service |
| Its own users, login and authorization server  | Quickstart, then Host an authorization server and Add login |
| To replace a provider SDK or OAuth library     | Adopt with your current provider           |

Udibo's managed identity service hosts sign-in for you, so your application
only handles the callback, its session and its API. It requires a Udibo
account; see [udibo.com](https://www.udibo.com/) for how to get one. Everything
else here runs in your own application without an account.

## Shared guides

These guides apply to every language. They describe how to run an integration
safely, not one language's API. Where a language differs, the guide says so,
and code blocks come in each language that has the feature.

| Task                                                 | Guide                                                             |
| ---------------------------------------------------- | ----------------------------------------------------------------- |
| Run your app or authorization server in production   | [Deploy your application](production-deployment.md)               |
| Review the boundaries your integration enables       | [Deployment checklist](hardening-checklist.md)                    |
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
