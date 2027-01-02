# Udibo OAuth2

Udibo OAuth2 provides eight implementations of OAuth 2.0 and OpenID Connect.
Each runs the same conformance suite. JavaScript and TypeScript share
the `@udibo/oauth2` package.

If you need an issuer,
[compare ways to run identity](https://www.udibo.com/docs/identity/compare#choose-how-you-want-to-run-identity).

## What you can build

- **[Check permissions on a post](examples/check-permissions/README.md).** Run
  the same allow, deny and outage cases offline in TypeScript, Python or Go.
- **Protect an API.** Check access tokens and require scopes on each route.
- **Add sign-in.** Sign users in with OpenID Connect through a
  backend-for-frontend, which keeps tokens out of the browser.
- **Host an authorization server.** Issue tokens from your own storage with the
  authorization code grant and PKCE, client credentials, refresh tokens, the
  device authorization grant and token exchange, with token revocation,
  introspection, DPoP and discovery metadata.
- **Run your own login.** Add passwords, MFA, passkeys, passwordless sign-in and
  Google, Apple, Microsoft, GitHub or any OpenID provider.

Upgrading an existing application? Follow the [upgrade steps for your language](docs/upgrades/README.md) before changing versions.

## Install

| Language | Command or coordinate |
| --- | --- |
| TypeScript and JavaScript | `npm install @udibo/oauth2` |
| Rust | `cargo add udibo-oauth2` |
| Go | `go get github.com/udibo/oauth2/go@latest` |
| Python | `pip install udibo-oauth2` |
| Java | `com.udibo:udibo-oauth2` ([Gradle and Maven setup](java/README.md#install)) |
| C# | `dotnet add package Udibo.OAuth2` |
| PHP | `composer require udibo/oauth2` |
| Ruby | `bundle add udibo-oauth2` |

## Guides, packages and source

Choose a language for its setup guide, a package for installation details
or a directory for source code and examples.

| Language | Package | Directory |
| --- | --- | --- |
| [TypeScript and JavaScript](https://www.udibo.com/docs/oauth2/typescript) | [`@udibo/oauth2`](https://www.npmjs.com/package/@udibo/oauth2) on npm and [JSR](https://jsr.io/@udibo/oauth2) | [`typescript/`](typescript/README.md) |
| [Rust](https://www.udibo.com/docs/oauth2/rust) | [`udibo-oauth2`](https://crates.io/crates/udibo-oauth2), [`-axum`](https://crates.io/crates/udibo-oauth2-axum), [`-identity`](https://crates.io/crates/udibo-oauth2-identity), [`-testing`](https://crates.io/crates/udibo-oauth2-testing) and [`-cli`](https://crates.io/crates/udibo-oauth2-cli) on crates.io | [`rust/`](rust/README.md) |
| [Go](https://www.udibo.com/docs/oauth2/go) | [`github.com/udibo/oauth2/go`](https://pkg.go.dev/github.com/udibo/oauth2/go), released as `go/vX.Y.Z` tags | [`go/`](go/README.md) |
| [Python](https://www.udibo.com/docs/oauth2/python) | [`udibo-oauth2`](https://pypi.org/project/udibo-oauth2/) on PyPI | [`python/`](python/README.md) |
| [Java](https://www.udibo.com/docs/oauth2/java) | [`com.udibo:udibo-oauth2`](https://central.sonatype.com/artifact/com.udibo/udibo-oauth2) and its `-identity`, `-servlet`, `-spring-boot-starter`, `-testing`, `-cli` and `-bom` artifacts on Maven Central | [`java/`](java/README.md) |
| [C#](https://www.udibo.com/docs/oauth2/csharp) | [`Udibo.OAuth2`](https://www.nuget.org/packages/Udibo.OAuth2), [`.Identity`](https://www.nuget.org/packages/Udibo.OAuth2.Identity), [`.AspNetCore`](https://www.nuget.org/packages/Udibo.OAuth2.AspNetCore), [`.Testing`](https://www.nuget.org/packages/Udibo.OAuth2.Testing) and [`.Cli`](https://www.nuget.org/packages/Udibo.OAuth2.Cli) on NuGet | [`csharp/`](csharp/README.md) |
| [PHP](https://www.udibo.com/docs/oauth2/php) | [`udibo/oauth2`](https://packagist.org/packages/udibo/oauth2), [`udibo/oauth2-laravel`](https://packagist.org/packages/udibo/oauth2-laravel) and [`udibo/oauth2-symfony`](https://packagist.org/packages/udibo/oauth2-symfony) on Packagist | [`php/`](php/README.md) |
| [Ruby](https://www.udibo.com/docs/oauth2/ruby) | [`udibo-oauth2`](https://rubygems.org/gems/udibo-oauth2), [`-identity`](https://rubygems.org/gems/udibo-oauth2-identity), [`-rails`](https://rubygems.org/gems/udibo-oauth2-rails) and [`-testing`](https://rubygems.org/gems/udibo-oauth2-testing) on RubyGems | [`ruby/`](ruby/README.md) |

Every package is still 0.x: a minor release may change the API before 1.0.

[`conformance/`](conformance/) holds the language-neutral test suite every
implementation runs, and [`conformance/oidf/`](conformance/oidf/README.md) the
OpenID Foundation certification run. [`PORTING.md`](PORTING.md) holds the API
conventions every language follows, [`spec/`](spec/) the protocol facts they
share, and [`docs/`](docs/README.md) the operator guides that apply to every
language.

Report security issues as [SECURITY.md](SECURITY.md) describes. Licensed under
the [MIT license](LICENSE).
