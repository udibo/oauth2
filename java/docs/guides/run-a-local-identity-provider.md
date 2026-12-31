# Run a local identity provider

For Java blocks without their own build file, use the
[guide dependencies and file layout](../../README.md#compile-individual-guide-examples).

`udibo-oauth2 idp dev` runs a real OAuth 2.0 and OpenID Connect provider on a
port of your machine, seeded from a JSON file: the library's own
authorization server over in-memory stores, with a sign-in page, an optional
consent screen, logout and a test control API. Point your app at it to sign
in without an account anywhere, a shared development tenant or a network
round trip.

> **Development and CI only.** State is lost on exit, seeded passwords are
> plain text, and the `/__admin/` endpoints mint tokens for any seeded user.
> Never point a production app at it.

## Install and start it

In an empty directory with Java 21 or later and Gradle 9, create an empty
`settings.gradle.kts` and save this as `build.gradle.kts`:

```kotlin
plugins { application }
repositories { mavenCentral() }
dependencies { implementation("com.udibo:udibo-oauth2-cli:0.13.1") }
application { mainClass.set("com.udibo.oauth2.cli.Cli") }
```

Run `gradle run --args="idp dev"` and leave the terminal open.

If you already have a checkout of this repository, you can instead run:

```sh
cd java
./gradlew :cli:installDist
cli/build/install/udibo-oauth2/bin/udibo-oauth2 idp dev
```

With no config it listens on `http://127.0.0.1:9000` and prints what it
seeded: the user `alice@example.com` (password `password`), the confidential
client `dev-client` (secret `dev-secret`) and the public client
`dev-public-client`, each allowing redirects to
`http://localhost:3000/callback`, `:5173` and `:8000`. It also prints an admin
token for the `x-admin-token` header; set `IDP_ADMIN_TOKEN` or pass
`--admin-token` to choose one. `--port` and `--hostname` change where it
listens.

Endpoints sit at the issuer's root, so discovery is at
`/.well-known/openid-configuration` and most clients need only the issuer.

## Point your app at it

With the BFF from [Sign users in](add-sign-in.md), the provider's issuer and
client become the client's settings:

```java
import com.udibo.oauth2.DirectClient;
import com.udibo.oauth2.Secret;

final class DevClient {
  static DirectClient client() {
    return DirectClient.builder("dev-client")
        .issuer("http://127.0.0.1:9000")
        .clientSecret(Secret.of("dev-secret"))
        .allowLoopbackHttp(true)
        .allowPrivateNetwork(true)
        .build();
  }

  private DevClient() {}
}
```

The issuer must match character for character, including the port, and the
redirect URI you give the BFF must be one the provider lists.
`allowLoopbackHttp` accepts plain `http:` only for a literal loopback
address, and `allowPrivateNetwork` lets the default transport reach it; keep
both off outside development.

The issuer is fixed at startup, never taken from a request's `Host`. If your
app reaches the provider under another name, such as a container's service
name, pass that URL with `--issuer`. `DirectClient` speaks plain `http:` only
to a literal loopback address, so give a provider under another name an
`https:` issuer behind a TLS proxy, or run the app on the same host.

## Configure users and clients

`--config idp.json` seeds your own users, clients, scopes and settings. The
file format is shared with every port's `idp dev`, so one file serves them
all, and an unknown field is an error. The TypeScript
[local identity provider guide](../../../typescript/docs/guides/run-a-local-identity-provider.md)
documents every field, the admin endpoints (`reset`, `session`, `tokens`,
`state`) and CI recipes; all of it applies here.

Use S256 PKCE for every client. Public clients need PKCE even with
`"requirePKCE": false`. Under that setting, only a confidential client can
[omit the challenge](https://github.com/udibo/oauth2/blob/main/docs/upgrades/authorization-code.md).
It must request and receive `openid`, send a fresh nonce, authenticate at
redemption and verify the nonce in the signed ID token before using any tokens.

The signing key comes from `IDP_SIGNING_KEY`, then the config's
`signingKey`; otherwise one is generated per process. Generate a stable one
with `gradle run --args="oidc keygen"` in the Gradle project above, or
`udibo-oauth2 oidc keygen` if the command is on your path.

## What it enforces

- The admin endpoints need the admin token, refuse requests with an `Origin`
  header, and accept only JSON posts, so a page you visit cannot drive them.
- It binds loopback by default. Any other address needs
  `--unsafe-remote-access`, which also turns off one-click sign-in; then anyone
  on that network can sign in with a seeded password.
- On loopback it answers only its issuer's host and the loopback names on its
  port, so a DNS-rebinding page cannot reach it.
- Sign-in and consent forms carry single-use tokens, and the pages cannot be
  framed.

## In tests

For Java tests, an in-process server is usually simpler than a port:
`MemoryAuthorizationServer` from `udibo-oauth2-testing` runs the same
authorization server with no process to manage. See
[Test your integration](testing.md). Use `idp dev` when a browser, another
process or another language needs a provider.

The OpenID Foundation's Basic and Config OP plans run against `idp dev` in CI
(`conformance/oidf/run.sh <dir> default java`).
