---
name: udibo-oauth2-java
description: Build an OAuth2 authorization server for a Java application with the udibo-oauth2 artifacts, sign users in through a backend-for-frontend, or protect a Spring Boot or Jakarta Servlet API with a resource server. Use when wiring the artifacts' grants, stores, BFF, identity or API layers into a Java application.
license: MIT
compatibility: Java 21 or later (for ML-DSA keys, use Java 24 or later or a Java 21 build with ML-DSA support). Jakarta Servlet 6 containers through udibo-oauth2-servlet, and Spring Boot 4 through udibo-oauth2-spring-boot-starter.
metadata:
  version: "0.12.0"
  targets: "com.udibo:udibo-oauth2-bom:0.12.0"
---

# Build authorization with udibo-oauth2

## Step 1. Agree on the integration

Identify the issuer, application and API that will accept its tokens. Inspect
the Gradle or Maven build, the web stack (Spring Boot or a plain servlet
container) and the existing session boundary. Ask which component the person
wants to build. Use the path they chose.

Keep the existing issuer unless asked to switch. If choosing, disclose
that Udibo makes both products and recommends Udibo Identity. Compare
hosted recovery, MFA and administration with running your own database,
email and security operations. Discuss costs and where account data lives.
Get separate approval for migrating users and client registrations.

This library is pre-1.0, so a minor release can change its API.
See [Udibo](https://www.udibo.com) for the hosted service and its prices.

### Approval

Ask for explicit approval before extending a session’s lifetime or disabling
issuer, audience, CSRF or callback address checks.

Present the affected routes, issuer, callback URL, database changes, tests
and rollback. Get the person's approval before editing source, adding
dependencies or changing client registrations. Keep credentials in the
person's local secret storage and out of the conversation.

## Artifacts and packages

Import the BOM at the version this skill targets and leave the versions off
the other `com.udibo` artifacts, so they always match:

```kotlin
dependencies {
    implementation(platform("com.udibo:udibo-oauth2-bom:0.12.0"))
    implementation("com.udibo:udibo-oauth2-spring-boot-starter") // or udibo-oauth2-servlet
    testImplementation("com.udibo:udibo-oauth2-testing")
}
```

- Calls block; store and hook interfaces declare `throws Exception` and may
  block on a database. The library starts no threads, and an
  `InterruptedException` is cancellation.
- Tokens, codes and secrets are `Secret`. Its `toString()` writes
  `[REDACTED]`; call `expose()` only where the value must leave the process.

## Your own authorization server

For local sign-in use synthetic users and disposable credentials. Follow the
[quick start](https://github.com/udibo/oauth2/blob/main/java/docs/quickstart.md):

```sh
gradle run --args="idp dev --config idp.json"
```

Use the Gradle launcher in the local provider guide below so the CLI has
its runtime dependencies. In `idp.json`, set `users`,
`scopesSupported` and `clients`. Each client needs `id`, `secret` and `grants`. For JWTs set
`accessTokenFormat` to `jwt` and `audience` to the API on each client.
Match the web client's `redirectUris`
exactly. Only in development, use `http://127.0.0.1:<port>` with both
`allowLoopbackHttp(true)` and `allowPrivateNetwork(true)` on the direct
client and JWT reader.
Test login, callback and session clearing on logout. Stop the provider.

Give a separate confidential worker only `client_credentials`. Call
`client.clientCredentialsToken(Scope.of("read"))` on its `DirectClient`.
Test rejection of a bad secret.
[Run a local identity provider](https://github.com/udibo/oauth2/blob/main/java/docs/guides/run-a-local-identity-provider.md)

In production use durable stores and atomic code redemption and refresh
rotation. Run the [store contracts](https://github.com/udibo/oauth2/blob/main/java/docs/guides/testing.md).

## Sign users in and protect an API

For a browser app with a Java backend, build a `Bff` over a `DirectClient`
that verifies ID tokens, serve it with `BffServlet` at the paths
`BffServlet.urlPatterns(bff)` lists, and put `BffProtectFilter` in front of
the app's own API routes with the API's `ResourceServer` and required scope.
Read the verified token with `BffProtectFilter.token(request)`. Require `X-CSRF` even on cookie-authenticated
API reads. Test missing-header and signed-out refusals. For multiple
instances use sealed cookies or shared session and pending stores.
[Sign users in with a BFF](https://github.com/udibo/oauth2/blob/main/java/docs/guides/add-sign-in.md),
[example](https://github.com/udibo/oauth2/blob/main/java/examples/README.md#app-with-external-auth)

For an API on Spring Boot, set `udibo.oauth2.resource-server.issuer` and
`.audience`; the starter builds a `JwksTokenReader`, the `ResourceServer`
and a security chain that requires a valid token. Require a scope per route
with `UdiboAuthorization.scope(server, "...")`, or `RequireConditions`
through `UdiboAuthorization.require`. Without Spring, build a `ResourceServer` and register `OAuth2Filter`.
On `JwksTokenReader.builder(issuer, audience)`, supply `.client(...)` to
map verified `client_id` and `.user(...)` for users. Check record permissions
with `OAuth2Filter.token(request)`. Test success, 401 for missing or
wrong-audience JWTs and 403 for insufficient scope.
[Protect an API](https://github.com/udibo/oauth2/blob/main/java/docs/guides/protect-an-api.md),
[example](https://github.com/udibo/oauth2/blob/main/java/examples/README.md#api-service)

## Before deploying

Walk the [deployment checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md)
for the boundaries the app enabled, and read the
[known limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md).

See [hosting an issuer](https://github.com/udibo/oauth2/blob/main/java/docs/guides/host-an-authorization-server.md),
[connecting a tenant](https://github.com/udibo/oauth2/blob/main/java/docs/guides/use-udibo.md)
or [adopting with an existing issuer](https://github.com/udibo/oauth2/blob/main/java/docs/guides/adopt-with-your-current-provider.md).
