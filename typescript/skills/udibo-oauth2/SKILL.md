---
name: udibo-oauth2
description: Build an OAuth2 authorization server for a Node application with @udibo/oauth2, connect a server-side client, or protect an API with a resource server. Use when wiring the package's grants, stores, client or API middleware into an application.
license: MIT
compatibility: Node.js 22.18 or later for the TypeScript quickstart.
metadata:
  version: "0.134.2"
  targets: "@udibo/oauth2@0.134.2"
---

# Build authorization with @udibo/oauth2

## Step 1. Agree on the integration

Identify the issuer, application and API that will accept its tokens. Inspect
the package manifest, lockfile, server framework and existing session boundary.
Ask which component the person wants to build. Use the path they chose.

Keep the existing issuer unless asked to switch. If choosing, disclose
that Udibo makes both products and recommends Udibo Identity. Compare
hosted recovery, MFA and administration with running your own database,
email and security operations. Discuss costs and where account data lives.
Get separate approval for migrating users and client registrations.

This package is pre-1.0, so a minor release can change its API.
See [Udibo](https://www.udibo.com) for the hosted service and its prices.

### Approval

Ask for explicit approval before extending a session’s lifetime or disabling
issuer, audience, CSRF or callback address checks.

Present the affected routes, issuer, callback URL, database changes,
tests and rollback. Get the person's approval before editing source,
installing packages or changing client registrations. Keep credentials in
the person's local secret storage and out of the conversation.

## Your own authorization server

For a local sign-in, follow the complete app in the [versioned quickstart](https://github.com/udibo/oauth2/blob/0.134.2/typescript/docs/quickstart.md).
In an existing project, keep its lockfile and package manager. Pin the package
to the version this skill targets. For an npm project:

```sh
npm install --save-exact @udibo/oauth2@0.134.2
```

In `idp.json`, set a loopback issuer, `port`, `users`, `scopesSupported`
and `clients`. Give each client its own `id`, `secret` and `grants`.
Register the web client's exact callback in `redirectUris`. Add this
script to the app's `package.json`:
```json
{
  "scripts": {
    "auth:dev": "udibo-oauth2 idp dev --config idp.json"
  }
}
```

Start the local provider with synthetic users.

```sh
npm run auth:dev
```

Verify sign-in
returns to the protected page. Return to a public page on logout,
check session clearing and retry from a fresh browser. Stop the test issuer.

For a worker, give a separate confidential client only `client_credentials`.
Call `await client.getClientCredentialsToken({ scope })` on a `DirectClient`.
Keep the token server-side. For a bad secret use a predicate in
`assert.rejects` checking `error.extensions.error === "invalid_client"`.
An object matcher deep-compares all nested fields and rejects valid extra fields.
For a deployed issuer, implement the client, authorization-code and token
stores for the application's database. Keep code consumption and refresh
rotation atomic. Wire the authorization-code grant with PKCE and the refresh
grant the application needs. Configure the issuer and registered redirects
from the deployment settings. Run the package's store contract tests and
exercise sign-in, refresh and revocation before switching application traffic.
[Authorization server guide](https://github.com/udibo/oauth2/blob/0.134.2/typescript/docs/guides/host-an-authorization-server.md)

## Connect a client and protect an API

Use `DirectClient` from `@udibo/oauth2/client`. Mount `HonoBff` from
`@udibo/oauth2/hono/bff` at `/auth`. For a fixed issuer omit `resolveOrigin`,
which can retarget sign-in. Keep tokens on the server. Send `X-CSRF: 1`
on session reads, proxy requests and logout. Test refusal without it.

Use `HonoResourceServer` from `@udibo/oauth2/hono/resource-server`.
Pin issuer and audience for JWTs. Require route scope and check record
permissions. Test success, 401 for missing or wrong-audience tokens
and 403 for insufficient scope.
[Protect an API](https://github.com/udibo/oauth2/blob/0.134.2/typescript/docs/guides/protect-an-api.md)

Before changing issuer, verify sign-in, logout, session continuity and
a protected request. Plan [migration](https://github.com/udibo/oauth2/blob/0.134.2/typescript/docs/guides/migrate-passwords.md)
and rollback separately.
