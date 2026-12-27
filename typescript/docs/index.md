# Documentation

`@udibo/oauth2` helps you add authentication and authorization to an
application. Choose who hosts sign-in first; that determines which parts of the
package you need.

To try the OAuth 2.0 client in JavaScript or TypeScript,
[install the npm package and sign in to a local Hono app](https://www.udibo.com/docs/oauth2/typescript/quickstart#start-from-npm-no-account).
The app uses `DirectClient` to discover the local issuer's endpoints.
For a service without a browser, [call an API from a Node.js worker](quickstart.md#call-an-api-from-a-nodejs-worker).

To sign in and call a separate JWT-protected API on your own machine, choose
[Cloudflare Workers](guides/cloudflare-workers.md), [Deno](guides/deno.md)
or [Bun](guides/bun.md). All three use the local identity provider.

## Use Udibo's identity service

Udibo hosts the sign-in flow and issues tokens. Your app handles its callback,
keeps its own session, and validates access to its API. You do not need to
implement password storage, MFA enrollment, or an authorization server.

You need a Udibo account, which you can
[create here](https://www.udibo.com/create-account). If you already have an account, start with
[the integration guide](guides/use-udibo.md).

To verify the client without an account,
[test server-side PKCE](guides/use-udibo.md#test-server-side-pkce-in-typescript)
against a local fixture.

Then read [API protection](guides/protect-an-api.md) and
[environment configuration](https://github.com/udibo/oauth2/blob/main/docs/deploy-across-environments.md).

## Host authorization for your own app

Your app owns its users, login pages, and persistent storage. The package
provides OAuth2 protocol handling and optional identity flows.

1. [Run a complete local example](quickstart.md).
2. [Configure your authorization server](guides/host-an-authorization-server.md).
3. [Add login over your database](guides/add-login.md).
4. [Prepare the application for deployment](https://github.com/udibo/oauth2/blob/main/docs/production-deployment.md).

[Issue a token to a worker in memory](../README.md#issue-a-token-to-a-worker-in-typescript)
before choosing storage. For an HTTP endpoint, see the
[Express token route](guides/express.md),
[NestJS issuer and discovery check](guides/nestjs.md) or
[Hono sign-in example](../examples/hono/app-with-own-auth/README.md).

For a separate API, [validate JWT access tokens in Fastify](guides/fastify.md)
and check how audience and scope affect the response.

Add only the features your application needs:

| Feature                         | Guide                                                                      |
| ------------------------------- | -------------------------------------------------------------------------- |
| Social or enterprise OIDC login | [External sign-in](guides/social-sign-in.md)                               |
| TOTP and recovery codes         | [MFA](guides/add-mfa.md)                                                   |
| Passkeys (WebAuthn)             | [Passkeys](guides/add-passkeys.md)                                         |
| Email codes and magic links     | [Passwordless sign-in](guides/passwordless.md)                             |
| Existing password hashes        | [Password migration](guides/migrate-passwords.md)              |
| Bot challenge for own login     | [CAPTCHA route example](guides/add-login.md#captcha-at-the-route-boundary) |

These guides explain application integrations. Hosted-service administration,
commercial platform architecture, and internal Udibo operations are outside this
package's documentation.

## Move from another provider or library

Change the code first and the authorization server second.
[Adopt the package with your current provider](guides/adopt-with-your-current-provider.md)
replaces a provider SDK, or the OAuth library your own server is built on,
while users keep signing in where they do today. Then
[move to another authorization server](guides/migrate-passwords.md#move-to-another-authorization-server),
one client at a time.

## Upgrading

[Switch an Express sign-in route to ExpressBff](guides/switch-to-express-bff.md) from Passport or express-openid-connect.

Coming from 0.103 or earlier? [Upgrade to the cross-language standard](upgrade-to-the-standard.md)
with the codemod, then fix what the type checker reports. From 0.104 on, read
[Changes on the way to 1.0](upgrade-to-1.0.md) for what each release changes
on the wire. Follow the [upgrade order](upgrade-to-1.0.md#upgrade-in-order)
before updating dependencies or deploying new workers.

## Testing and reference

- [Passport.js OAuth2 callback](guides/passport.md): check state and PKCE
  with an Express client and a local issuer.
- [Angular and PKCE](guides/angular.md): check which request state has
  to survive a full-page sign-in redirect.
- [Vue 3 server rendering](guides/vue.md): render two sessions in
  parallel and check that a 401 shows a signed-out page.
- [Next.js App Router](guides/nextjs.md#run-the-full-app-in-a-browser) covers Node route
  handlers, Edge Middleware, sign-in, refresh and a protected API.
- [React integration](guides/react.md) covers session state, rendering guards and
  app-owned forms. [Run the React login example in JavaScript or TypeScript](guides/react.md#run-a-react-login-example-in-javascript).
- [Integration testing](guides/testing.md): route fixtures, persistent store
  contracts, and browser checks.
- [Change signing algorithms and token formats](https://github.com/udibo/oauth2/blob/main/docs/change-signing-algorithms.md):
  move to post-quantum ML-DSA keys and between JWT and opaque access tokens
  without downtime.

- [Local identity provider](guides/run-a-local-identity-provider.md): exercise
  your client against a local OAuth2/OIDC server without a hosted account.
- [Deployment checklist](https://github.com/udibo/oauth2/blob/main/docs/hardening-checklist.md): review the boundaries
  your chosen integration uses.
- [Extension reference](extension-points.md): callback and storage contracts.
- [Partial-failure recovery](https://github.com/udibo/oauth2/blob/main/docs/recover-from-partial-failures.md): what a
  failing store leaves behind in each identity flow, and how to finish it.
- [Known limitations](https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md): supported behavior and constraints.
- [API reference](https://jsr.io/@udibo/oauth2/doc): exported types and methods.
- [Versioning and runtime support](stability.md).
- [Issue triage](triage.md) and [security disclosure](../SECURITY.md).
- [Agent index](../llms.txt) and [complete documentation](../llms-full.txt).

Code fences show one of three things: a runnable command, a self-contained
example, or integration wiring that explicitly declares app-owned dependencies.
A `declare const` represents something your application must supply; it is not
an implementation to paste into production.
