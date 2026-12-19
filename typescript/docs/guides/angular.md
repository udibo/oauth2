# Test authorization code with PKCE in Angular

A browser-only Angular app is a public OAuth client. Register its exact
callback URL, use the authorization code flow with S256 PKCE and leave
the client secret out of the app. Anyone can inspect the JavaScript
bundle, including configuration in an Angular environment file.

If a backend owns the client registration, [start login and handle the
callback there](use-udibo.md#put-the-bff-on-your-apps-origin). The backend
keeps the verifier and tokens. Angular can read a session through
`BffClient`. Give the callback to one component of your system so that
only one client tries to exchange the code. To see what the backend
receives, [trace the login redirect in a Vue and Hono app](vue.md#start-openid-connect-sign-in-from-a-vue-page).
In Angular, call `login()` on your `BffClient` to get the same kind of URL.

## Test a new injector after the redirect

A full-page redirect can rebuild the Angular app. The
[injector](https://angular.dev/guide/di/defining-dependency-providers)
can create another `DirectClient`, but the callback still needs the
original pending request. This test makes that boundary visible.
An empty store fails the callback. A new injector with the original
store completes the exchange.

In a clean directory with Node.js 26, install
`@udibo/oauth2 @angular/core@22 rxjs@7` using your package manager.
Save the program as `angular.mts` and run `node angular.mts`.
It runs Angular's dependency injection and an in-memory issuer.
It does not open a browser or start the Angular development server.

```ts
import assert from "node:assert/strict";
import {
  Injector,
  InjectionToken,
  inject,
  runInInjectionContext,
} from "@angular/core";
import {
  DirectClient,
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
  isOAuth2Error,
} from "@udibo/oauth2/client";
import { createFakeTenant } from "@udibo/oauth2/testing";

const issuer = "https://issuer.example";
const callback = "https://app.example/callback";
const tenant = await createFakeTenant({ issuer });
await tenant.addClient({ id: "spa", redirectUris: [callback] });
await tenant.addUser({ id: "42", username: "ada" });
tenant.signInAs("42");

const AUTH = new InjectionToken<DirectClient>("auth");
function startApp(pending: MemoryAuthRequestStorage) {
  const injector = Injector.create({
    providers: [
      {
        provide: AUTH,
        useFactory: () =>
          new DirectClient({
            issuer,
            clientId: "spa",
            redirectUri: callback,
            authRequestStorage: pending,
            refreshTokenStorage: new MemoryRefreshTokenStorage(),
            fetch: (input, init) => tenant.fetch(new Request(input, init)),
          }),
      },
    ],
  });
  return runInInjectionContext(injector, () => inject(AUTH));
}

const tab = new MemoryAuthRequestStorage();
const login = await startApp(tab).login({ scope: "openid" });
const query = new URL(login.url).searchParams;
assert.equal(query.get("code_challenge_method"), "S256");
assert.equal(query.has("code_verifier"), false);

const redirect = await tenant.fetch(new Request(login.url));
const location = redirect.headers.get("Location");
assert.ok(location);
const params = new URL(location).searchParams;

const empty = startApp(new MemoryAuthRequestStorage());
await assert.rejects(
  empty.handleAuthorizationCallback(params),
  (error: unknown) =>
    isOAuth2Error(error) && error.extensions.error === "invalid_grant",
);
const result = await startApp(tab).handleAuthorizationCallback(params);
assert.ok(result.tokens.idToken);
assert.equal(tab.get(login.state), null);
console.log("Missing state refused, S256 exchange complete");
```

Expect `Missing state refused, S256 exchange complete`.
[`runInInjectionContext`](https://angular.dev/api/core/runInInjectionContext)
provides a synchronous context for `inject`. The asynchronous login runs
after the client has been resolved.

## Load OpenID Connect metadata at startup

Use one `DirectClient` per application injector for the same issuer and
client ID. The constructor makes no request. If a route needs the
authorization URL at startup, await `client.discover()` before reading
`client.authorizationEndpoint`. When you just need to start sign-in,
`login()` can discover the endpoints itself.

What happens when the provider returns the wrong issuer? The client
refuses the document. Two callers retrying together can share one
discovery operation on the same client. That operation may include two
HTTP requests. Here the OAuth metadata route answers 404 and the
OpenID Connect discovery route supplies the document.

Use the same Node.js 26 project and dependencies as above. Save this as
`discover.mts` and run `node discover.mts`. The test uses Angular's
[injection context](https://angular.dev/api/core/runInInjectionContext)
and an in-memory response for each URL.

```ts
import assert from "node:assert/strict";
import { Injector, InjectionToken, inject, runInInjectionContext } from "@angular/core";
import { DirectClient } from "@udibo/oauth2/client";

const issuer = "https://login.example";
const AUTH = new InjectionToken<DirectClient>("auth");
const paths: string[] = [];
let publishedIssuer = issuer + "/other";
const injector = Injector.create({
  providers: [{
    provide: AUTH,
    useFactory: () => new DirectClient({
      issuer,
      clientId: "spa",
      fetch: async (input, init) => {
        const url = new URL(new Request(input, init).url);
        assert.equal(url.origin, issuer);
        paths.push(url.pathname);
        if (url.pathname !== "/.well-known/openid-configuration") {
          return new Response(null, { status: 404 });
        }
        return Response.json({
          issuer: publishedIssuer,
          authorization_endpoint: issuer + "/authorize",
          token_endpoint: issuer + "/token",
          jwks_uri: issuer + "/jwks",
        });
      },
    }),
  }],
});

function loadConfiguration() {
  const client = inject(AUTH);
  return client.discover();
}

const client = injector.get(AUTH);
assert.equal(client.authorizationEndpoint, undefined);
assert.equal(paths.length, 0);
await assert.rejects(runInInjectionContext(injector, loadConfiguration), /issuer/i);
assert.equal(client.authorizationEndpoint, undefined);
publishedIssuer = issuer;
await Promise.all([
  runInInjectionContext(injector, loadConfiguration),
  runInInjectionContext(injector, loadConfiguration),
]);
const attempts = [
  "/.well-known/oauth-authorization-server",
  "/.well-known/openid-configuration",
];
assert.deepEqual(paths, [...attempts, ...attempts]);
assert.equal(client.authorizationEndpoint, issuer + "/authorize");
console.log("Issuer corrected, two callers shared discovery");
```

Expect `Issuer corrected, two callers shared discovery`. The array records
four requests, two for the failed attempt and two for the successful retry.
In an Angular [app initializer](https://angular.dev/api/core/provideAppInitializer),
resolve the client with `inject` synchronously and return the discovery
promise. Remove the fake `fetch` and configure a trusted issuer over HTTPS.
If startup fails, check which issuer the document reports before retrying.
Keep the configured issuer fixed.

## Connect the Angular app

- Register the provider in the application injector. In a browser,
  `DirectClient` uses session storage by default for the pending
  authorization request. The example shares a memory store to simulate
  that boundary. A memory store alone disappears on a page reload.
- Navigate to `login.url` when the user chooses sign-in. The issuer
  receives the [PKCE challenge](https://www.rfc-editor.org/rfc/rfc7636.html#section-4.2).
  Keep the verifier in the pending request. Do not copy it into the URL.
- Serve the callback route on a direct browser load. Give the original
  query parameters to `handleAuthorizationCallback` once. On a state
  mismatch, stop and restart login in the same tab. Clear the callback
  query from browser history after handling it.
- Allow the app's origin at the provider for the browser requests the
  client makes, including the token exchange. If the provider requires
  confidential credentials or cannot serve those requests, use a backend.
- The ID token identifies the signed-in person to the client. Send the API
  an access token issued for it. Have the [API verify the issuer,
  audience and route scope](protect-an-api.md) before returning data.
