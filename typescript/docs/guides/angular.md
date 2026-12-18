# Test authorization code with PKCE in Angular

A browser-only Angular app is a public OAuth client. Register its exact
callback URL, use the authorization code flow with S256 PKCE and leave
the client secret out of the app. Anyone can inspect the JavaScript
bundle, including configuration in an Angular environment file.

If a backend owns the client registration, [start login and handle the
callback there](use-udibo.md#put-the-bff-on-your-apps-origin). The backend
keeps the verifier and tokens. Angular can read a session through
`BffClient`. Give the callback to one component of your system so that
only one client tries to exchange the code.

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
