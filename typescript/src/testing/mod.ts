/**
 * Testing helpers for apps that use `@udibo/oauth2`.
 *
 * Three layers ship:
 *
 * - **Testing surface for the OAuth2 protocol.** The recommended pattern
 *   for testing apps that use the resource server is to expose your
 *   `IntrospectionTokenReader` instance from your app's OAuth2 wiring module
 *   and stub `tokenReader.getToken` directly with Vitest's
 *   `vi.spyOn` —
 *   one method on one object, no `fetch` indirection, no wire format to
 *   fake. For tests that need the OAuth2 protocol end-to-end (BFF flows,
 *   SPA integration), build a real in-process authorization server with
 *   {@link createMemoryAuthorizationServer} and pass its `fetch` to your
 *   `DirectClient` via the constructor's `fetch` option. Both patterns
 *   are constructor- or method-scoped — they never touch
 *   `globalThis.fetch`, which silently captures every other outbound
 *   request the app makes.
 *
 * - **In-memory service implementations.** `MemoryUserService`,
 *   `MemoryClientService`, `MemoryTokenStore`,
 *   `MemoryAuthorizationCodeService`, and `MemoryDeviceAuthorizationService`
 *   implement the authorization server's user, client, token,
 *   authorization-code and device-authorization service interfaces, generic
 *   over the consumer's
 *   user / client / scope types. Suitable for tests, examples, and
 *   prototypes — never for production.
 *
 * - **A fake Udibo Identity tenant.** {@link createFakeTenant} answers a tenant's
 *   protocol surface, its `/api/check` questions, its organization and
 *   account APIs, and — to the app's own machine credential — the
 *   `client_credentials` grant and the resource-grants read, over `fetch`,
 *   with the claims a real tenant issues — permissions, the organization
 *   picked at sign-in, and resource grants — so an app built on a Udibo
 *   Identity tenant can test its own routes without running the identity
 *   service.
 *
 * - **A software passkey authenticator.** {@link TestPasskeyAuthenticator}
 *   answers `PasskeyService` options with real signed WebAuthn responses, so
 *   passkey registration and sign-in can be tested without a browser.
 *
 * Nothing in this module is an OAuth2 primitive — only testing support.
 * Production code should never import from here.
 *
 * @module
 */

export { ManualClock } from "./clock.ts";

export {
  MemoryAuthorizationCodeService,
  type MemoryAuthorizationCodeServiceOptions,
  MemoryClientService,
  type MemoryClientServiceOptions,
  MemoryDeviceAuthorizationService,
  type MemoryDeviceAuthorizationServiceOptions,
  MemoryTokenStore,
  type MemoryTokenStoreOptions,
  MemoryUserService,
  type MemoryUserServiceOptions,
  type MemoryUserShape,
} from "./services.ts";

export {
  createMemoryAuthorizationServer,
  type CreateMemoryAuthorizationServerOptions,
  type MemoryAuthorizationServerClientSeed,
  type MemoryAuthorizationServerGrants,
  type MemoryAuthorizationServerHarness,
  type MemoryAuthorizationServerUserSeed,
} from "./server.ts";

export {
  createFakeTenant,
  type FakeTenant,
  type FakeTenantClient,
  type FakeTenantGrant,
  type FakeTenantLinkedAccount,
  type FakeTenantMachinePermission,
  type FakeTenantMembership,
  type FakeTenantOptions,
  type FakeTenantOrganization,
  type FakeTenantOrganizationRole,
  type FakeTenantSignIn,
  type FakeTenantSubject,
  type FakeTenantTokenRequest,
  type FakeTenantUser,
} from "./tenant.ts";

export {
  type TestPasskeyAlgorithm,
  type TestPasskeyAuthenticateOptions,
  TestPasskeyAuthenticator,
  type TestPasskeyAuthenticatorOptions,
  type TestPasskeyCredential,
  type TestPasskeyRegisterOptions,
} from "./passkey-authenticator.ts";
