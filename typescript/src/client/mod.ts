/**
 * OAuth2 clients for browsers, CLIs, servers, and framework adapters.
 *
 * Pick by who holds the tokens:
 *
 * - {@link BffClient} — a Backend-for-Frontend holds them. The browser only
 *   talks to the BFF's `/auth/*` routes with the session cookie, and never
 *   sees a token.
 * - {@link DirectClient} — this process holds them. Drives the standard
 *   grants (authorization code + PKCE, refresh, client credentials, device
 *   authorization, introspection, revocation) against any RFC 6749-compliant
 *   authorization server.
 *
 * Both implement {@link OAuth2Client}, which is what code that shouldn't
 * care — the React adapter's `<OAuth2Provider>`, a shared UI helper — should
 * accept.
 *
 * In a browser document a {@link DirectClient} keeps its token bundle and
 * refresh token in memory by default, so they are lost on reload; a browser
 * app that must survive one passes {@link IndexedDBRefreshTokenStorage}. The
 * pending auth request defaults to {@link SessionStorageAuthRequestStorage}
 * there. Outside a browser, a sign-in or device flow requires
 * `authRequestStorage` and `refreshTokenStorage` and throws a `TypeError`
 * without them; client credentials need neither.
 *
 * @module
 */

export {
  type BaseLoginOptions,
  type BaseOptions,
  type LoginRedirect,
  type LogoutOptions,
  type LogoutRedirect,
  type OAuth2Client,
  type SessionState,
  SIGNED_OUT,
  type UserInfoClaims,
} from "./base.ts";
export {
  BffClient,
  type BffClientOptions,
  type BffEndpoints,
} from "./bff-client.ts";
export {
  type AuthorizationCallbackResult,
  type AuthorizationRedirect,
  type AuthorizedRequest,
  type AuthorizationServerEndpoints,
  type DeviceAuthorizationOptions,
  DirectClient,
  type DirectClientOptions,
  type ExchangeOptions,
  type RefreshExchangeOptions,
  type ExchangeResult,
  type IntrospectionResult,
  type LoginOptions,
  type LogoutTokenSubject,
  type PollDeviceTokenOptions,
  PrivateNetworkRefusedError,
  type VerifyIssuerOptions,
} from "./direct-client.ts";
export {
  createDpopProof,
  type DpopKey,
  type DpopProofClaims,
  generateDpopKey,
} from "./dpop.ts";
export {
  DEFAULT_DISCOVERY_CACHE_MAX_ENTRIES,
  DEFAULT_DISCOVERY_TTL_MS,
  type DiscoveryCache,
  type DiscoveryCacheEntry,
  MemoryDiscoveryCache,
  type MemoryDiscoveryCacheOptions,
} from "./discovery-cache.ts";
export {
  type AuthenticatedEvent,
  type ErrorEvent,
  type LoggedOutEvent,
  type OAuth2ClientEvent,
  type OAuth2ClientEventListener,
  type TokenRefreshedEvent,
} from "./events.ts";
export {
  type AuthRequestRecord,
  type AuthRequestStorage,
  MemoryAuthRequestStorage,
  type MemoryAuthRequestStorageOptions,
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
  type RefreshTokenStorage,
  restoreAuthRequestRecord,
  restoreTokenBundle,
  type StoredAuthRequestRecord,
  storedAuthRequestRecord,
  type StoredTokenBundle,
  storedTokenBundle,
  type TokenBundle,
  type TokenStorage,
} from "./storage.ts";
export {
  isSecretPlaceholder,
  Secret,
  SECRET_PLACEHOLDER,
  type SecretInput,
} from "../models/secret.ts";
export {
  checkPermissions,
  type CheckPermissionsOptions,
  type CheckPermissionsResult,
  type CheckResource,
} from "./check.ts";
export {
  Authorization,
  authorizationFromClaims,
} from "../models/authorization.ts";
export type {
  OrganizationContext,
  OrganizationMatch,
  OrganizationRequirement,
} from "../models/authorization.ts";
export {
  isLocalOAuth2Error,
  isOAuth2Error,
  isUpstreamOAuth2Error,
  OAuth2Error,
} from "../errors.ts";
export {
  IndexedDBRefreshTokenStorage,
  type IndexedDBRefreshTokenStorageOptions,
  SessionStorageAuthRequestStorage,
  type SessionStorageAuthRequestStorageOptions,
} from "./browser-storage.ts";
