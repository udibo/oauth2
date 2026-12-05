/**
 * Contract test suites for the framework's service and store interfaces.
 *
 * These runners register `describe` / `it` blocks that verify a
 * consumer's implementation of `UserServiceInterface`,
 * `ClientServiceInterface`, `TokenStore`,
 * `TokenReaderInterface`, `AuthorizationCodeServiceInterface`, or
 * `DeviceAuthorizationServiceInterface` satisfies what the framework
 * expects. The same suites run against the library's `Memory*Service`
 * fixtures and shipped token readers internally, so consumers and the
 * library are tested by the exact same checks.
 *
 * The identity layer's storage seams — `MfaStore`, `PasskeyStore`,
 * `PasskeyChallengeStore`, `TokenFlowStore`, `OtpStore`, `RateLimitStore`,
 * `LockoutStore` — and the client's
 * `AuthRequestStorage` and `DiscoveryCache` have runners of their own. Those interfaces document
 * methods that **must be atomic** (single-use recovery codes, single-use
 * links and passkey challenges, the passkey cap and sign count, the TOTP replay guard, the guess and failure budgets, the
 * single-use claim of a login's `state`), and each suite checks that claim
 * with overlapping calls: a read-modify-write implementation passes every
 * sequential case and fails the concurrent one, which is the whole
 * reason the suites exist.
 *
 * Identity user storage, session revocation, and authoritative session listing
 * also have separate suites. They use app-owned fixture helpers to verify
 * conditional credential writes and immediate, user-scoped session revocation.
 *
 * `TokenStore.rotate` has a runner of its own for concurrent
 * schedules: two rotations of one refresh token, a family revocation racing a
 * rotation, and a replay racing a refresh. A store that awaits between its
 * claim and its insert wires `TokenRotationBarriers` into `rotate`, so the
 * suite can hold a rotation there.
 *
 * `TokenStore.exchangeCode` has one too: two exchanges of one
 * code, a replay racing an exchange through the authorization code grant,
 * and an exchange whose insert fails. A store that awaits between its claim
 * and its insert wires `CodeExchangeBarriers` into `exchangeCode`.
 *
 * `TokenStore.exchangeDeviceCode` has one as well: concurrent
 * exchanges of one approved device code, an exchange of a claimed
 * authorization, and an exchange whose insert fails, with
 * `DeviceCodeExchangeBarriers` wired the same way.
 *
 * The service runners take a factory plus seed helpers because `add` /
 * `register` methods aren't part of the public service interfaces — the
 * consumer tells the runner how to populate test data.
 *
 * @module
 */

export {
  runUserServiceContractTests,
  type UserServiceContractOptions,
} from "./user.ts";
export {
  type ClientServiceContractOptions,
  runClientServiceContractTests,
} from "./client.ts";
export {
  type ContractTokenStore,
  runTokenStoreContractTests,
  type TokenStoreContractOptions,
} from "./token.ts";
export {
  runTokenGeneratorContractTests,
  runTokenPolicyContractTests,
  type TokenGeneratorContractOptions,
  type TokenPolicyContractOptions,
} from "./token-policy.ts";
export {
  runTokenExchangeContractTests,
  type TokenExchangeContractOptions,
} from "./token-exchange.ts";
export {
  type DpopReplayStoreContractOptions,
  type DpopTokenStorageContractOptions,
  runDpopReplayStoreContractTests,
  runDpopTokenStorageContractTests,
} from "./dpop.ts";
export {
  type RotationTokenStore,
  runTokenRotationContractTests,
  type TokenRotationBarriers,
  type TokenRotationContractOptions,
  type TokenRotationContractServices,
} from "./token-rotation.ts";
export {
  type CodeExchangeBarriers,
  type CodeExchangeContractOptions,
  type CodeExchangeContractServices,
  runCodeExchangeContractTests,
} from "./code-exchange.ts";
export {
  type DeviceCodeExchangeBarriers,
  type DeviceCodeExchangeContractOptions,
  type DeviceCodeExchangeContractServices,
  runDeviceCodeExchangeContractTests,
} from "./device-code-exchange.ts";
export {
  runTokenReaderContractTests,
  type TokenReaderContractFixture,
  type TokenReaderContractOptions,
} from "./token-reader.ts";
export {
  type AuthorizationCodeServiceContractOptions,
  runAuthorizationCodeServiceContractTests,
} from "./authorization-code.ts";
export {
  type DeviceAuthorizationServiceContractOptions,
  runDeviceAuthorizationServiceContractTests,
} from "./device-authorization.ts";
export {
  type MfaStoreContractOptions,
  runMfaStoreContractTests,
} from "./mfa-store.ts";
export {
  type PasskeyChallengeStoreContractOptions,
  type PasskeyStoreContractOptions,
  runPasskeyChallengeStoreContractTests,
  runPasskeyStoreContractTests,
} from "./passkey-store.ts";
export {
  runTokenFlowStoreContractTests,
  type TokenFlowStoreContractOptions,
} from "./token-flow-store.ts";
export {
  type OtpStoreContractOptions,
  runOtpStoreContractTests,
} from "./otp-store.ts";
export {
  type RateLimitStoreContractOptions,
  runRateLimitStoreContractTests,
} from "./rate-limit-store.ts";
export {
  type LockoutStoreContractOptions,
  runLockoutStoreContractTests,
} from "./lockout-store.ts";
export {
  type AuthRequestStorageContractOptions,
  runAuthRequestStorageContractTests,
} from "./auth-request-storage.ts";
export {
  type DiscoveryCacheContractOptions,
  runDiscoveryCacheContractTests,
} from "./discovery-cache.ts";
export {
  runTenantContractTests,
  type TenantContractClient,
  type TenantContractFixture,
  type TenantContractMachineClientOptions,
  type TenantContractMachinePermission,
  type TenantContractOptions,
  type TenantContractProfile,
  type TenantContractSignInOptions,
  type TenantContractTokens,
} from "./tenant.ts";

export {
  type IdentityUserContractProfile,
  type IdentityUserStoreContractFixture,
  type IdentityUserStoreContractOptions,
  runIdentityUserStoreContractTests,
} from "./identity-user-store.ts";
export {
  type IdentitySessionContractState,
  type ListableSessionServiceContractFixture,
  type ListableSessionServiceContractOptions,
  type RevocableSessionServiceContractFixture,
  type RevocableSessionServiceContractOptions,
  runListableSessionServiceContractTests,
  runRevocableSessionServiceContractTests,
} from "./identity-session.ts";
