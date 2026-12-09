/**
 * Clock tolerance, in seconds, for an ID token's `exp`, `iat` and `nbf`
 * (`id_token_clock_tolerance` in `spec/defaults.yaml`).
 */
export const ID_TOKEN_CLOCK_TOLERANCE_SECONDS = 120;

/**
 * The `DirectClient`s that can verify ID tokens, so the BFFs can refuse a
 * client that cannot. Never exported from the package.
 */
export const CLIENTS_WITH_ID_TOKEN_KEYS: WeakSet<object> = new WeakSet();

/**
 * An option key, never exported from the package, that the external sign-in
 * connectors set on the `DirectClient` they exchange codes with: they verify
 * the ID token themselves with the same rules plus their own `azp` policy
 * and nonce, against one key set, so the client skips its own check.
 */
export const ID_TOKEN_VERIFIED_BY_CALLER: unique symbol = Symbol(
  "udibo.oauth2.idTokenVerifiedByCaller",
);
