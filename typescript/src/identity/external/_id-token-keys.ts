/**
 * The connectors' view of the shared ID token key set: errors are
 * {@link ExternalAuthError}s and JWKS bodies are read as provider text.
 *
 * @module
 */

import type { Clock } from "../../utils/clock.ts";
import {
  idTokenKeySet,
  type IdTokenKeySet,
  SUPPORTED_ID_TOKEN_ALGORITHMS,
  unsupportedIdTokenAlgorithms,
} from "../../utils/_id-token-keys.ts";
import { PROVIDER_REQUEST_TIMEOUT_MS, readProviderText } from "./_shared.ts";
import { ExternalAuthError } from "./errors.ts";

export {
  accessTokenHash,
  DEFAULT_ID_TOKEN_ALGORITHMS,
  ID_TOKEN_JWKS_TTL_MS,
  MAX_JWKS_KEYS,
  UNKNOWN_KID_REFETCH_INTERVAL_MS,
} from "../../utils/_id-token-keys.ts";

/** What {@link providerKeySet} needs. */
export interface ProviderKeySetOptions {
  /** The provider id errors are prefixed with. */
  provider: string;
  /** The provider's name in error messages, such as `"Apple"`. */
  label: string;
  /** Resolves the JWKS URL, such as the discovered `jwks_uri`. */
  jwksUri: () => Promise<string>;
  fetch: typeof fetch;
  clock: Clock;
  /** The `alg` values accepted; any other, `none` included, is refused. */
  algorithms?: readonly string[];
  /** Whether a token must name its key with `kid`. */
  requireKid?: boolean;
}

/** Verifies compact ID tokens against one provider's JWKS. */
export type ProviderKeySet = IdTokenKeySet;

/**
 * A provider's JWKS through the shared key set, throwing
 * {@link ExternalAuthError} `provider_error` for every refusal and
 * `configuration` for an algorithm this package cannot verify.
 */
export function providerKeySet(options: ProviderKeySetOptions): ProviderKeySet {
  const { provider } = options;
  const unsupported = unsupportedIdTokenAlgorithms(options.algorithms ?? []);
  if (unsupported.length > 0) {
    throw new ExternalAuthError(
      provider,
      "configuration",
      `ID token algorithm "${unsupported[0]}" is not supported; use ` +
        `${SUPPORTED_ID_TOKEN_ALGORITHMS.join(" or ")}.`,
    );
  }
  return idTokenKeySet({
    label: options.label,
    source: { jwksUri: options.jwksUri },
    fetch: options.fetch,
    clock: options.clock,
    ...(options.algorithms === undefined
      ? {}
      : { algorithms: options.algorithms }),
    ...(options.requireKid === undefined
      ? {}
      : { requireKid: options.requireKid }),
    timeoutMs: PROVIDER_REQUEST_TIMEOUT_MS,
    readText: (res, what, maxBytes) =>
      readProviderText(res, provider, what, maxBytes),
    fail: (message, cause) =>
      new ExternalAuthError(
        provider,
        "provider_error",
        message,
        cause === undefined ? undefined : { cause },
      ),
  });
}
