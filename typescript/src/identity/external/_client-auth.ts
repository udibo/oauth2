/**
 * How a connector authenticates its client at a provider's token and
 * revocation endpoints. Not part of the public API.
 *
 * @module
 */

import type { Secret } from "../../models/secret.ts";
import { encodeBasicAuth, tryParseBasicAuth } from "../../utils/basic-auth.ts";
import { ExternalAuthError } from "./errors.ts";

/** Where the client secret travels. */
export type ClientAuthMethod = "client_secret_basic" | "client_secret_post";

/** Client authentication for one request: body parameters, a header, or both. */
export interface ClientAuthentication {
  clientParams: Record<string, string>;
  authorization?: string;
}

/**
 * Refuses a method the connector cannot send, for a caller without types.
 *
 * @throws {ExternalAuthError} `configuration` for any other value, or when a
 *   method is named without a client secret.
 */
export function assertClientAuthMethod(
  provider: string,
  method: ClientAuthMethod | undefined,
  hasSecret: boolean,
): void {
  if (method === undefined) return;
  if (method !== "client_secret_basic" && method !== "client_secret_post") {
    throw new ExternalAuthError(
      provider,
      "configuration",
      `tokenEndpointAuthMethod must be "client_secret_basic" or ` +
        `"client_secret_post".`,
    );
  }
  if (!hasSecret) {
    throw new ExternalAuthError(
      provider,
      "configuration",
      `tokenEndpointAuthMethod needs a clientSecret: a public client sends ` +
        `only its client id.`,
    );
  }
}

/** The client authentication `method` sends; without a secret, only the client id. */
export function clientAuthentication(
  method: ClientAuthMethod,
  clientId: string,
  clientSecret: Secret | undefined,
): ClientAuthentication {
  if (clientSecret === undefined) {
    return { clientParams: { client_id: clientId } };
  }
  return method === "client_secret_basic"
    ? {
        clientParams: {},
        authorization: encodeBasicAuth(clientId, clientSecret.expose()),
      }
    : {
        clientParams: {
          client_id: clientId,
          client_secret: clientSecret.expose(),
        },
      };
}

/** The credentials an `Authorization` header carries, to keep out of error messages. */
export function headerCredentials(
  authorization: string | undefined,
): (string | undefined)[] {
  return [
    authorization?.replace(/^Basic /, ""),
    tryParseBasicAuth(authorization ?? null)?.pass,
  ];
}
