/**
 * Client authentication shared by the authorization server's endpoints and by
 * the grants, so every endpoint answers an unauthenticated or wrongly
 * authenticated request the same way (RFC 6749 Section 2.3).
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-2.3
 * @module
 */

import { isSecretPlaceholder, Secret } from "../models/secret.ts";
import type { ClientCredentials, Client } from "../models/client.ts";
import type { OAuth2Types } from "../models/types.ts";
import {
  InvalidClientError,
  InvalidRequestError,
  ServerError,
} from "../errors.ts";
import { parseBasicAuth } from "../utils/basic-auth.ts";
import { fixedAnswer } from "./_fixed-answer.ts";
import type { ClientService } from "./services/client.ts";

const BASIC_SCHEME = /(?:^|,)[ \t]*basic(?:[ \t]|$)/i;

/**
 * How a token request's client authenticated, as an RFC 7591 §2
 * `token_endpoint_auth_method` value. `none` means the client did not
 * authenticate: a public client, a client that sent an empty secret, or a
 * code-grant client looked up by its `code_verifier`. Any other value means
 * it did; a custom grant names the method it ran, such as `private_key_jwt`.
 */
export type ClientAuthenticationMethod =
  | "client_secret_basic"
  | "client_secret_post"
  | "none"
  | (string & {});

/**
 * The credentials a request presents, with the method that presented them.
 */
export interface PresentedClientCredentials extends ClientCredentials {
  /** The method the credentials arrived by. */
  method: ClientAuthenticationMethod;
}

/**
 * A client and the authentication check actually run for it. Grants read
 * `method` instead of parsing the request again: the code grant's replay
 * revocation and the refresh grant's DPoP binding depend on it.
 *
 * @example
 * ```ts
 * import type { AuthenticatedClient } from "@udibo/oauth2/server/authorization";
 *
 * const authenticated: AuthenticatedClient<{ id: string }> = {
 *   client: { id: "client-1" },
 *   method: "client_secret_basic",
 * };
 * ```
 */
export interface AuthenticatedClient<C extends Client> {
  /** The authenticated client. */
  readonly client: C;
  /** The check that authenticated it. */
  readonly method: ClientAuthenticationMethod;
}

/**
 * Reads the credentials a request presents by the one client-authentication
 * method it uses: HTTP Basic (RFC 6749 Section 2.3.1), or
 * `client_id`/`client_secret` in `body`, the form body the endpoint already
 * parsed. A `client_id` alone identifies a public client. An `Authorization`
 * header with a scheme other than Basic is not client authentication and is
 * ignored.
 *
 * @throws {InvalidRequestError} If the request uses more than one method —
 *   Basic plus a body `client_secret` or a `client_assertion`, or a body
 *   `client_secret` plus a `client_assertion` — or sends Basic credentials
 *   with a body `client_id` naming a different client.
 * @throws {InvalidClientError} If the request presents no usable credentials,
 *   or its Basic header is malformed.
 */
export function extractClientCredentials(
  request: Request,
  body: FormData,
): PresentedClientCredentials {
  const authorization = request.headers.get("authorization");
  const usesBasic = !!authorization && BASIC_SCHEME.test(authorization);
  const clientId = body.get("client_id");
  const clientSecret = body.get("client_secret");
  const methods = [
    usesBasic,
    clientSecret !== null,
    body.has("client_assertion") || body.has("client_assertion_type"),
  ].filter(Boolean).length;
  if (methods > 1) {
    throw new InvalidRequestError("multiple client authentication methods");
  }

  if (usesBasic) {
    const basicAuth = parseBasicAuth(authorization);
    if (clientId !== null && clientId !== basicAuth.name) {
      throw new InvalidRequestError(
        "client_id does not match the Basic credentials",
      );
    }
    return {
      clientId: basicAuth.name,
      clientSecret: presentedClientSecret(basicAuth.pass),
      method: basicAuth.pass ? "client_secret_basic" : "none",
    };
  }

  if (typeof clientId === "string") {
    if (typeof clientSecret === "string") {
      return {
        clientId,
        clientSecret: presentedClientSecret(clientSecret),
        method: clientSecret ? "client_secret_post" : "none",
      };
    }
    return { clientId, method: "none" };
  }

  if (authorization) {
    throw new InvalidClientError("unsupported authorization header");
  }
  throw new InvalidClientError("client authentication required");
}

/**
 * Looks up the client the credentials authenticate. Pair it with
 * {@linkcode extractClientCredentials} unless the caller applies its own
 * credential rules (as the authorization-code grant does for PKCE).
 *
 * @throws {InvalidClientError} If no client matches the credentials, or
 *   the client service refuses with an OAuth2 error below 500: the answer is
 *   always `invalid_client`, so it never reveals whether the client exists.
 * @throws {ServerError} If the client service fails any other way, or
 *   returns a client whose id is not a string, since grants compare client
 *   ids with `===`.
 */
export async function authenticateClientCredentials<App extends OAuth2Types>(
  credentials: PresentedClientCredentials,
  clientService: ClientService<App>,
): Promise<AuthenticatedClient<App["client"]>> {
  const found = await fixedAnswer(() =>
    clientService.getAuthenticated(
      credentials.clientId,
      credentials.clientSecret?.expose(),
    ),
  );
  const client = found?.value;
  if (!client) throw new InvalidClientError("client authentication failed");
  if (typeof client.id !== "string") {
    throw new ServerError(
      "the client service returned a client whose id is not a string",
    );
  }
  return { client, method: credentials.method };
}

/**
 * Authenticates the client presenting `request` against `clientService`,
 * from the credentials it presents by one method: HTTP Basic, or the
 * `client_id`/`client_secret` of `body`, the form body the endpoint already
 * parsed. The server's endpoints and the grants share it, so a request that
 * fails here fails identically everywhere.
 *
 * @throws {InvalidRequestError} If the request uses more than one client
 *   authentication method.
 * @throws {InvalidClientError} If the request presents no usable credentials
 *   or authentication fails.
 */
export async function authenticateRequestClient<App extends OAuth2Types>(
  request: Request,
  body: FormData,
  clientService: ClientService<App>,
): Promise<AuthenticatedClient<App["client"]>> {
  return await authenticateClientCredentials(
    extractClientCredentials(request, body),
    clientService,
  );
}

function presentedClientSecret(value: string): Secret {
  if (isSecretPlaceholder(value)) {
    throw new InvalidClientError("client authentication failed");
  }
  return new Secret(value);
}
