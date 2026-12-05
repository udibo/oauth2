/**
 * A resource-server token reader that accepts both JWT and opaque access
 * tokens, so an API keeps working while its clients switch between them.
 *
 * @module
 */

import type { ClientInterface } from "../models/client.ts";
import type { ScopeInterface, BasicScope } from "../models/scope.ts";
import type { Token } from "../models/token.ts";
import { base64urlDecode } from "../utils/crypto.ts";
import { normalizeType } from "./jwks-token-reader.ts";
import type { TokenReaderInterface } from "./services/token.ts";

/** Options for {@link CombinedTokenReader}. */
export interface CombinedTokenReaderOptions<
  Client extends ClientInterface,
  User,
  S extends ScopeInterface = BasicScope,
> {
  /**
   * Validates JWT access tokens locally, normally a `JwksTokenReader`. Its
   * answer is final: a JWT it refuses is never sent to introspection.
   */
  jwt: TokenReaderInterface<Client, User, S>;
  /**
   * Resolves every other token, normally an `IntrospectionTokenReader`.
   */
  introspection: TokenReaderInterface<Client, User, S>;
  /**
   * JOSE `typ` header values that route a token to {@link jwt}, compared
   * case-insensitively with an optional `application/` prefix. Defaults to
   * `["at+jwt"]` (RFC 9068 §2.1). Add the type your issuer puts on its JWT
   * access tokens if it is another one: a JWT whose `typ` is not listed, or
   * that has none, is checked by introspection alone, without the JWT
   * reader's issuer and audience checks.
   *
   * @throws {TypeError} When empty.
   */
  jwtTypes?: string[];
}

/**
 * Reads access tokens of either format: a compact JWS whose `typ` header is
 * an access token type (`at+jwt` by default) goes to the JWT reader, and
 * anything else goes to introspection. Each reader keeps its own checks, so a
 * JWT is still held to the JWT reader's issuer, audience, expiry, `typ` and
 * algorithm rules.
 *
 * Use it for an API whose authorization server may switch a client between
 * JWT and opaque access tokens, or change the algorithm it signs with: tokens
 * of both formats keep working during the switch, with no change to the API.
 * Leave the JWT reader's `algorithms` at its default to accept any algorithm
 * the issuer publishes a key for, or list the algorithms the API accepts and
 * add a new one before the issuer starts signing with it.
 *
 * @example
 * ```ts
 * import {
 *   CombinedTokenReader,
 *   IntrospectionTokenReader,
 *   JwksTokenReader,
 *   ResourceServer,
 * } from "@udibo/oauth2/server/resource";
 *
 * interface MyClient { id: string }
 * interface MyUser { id: string }
 *
 * const tokenReader = new CombinedTokenReader<MyClient, MyUser>({
 *   jwt: new JwksTokenReader({
 *     issuer: "https://auth.example.com",
 *     audience: "https://api.example.com",
 *     getClient: (claims) => ({ id: String(claims.client_id) }),
 *     getUser: (claims) => (claims.sub ? { id: claims.sub } : undefined),
 *   }),
 *   introspection: new IntrospectionTokenReader({
 *     introspectionEndpoint: "https://auth.example.com/introspect",
 *     clientId: "my-api",
 *     clientSecret: "my-secret",
 *     getClient: (data) => ({ id: data.client_id! }),
 *     getUser: (data) => (data.sub ? { id: data.sub } : undefined),
 *   }),
 * });
 *
 * const resourceServer = new ResourceServer<MyClient, MyUser>({
 *   resolve: () => ({ services: { tokenService: tokenReader } }),
 * });
 * ```
 */
export class CombinedTokenReader<
  Client extends ClientInterface,
  User,
  S extends ScopeInterface = BasicScope,
> implements TokenReaderInterface<Client, User, S> {
  readonly #jwt: TokenReaderInterface<Client, User, S>;
  readonly #introspection: TokenReaderInterface<Client, User, S>;
  readonly #jwtTypes: ReadonlySet<string>;

  /**
   * `jwtTypes` defaults to `["at+jwt"]`.
   *
   * @throws {TypeError} When `jwtTypes` is empty.
   */
  constructor(options: CombinedTokenReaderOptions<Client, User, S>) {
    const jwtTypes = options.jwtTypes ?? ["at+jwt"];
    if (jwtTypes.length === 0) {
      throw new TypeError(
        "CombinedTokenReader jwtTypes must name at least one JWT access token type",
      );
    }
    this.#jwt = options.jwt;
    this.#introspection = options.introspection;
    this.#jwtTypes = new Set(jwtTypes.map(normalizeType));
  }

  /**
   * Resolves an access token with the reader its format calls for.
   *
   * @returns What that reader returns: the token, or `undefined` when it
   *   refuses it.
   * @throws Whatever that reader throws, such as a
   *   `TemporarilyUnavailableError` when the issuer cannot be reached.
   */
  async getToken(
    accessToken: string,
  ): Promise<Token<Client, User, S> | undefined> {
    const reader = this.#isJwtAccessToken(accessToken)
      ? this.#jwt
      : this.#introspection;
    return await reader.getToken(accessToken);
  }

  #isJwtAccessToken(accessToken: string): boolean {
    const parts = accessToken.split(".");
    if (parts.length !== 3) return false;
    const typ = headerTypeOf(parts[0]);
    return typ !== undefined && this.#jwtTypes.has(normalizeType(typ));
  }
}

const decoder = new TextDecoder();

function headerTypeOf(encodedHeader: string): string | undefined {
  try {
    const header: unknown = JSON.parse(
      decoder.decode(base64urlDecode(encodedHeader)),
    );
    if (typeof header !== "object" || header === null) return undefined;
    const typ = (header as { typ?: unknown }).typ;
    return typeof typ === "string" ? typ : undefined;
  } catch {
    return undefined;
  }
}
