/**
 * Token reader that validates tokens via an OAuth2 introspection endpoint.
 *
 * This is the standard way for resource servers to validate tokens when
 * they are separate from the authorization server. The reader calls the
 * authorization server's introspection endpoint (RFC 7662) to check
 * whether a token is active and retrieve its metadata.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc7662
 * @module
 */

import { ServerError, TemporarilyUnavailableError } from "../errors.ts";
import type { ClientInterface } from "../models/client.ts";
import type { AbstractScope, ScopeConstructor } from "../models/scope.ts";
import { BasicScope } from "../models/scope.ts";
import type { IntrospectionResponse, Token } from "../models/token.ts";
import type { TokenReaderInterface } from "./services/token.ts";
import { encodeBasicAuth } from "../utils/basic-auth.ts";
import {
  assertMaxBodyBytes,
  DEFAULT_MAX_RESPONSE_BYTES,
} from "../utils/_body.ts";
import { actorFromClaims } from "./_actor.ts";
import { confirmationFromClaims } from "./_confirmation.ts";
import { readResponseJson } from "./_response-json.ts";
import {
  defaultFetch,
  packageDeadlineSignal,
} from "../utils/_default-fetch.ts";

/**
 * Options for configuring the introspection token reader.
 *
 * The {@linkcode getClient} and {@linkcode getUser} mappers project the
 * introspection response into the resource server's `Client` / `User`
 * types — RFC 7662 only fixes a minimal set of fields, and most
 * authorization servers carry app-specific claims as extension fields.
 */
export interface IntrospectionTokenReaderOptions<
  Client extends ClientInterface,
  User,
  S extends AbstractScope = BasicScope,
> {
  /** URL of the authorization server's introspection endpoint. */
  introspectionEndpoint: string;
  /** Client ID used to authenticate introspection requests. */
  clientId: string;
  /** Client secret used to authenticate introspection requests. */
  clientSecret: string;
  /** Optional scope constructor for parsing scope strings. Defaults to BasicScope. */
  Scope?: ScopeConstructor<S>;
  /**
   * Projects an active introspection response into a typed `Client`.
   * Required because the client shape is app-specific: RFC 7662 only
   * guarantees `client_id` may be present, and authorization servers may
   * include extension fields.
   *
   * May be async — return a promise to enrich from a DB lookup or a
   * downstream API call (e.g. fetching a client record by `client_id`).
   */
  getClient: (data: IntrospectionResponse) => Client | Promise<Client>;
  /**
   * Projects an active introspection response into a typed `User`. Return
   * `undefined` when the token doesn't represent a user. Omit entirely if
   * your app never reads user info off the token.
   *
   * This package's authorization server sets `sub` from its `subjectOf`
   * option (the user's `id` by default — the same value its id_token and
   * UserInfo carry) and omits it for a token with no user, whatever its
   * `introspectionClaims` hook returns, so `data.sub` is present only when
   * there is a resource owner and `data.sub ? {…} : undefined` is the whole
   * discriminator. Another authorization server may set `sub` to the client
   * id for a machine token; check how yours answers.
   *
   * May be async — return a promise to enrich from a DB lookup or the
   * authorization server's OIDC UserInfo endpoint, using `data.sub` as
   * the lookup key.
   */
  getUser?: (
    data: IntrospectionResponse,
  ) => User | undefined | Promise<User | undefined>;
  /**
   * Deadline in milliseconds for an introspection request. Defaults to 5000.
   * Without it an authorization server that accepts the connection and then
   * stops answering hangs every request this resource server is serving, since
   * introspection sits on the hot path of each one. Ignored by an injected
   * {@linkcode fetch} that doesn't honour `AbortSignal`.
   */
  fetchTimeoutMs?: number;
  /**
   * Largest introspection response, in bytes, the reader accepts. Defaults to
   * 65536 (64 KiB). The read counts bytes as they arrive and cancels the
   * response at the cap, whether or not it has a `Content-Length`; a larger
   * response throws {@linkcode ServerError}.
   */
  maxResponseBytes?: number;
  /**
   * `fetch` implementation used to call the introspection endpoint. Defaults
   * to the global `fetch`. Inject it to route through a custom client (mTLS,
   * timeouts, retries) or to stub the network in tests. On Deno the default
   * stops reusing a pooled HTTP/2 connection to a host once a request to it
   * misses {@linkcode fetchTimeoutMs}; an injected `fetch` manages its own
   * connections. Pass the request's `redirect: "manual"` through: the reader
   * refuses a redirected response, but a `fetch` that follows a redirect has
   * already sent the request to its target.
   */
  fetch?: typeof fetch;
}

/**
 * Validates tokens by calling an OAuth2 introspection endpoint (RFC 7662).
 *
 * Use this with {@linkcode ResourceServer} when your resource server is
 * separate from the authorization server. The reader authenticates with
 * the introspection endpoint using client credentials (HTTP Basic Auth)
 * and projects the response into the resource server's `Client` / `User`
 * types via the {@linkcode IntrospectionTokenReaderOptions.getClient} and
 * {@linkcode IntrospectionTokenReaderOptions.getUser} mappers.
 *
 * The reader does not check `aud` or `iss`: any token the endpoint reports
 * active with a bearer `token_type` is accepted. When one authorization server
 * issues tokens for several APIs, check the audience yourself (it is on
 * {@linkcode Token.claims}) or have the endpoint scope its answers.
 *
 * @example
 * ```ts
 * import {
 *   IntrospectionTokenReader,
 *   ResourceServer,
 * } from "@udibo/oauth2/server/resource";
 *
 * interface MyClient { id: string }
 * interface MyUser { id: string; email?: string }
 *
 * const tokenReader = new IntrospectionTokenReader<MyClient, MyUser>({
 *   introspectionEndpoint: "https://auth.example.com/introspect",
 *   clientId: "my-api",
 *   clientSecret: "my-secret",
 *   getClient: (data) => ({ id: data.client_id! }),
 *   getUser: (data) =>
 *     data.sub
 *       ? { id: data.sub, email: data.email as string | undefined }
 *       : undefined,
 * });
 *
 * const resourceServer = new ResourceServer<MyClient, MyUser>({
 *   resolve: () => ({ services: { tokenService: tokenReader } }),
 * });
 * ```
 */
export class IntrospectionTokenReader<
  Client extends ClientInterface,
  User,
  S extends AbstractScope = BasicScope,
> implements TokenReaderInterface<Client, User, S> {
  private introspectionEndpoint: string;
  private clientId: string;
  private clientSecret: string;
  private Scope: ScopeConstructor<S>;
  private getClient: (data: IntrospectionResponse) => Client | Promise<Client>;
  private getUser?: (
    data: IntrospectionResponse,
  ) => User | undefined | Promise<User | undefined>;
  private fetchTimeoutMs: number;
  private maxResponseBytes: number;
  private customFetch?: typeof fetch;

  /**
   * `Scope` defaults to {@linkcode BasicScope}, `fetchTimeoutMs` to 5000,
   * `maxResponseBytes` to 65536, and `fetch` to the global `fetch` when
   * omitted from `options`.
   *
   * @throws {RangeError} If `maxResponseBytes` is not a positive integer.
   */
  constructor(options: IntrospectionTokenReaderOptions<Client, User, S>) {
    this.introspectionEndpoint = options.introspectionEndpoint;
    this.clientId = options.clientId;
    this.clientSecret = options.clientSecret;
    this.Scope =
      options.Scope ?? (BasicScope as unknown as ScopeConstructor<S>);
    this.getClient = options.getClient;
    this.getUser = options.getUser;
    this.fetchTimeoutMs = options.fetchTimeoutMs ?? 5_000;
    this.maxResponseBytes =
      options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    assertMaxBodyBytes(this.maxResponseBytes, "maxResponseBytes");
    this.customFetch = options.fetch;
  }

  /**
   * Validates an access token by calling the introspection endpoint.
   *
   * Sends a POST request with the token to the configured introspection
   * endpoint, authenticated with client credentials via HTTP Basic Auth.
   *
   * @returns The token with client/user/scope info, or `undefined` when the
   *   endpoint does not answer `active: true` (the boolean), does not identify
   *   it as a bearer access token, or sends an `exp` that is not a finite
   *   number.
   * @throws {TemporarilyUnavailableError} If the introspection endpoint is
   *   unreachable, takes longer than
   *   {@linkcode IntrospectionTokenReaderOptions.fetchTimeoutMs} to answer, or
   *   returns a 5xx — a down authorization server must be distinguishable from
   *   a genuinely invalid token (which is `undefined` → `invalid_token`), not
   *   collapsed into it.
   * @throws {ServerError} If the endpoint redirects (the request, which
   *   carries the token, is never re-sent), returns any other non-2xx status
   *   (e.g. the reader's own introspection credentials are rejected), a body
   *   that is not JSON, or one larger than
   *   {@linkcode IntrospectionTokenReaderOptions.maxResponseBytes} — a
   *   misconfiguration, not a verdict on the caller's token.
   *
   * An active response is only accepted when its `token_type` names an
   * access token: `Bearer`, or `DPoP` with a `cnf.jkt` the token is bound to
   * (RFC 9449 §6.2). A response whose `cnf` lacks a string `jkt` is refused.
   * RFC 7662 answers for refresh tokens too, and a refresh token's
   * response is otherwise indistinguishable from an access token's — without
   * this check a refresh token presented as `Authorization: Bearer …` would
   * authenticate at the resource server, bypassing rotation and reuse
   * detection. An authorization server that omits `token_type` from an active
   * response cannot be read by this reader.
   */
  async getToken(
    accessToken: string,
  ): Promise<Token<Client, User, S> | undefined> {
    const data = await this.#introspect(accessToken);
    if (data.active !== true) return undefined;
    const tokenType = data.token_type?.toLowerCase();
    if (tokenType !== "bearer" && tokenType !== "dpop") return undefined;
    if (
      data.exp !== undefined &&
      !(typeof data.exp === "number" && Number.isFinite(data.exp))
    ) {
      return undefined;
    }

    const [client, user] = await Promise.all([
      this.getClient(data),
      this.getUser?.(data),
    ]);

    const actor = actorFromClaims(data as Record<string, unknown>);
    if (actor === null) return undefined;
    const confirmation = confirmationFromClaims(
      data as Record<string, unknown>,
    );
    if (confirmation === null) return undefined;
    if (tokenType === "dpop" && !confirmation) return undefined;

    return {
      ...(actor ? { actor } : {}),
      ...(confirmation ? { confirmation } : {}),
      accessToken,
      accessTokenExpiresAt:
        data.exp !== undefined ? new Date(data.exp * 1000) : undefined,
      client,
      user,
      scope: data.scope
        ? (new this.Scope(data.scope) as S | undefined)
        : undefined,
      claims: data as Record<string, unknown>,
    };
  }

  async #introspect(accessToken: string): Promise<IntrospectionResponse> {
    const fetchImpl = this.customFetch ?? defaultFetch;
    const controller = new AbortController();
    const deadline = setTimeout(
      () =>
        controller.abort(
          new DOMException("token introspection timed out", "TimeoutError"),
        ),
      this.fetchTimeoutMs,
    );
    try {
      let response: Response;
      try {
        response = await fetchImpl(this.introspectionEndpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Authorization: encodeBasicAuth(this.clientId, this.clientSecret),
          },
          body: new URLSearchParams({ token: accessToken }),
          redirect: "manual",
          signal: packageDeadlineSignal(controller.signal),
        });
      } catch (cause) {
        throw new TemporarilyUnavailableError(
          "token introspection request failed",
          { cause },
        );
      }

      if (response.redirected) {
        await response.body?.cancel();
        throw new ServerError("token introspection was redirected");
      }
      if (!response.ok) {
        await response.body?.cancel();
        throw response.status >= 500
          ? new TemporarilyUnavailableError(
              `token introspection failed (HTTP ${response.status})`,
            )
          : new ServerError(
              `token introspection failed (HTTP ${response.status})`,
            );
      }

      return (await readResponseJson(
        response,
        this.maxResponseBytes,
        "token introspection",
      )) as IntrospectionResponse;
    } finally {
      clearTimeout(deadline);
    }
  }
}
