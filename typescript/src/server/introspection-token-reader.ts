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

import {
  isSecretPlaceholder,
  Secret,
  type SecretInput,
} from "../models/secret.ts";
import { ServerError, TemporarilyUnavailableError } from "../errors.ts";
import type { OAuth2Types } from "../models/types.ts";
import { Scope } from "../models/scope.ts";
import type { IntrospectionResponse, Token } from "../models/token.ts";
import type { TokenReader } from "./services/token.ts";
import { encodeBasicAuth } from "../utils/basic-auth.ts";
import {
  assertMaxBodyBytes,
  DEFAULT_MAX_RESPONSE_BYTES,
} from "../utils/_body.ts";
import { actorFromClaims } from "./_actor.ts";
import { confirmationFromClaims } from "./_confirmation.ts";
import { readResponseJson } from "./_response-json.ts";
import { encodeBase64Url } from "../utils/_encoding.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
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
export interface IntrospectionTokenReaderOptions<App extends OAuth2Types> {
  /** URL of the authorization server's introspection endpoint. */
  introspectionEndpoint: string;
  /** Client ID used to authenticate introspection requests. */
  clientId: string;
  /** Client secret used to authenticate introspection requests. */
  clientSecret: SecretInput;
  /**
   * Projects an active introspection response into a typed `Client`.
   * Required because the client shape is app-specific: RFC 7662 only
   * guarantees `client_id` may be present, and authorization servers may
   * include extension fields.
   *
   * May be async — return a promise to enrich from a DB lookup or a
   * downstream API call (e.g. fetching a client record by `client_id`).
   */
  getClient: (
    data: IntrospectionResponse,
  ) => App["client"] | Promise<App["client"]>;
  /**
   * Projects an active introspection response into a typed `User`. Return
   * `undefined` when the token doesn't represent a user. Omit entirely if
   * your app never reads user info off the token.
   *
   * This package's authorization server sets `sub` from the user's `id` (the
   * same value its id_token and UserInfo carry) and omits it for a token with
   * no user, whatever its `introspectionClaims` hook returns, so `data.sub` is present only when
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
  ) => App["user"] | undefined | Promise<App["user"] | undefined>;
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
  /**
   * How long, in milliseconds, to reuse an active introspection answer for the
   * same token instead of calling the endpoint again. Defaults to 0, which
   * introspects every request. At most 300000 (five minutes).
   *
   * A reused answer is checked again on every request (`token_type`, `cnf`,
   * `act` and `exp`) and passed to {@linkcode getClient} and
   * {@linkcode getUser} afresh, and an entry never outlives the token's `exp`.
   * Only answers with `active: true` are kept, keyed by a SHA-256 digest of
   * the token, never the token itself. The window ends when either the
   * monotonic clock or the wall clock says it has passed, so neither a
   * wall-clock step nor a suspended host stretches it. The
   * trade-off: for up to this long, a token the authorization server revoked,
   * or whose user lost a permission, role, organization or second factor,
   * still authenticates here. Keep it short where that matters.
   */
  cacheTtlMs?: number;
  /**
   * Most active answers the cache holds; the oldest is dropped first. Defaults
   * to 10000. Ignored while {@linkcode cacheTtlMs} is 0. Each entry keeps the
   * answer as JSON text of at most {@linkcode maxResponseBytes}, which takes
   * up to twice that in memory for text outside Latin-1, so the cache holds at
   * most about `cacheMaxEntries` times that; lower one of them for APIs whose
   * answers are large.
   */
  cacheMaxEntries?: number;
  /**
   * Wall-clock time source for the cache's window and the token's `exp`.
   * Defaults to {@linkcode systemClock}. The window also ends by the monotonic
   * `performance.now()`, which this does not replace.
   */
  clock?: Clock;
}

const MAX_CACHE_TTL_MS = 300_000;

interface CachedAnswer {
  json: string;
  storedMono: number;
  storedWall: number;
  expiresAt: number;
}

async function tokenDigest(token: string): Promise<string> {
  const digest = await crypto.subtle.digest(
    "SHA-256",
    new TextEncoder().encode(token),
  );
  return encodeBase64Url(new Uint8Array(digest));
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
 * const tokenReader = new IntrospectionTokenReader<{ client: MyClient; user: MyUser }>({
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
 * const resourceServer = new ResourceServer<{ client: MyClient; user: MyUser }>({
 *   services: { tokenService: tokenReader },
 * });
 * ```
 */
export class IntrospectionTokenReader<
  App extends OAuth2Types,
> implements TokenReader<App> {
  private introspectionEndpoint: string;
  private clientId: string;
  private clientSecret: Secret;
  private getClient: (
    data: IntrospectionResponse,
  ) => App["client"] | Promise<App["client"]>;
  private getUser?: (
    data: IntrospectionResponse,
  ) => App["user"] | undefined | Promise<App["user"] | undefined>;
  private fetchTimeoutMs: number;
  private maxResponseBytes: number;
  private customFetch?: typeof fetch;
  private cacheTtlMs: number;
  private cacheMaxEntries: number;
  readonly #clock: Clock;
  #cache = new Map<string, CachedAnswer>();

  /**
   * `Scope` defaults to {@linkcode Scope}, `fetchTimeoutMs` to 5000,
   * `maxResponseBytes` to 65536, `fetch` to the global `fetch`,
   * `cacheTtlMs` to 0, `cacheMaxEntries` to 10000 and `clock` to
   * {@linkcode systemClock} when omitted from `options`.
   *
   * @throws {RangeError} If `maxResponseBytes` is not a positive integer,
   *   `cacheTtlMs` is not an integer from 0 to 300000, or `cacheMaxEntries`
   *   is not a positive integer.
   */
  constructor(options: IntrospectionTokenReaderOptions<App>) {
    this.introspectionEndpoint = options.introspectionEndpoint;
    this.clientId = options.clientId;
    this.clientSecret = Secret.from(options.clientSecret);
    this.getClient = options.getClient;
    this.getUser = options.getUser;
    this.fetchTimeoutMs = options.fetchTimeoutMs ?? 5_000;
    this.maxResponseBytes =
      options.maxResponseBytes ?? DEFAULT_MAX_RESPONSE_BYTES;
    assertMaxBodyBytes(this.maxResponseBytes, "maxResponseBytes");
    this.customFetch = options.fetch;
    this.#clock = options.clock ?? systemClock;
    this.cacheTtlMs = options.cacheTtlMs ?? 0;
    if (
      !Number.isSafeInteger(this.cacheTtlMs) ||
      this.cacheTtlMs < 0 ||
      this.cacheTtlMs > MAX_CACHE_TTL_MS
    ) {
      throw new RangeError(
        `cacheTtlMs must be an integer from 0 to ${MAX_CACHE_TTL_MS}`,
      );
    }
    this.cacheMaxEntries = options.cacheMaxEntries ?? 10_000;
    if (
      !Number.isSafeInteger(this.cacheMaxEntries) ||
      this.cacheMaxEntries < 1
    ) {
      throw new RangeError("cacheMaxEntries must be a positive integer");
    }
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
  async getToken(accessToken: string): Promise<Token<App> | undefined> {
    if (isSecretPlaceholder(accessToken)) return undefined;
    const data =
      this.cacheTtlMs > 0
        ? await this.#introspectCached(accessToken)
        : await this.#introspect(accessToken);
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
      accessToken: new Secret(accessToken),
      accessTokenExpiresAt:
        data.exp !== undefined ? new Date(data.exp * 1000) : undefined,
      client,
      user,
      scope: data.scope
        ? (new Scope(data.scope) as Scope | undefined)
        : undefined,
      claims: data as Record<string, unknown>,
    };
  }

  async #introspectCached(accessToken: string): Promise<IntrospectionResponse> {
    const key = await tokenDigest(accessToken);
    const startedMono = performance.now();
    const startedWall = this.#clock.now();
    const cached = this.#cache.get(key);
    if (
      cached &&
      startedMono - cached.storedMono < this.cacheTtlMs &&
      startedWall - cached.storedWall < this.cacheTtlMs &&
      cached.expiresAt > startedWall
    ) {
      return JSON.parse(cached.json) as IntrospectionResponse;
    }
    if (cached) this.#cache.delete(key);
    const data = await this.#introspect(accessToken);
    if (data.active === true) {
      const expiresAt =
        typeof data.exp === "number" && Number.isFinite(data.exp)
          ? data.exp * 1000
          : Infinity;
      const json = JSON.stringify(data);
      if (
        expiresAt > this.#clock.now() &&
        json.length <= this.maxResponseBytes
      ) {
        this.#cache.delete(key);
        this.#cache.set(key, {
          json,
          storedMono: startedMono,
          storedWall: startedWall,
          expiresAt,
        });
        for (const oldest of this.#cache.keys()) {
          if (this.#cache.size <= this.cacheMaxEntries) break;
          this.#cache.delete(oldest);
        }
      }
    }
    return data;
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
            Authorization: encodeBasicAuth(
              this.clientId,
              this.clientSecret.expose(),
            ),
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
