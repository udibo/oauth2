/**
 * Resource Server implementation for protecting resources with OAuth2 tokens.
 *
 * Implements bearer token validation per RFC 6750.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6750
 * @module
 */

import { rethrowCancellation } from "./_cancellation.ts";
import { isPast } from "../utils/_expiry.ts";
import type { OAuth2Types } from "../models/types.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
import type { Client } from "../models/client.ts";
import type { ActorClaim, Token } from "../models/token.ts";
import { Scope } from "../models/scope.ts";
import {
  AccessDeniedError,
  InsufficientPermissionsError,
  InsufficientScopeError,
  InvalidDpopProofError,
  InvalidTokenError,
  isLocalOAuth2Error,
  type OAuth2Error,
  ServerError,
  toOAuth2Error,
  UseDpopNonceError,
} from "../errors.ts";
import {
  DPOP_SIGNING_ALGORITHMS,
  type DpopOptions,
  verifyDpopProof,
} from "./dpop.ts";
import {
  assertRequireConditions,
  type Authorization,
  authorizationFromClaims,
  type OrganizationRequirement,
  type RequireConditions,
} from "../models/authorization.ts";
import type { TokenReader } from "./services/token.ts";
import { oauth2ErrorResponse } from "./_error-response.ts";
import { assertClockSkewSeconds } from "./_clock-skew.ts";
import {
  assertRealm,
  quoteRealm,
  toChallengeDescription,
  toChallengeScope,
} from "./_challenge.ts";
import {
  assertMaxBodyBytes,
  DEFAULT_MAX_TOKEN_BODY_BYTES,
  peekBoundedBody,
} from "../utils/_body.ts";

/** Bearer token regex pattern. */
export const BEARER_TOKEN: RegExp =
  /^ *(?:[Bb][Ee][Aa][Rr][Ee][Rr]) +([\w-.~+/]+=*) *$/;

/** DPoP-bound access token regex pattern (RFC 9449 §7.1). */
export const DPOP_TOKEN: RegExp = /^ *(?:[Dd][Pp][Oo][Pp]) +([\w-.~+/]+=*) *$/;

const FAILURE_LABELS = {
  organization: "requires organization",
  role: "requires role",
  orgRole: "requires organization role",
  permission: "requires permission",
} as const;

const CHALLENGE_ERROR_CODES = new Set([
  "invalid_request",
  "invalid_token",
  "insufficient_scope",
]);

const DPOP_CHALLENGE_ERROR_CODES = new Set([
  ...CHALLENGE_ERROR_CODES,
  "invalid_dpop_proof",
  "use_dpop_nonce",
]);

/** Services required by the resource server. */
export interface ResourceServerServices<App extends OAuth2Types> {
  /** Reads and validates access tokens for this request. */
  tokenService: TokenReader<App>;
}

/** Per-request context resolved by a {@link ResourceServer}. */
export interface ResourceServerContext<App extends OAuth2Types> {
  /** The services to use for this request. */
  services: ResourceServerServices<App>;
  /**
   * This resource's public origin, such as `https://api.example.com`, from
   * trusted configuration. With {@linkcode ResourceServerOptions.dpop}, a
   * proof's `htu` must name this origin plus the request's path; the
   * request's own `Host` is never trusted for it.
   */
  origin?: string;
}

/** Options for configuring the resource server. */
export interface ResourceServerOptions<App extends OAuth2Types> {
  /**
   * The services the server uses for every request. Give either `services`
   * (with `origin` when DPoP is on) or `resolve`, never both.
   *
   * @example
   * ```ts
   * import type { Client, TokenReader, User } from "@udibo/oauth2/server";
   * import { ResourceServer } from "@udibo/oauth2/server/resource";
   *
   * declare const tokenService: TokenReader<{ client: Client; user: User }>;
   * const server = new ResourceServer({ services: { tokenService } });
   * ```
   */
  services?: ResourceServerServices<App>;
  /**
   * This resource's public origin, such as `https://api.example.com`, used
   * with `services`; see {@linkcode ResourceServerContext.origin}. With
   * `resolve`, return it from `resolve` instead.
   */
  origin?: string;
  /**
   * Resolves the configuration per request, the {@link
   * ResourceServerServices} and `origin` for this request, in place of
   * `services`. Give either `services` or `resolve`, never both.
   *
   * `request.url` is whatever the host or adapter built. Its authority comes
   * from the `Host` header, or from the request target itself when a client
   * sends an absolute-form one, and either is chosen by the caller. Before
   * keying a choice of services or an origin on it, check it against
   * trusted configuration such as an allowlist of hosts, and never echo it
   * into a URL unchecked. Its scheme is whatever the
   * adapter or proxy configuration says (the socket's, a trusted
   * `X-Forwarded-Proto`, or the one an absolute-form target names), so take
   * the public origin, scheme included, from trusted configuration. The Hono
   * and Express adapters refuse a request whose URL names another host than
   * its `Host` header, and one whose absolute-form target arrives with no
   * `Host` header; they compare the host and port, never the scheme.
   */
  resolve?: (
    request: Request,
  ) => ResourceServerContext<App> | Promise<ResourceServerContext<App>>;
  /**
   * Decides whether a granted scope satisfies a required one, for an API
   * whose scopes form a hierarchy (`repo` implying `repo:read`). Called only
   * when the requirement is not empty and the grant is not empty: an empty
   * requirement is always met and an empty or absent grant never meets one,
   * whatever this returns. Defaults to set containment
   * ({@linkcode Scope.isSupersetOf}).
   *
   * @example
   * ```ts
   * import type { TokenReader } from "@udibo/oauth2/server";
   * import { ResourceServer } from "@udibo/oauth2/server/resource";
   *
   * declare const tokenService: TokenReader<{ client: { id: string }; user: { id: string } }>;
   * const server = new ResourceServer({
   *   services: { tokenService },
   *   scopeSatisfies: (granted, required) =>
   *     [...required].every(
   *       (token) => granted.has(token) || granted.has(token.split(":")[0]!),
   *     ),
   * });
   * ```
   */
  scopeSatisfies?: (granted: Scope, required: Scope) => boolean;
  /**
   * Protection space named in `WWW-Authenticate` challenges. Defaults to
   * `"Service"`. Must be printable ASCII (U+0020 to U+007E); a product name
   * with other characters needs an ASCII form here.
   *
   * @throws {TypeError} From the constructor when it contains any other
   *   character.
   */
  realm?: string;
  /**
   * Leeway in seconds applied to the access token's expiry, to absorb clock
   * drift between whoever issued the token and this server. Defaults to `0`:
   * a token whose expiry has passed is refused immediately. Must be finite and
   * non-negative, with a finite millisecond conversion; fractional seconds
   * are supported.
   *
   * This is the one expiry check every token reader's result passes through,
   * which is why the leeway belongs here rather than in a reader:
   * {@linkcode IntrospectionTokenReader} reports the authorization server's
   * `exp` verbatim and has no notion of skew at all, and
   * {@linkcode JwksTokenReaderOptions.clockSkewSeconds} governs only that
   * reader's own claim checks. Set this whenever you need drift tolerance, no
   * matter which reader is in play.
   */
  clockSkewSeconds?: number;
  /**
   * Time source for expiry and DPoP proof-age checks. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
  /**
   * The most bytes {@linkcode ResourceServer.getAccessToken} reads from a
   * form-encoded `POST` body while looking for an RFC 6750 §2.2
   * `access_token`, which it does only when no bearer `Authorization` header
   * is sent. That read happens before the caller is authenticated, so the cap
   * bounds what an anonymous request can make the server buffer, including
   * through `protect()` middleware mounted ahead of a route's own body limit.
   * Bytes are counted as they arrive, so a chunked body or an understated
   * `Content-Length` cannot get past it.
   *
   * A larger body is not searched: the request is treated as carrying no
   * token (`authenticate` throws {@linkcode AccessDeniedError}, a `401`), and
   * the body is left for the route. A client that sends a bigger form body
   * should send its token in the `Authorization` header instead, as RFC 6750
   * §2.1 recommends.
   *
   * @default 16384
   * @throws {RangeError} From the constructor when it is not a positive
   *   integer.
   */
  maxTokenBodyBytes?: number;
  /**
   * Format for protected-resource refusals: the responses from `protect()`,
   * {@linkcode ResourceServer.handleAuthError} and
   * {@linkcode ResourceServer.createErrorResponse}, including an
   * authorization server's own protected resources such as UserInfo.
   * - `"oauth2"` (default): `{ error, error_description?, error_uri? }` as
   *   `application/json`.
   * - `"problem-details"`: RFC 9457 Problem Details as
   *   `application/problem+json`: `status`, `title`, `detail` (the message),
   *   `type` when set, the OAuth2 `error` code and any other extension members
   *   such as `requiredScope`. `error_description` and `error_uri` appear only
   *   when the error sets them as extensions.
   *
   * Either way, a 401 or 403 from `protect()` or `handleAuthError` carries the
   * `error` code and `error_description` in its `WWW-Authenticate` challenge.
   *
   * An authorization server's OAuth endpoints (token, revocation,
   * introspection, device authorization, authorize, end-session, metadata and
   * JWKS) ignore it and always answer in the RFC 6749 §5.2 format.
   */
  errorFormat?: "oauth2" | "problem-details";
  /**
   * Accepts DPoP-bound access tokens (RFC 9449) under the `DPoP`
   * authorization scheme, each with a proof whose `ath` hashes the token and
   * whose key matches the token's `confirmation`. A bound token presented as
   * `Bearer` is refused, and so is an unbound token presented as `DPoP`.
   * The proof's `htu` must name the context's
   * {@linkcode ResourceServerContext.origin} plus the request path, unless
   * {@linkcode ResourceServerOptions.dpopUrl} names another URI.
   * Challenges name both schemes. Without this option the `DPoP` scheme is
   * not read, and a bound token presented as `Bearer` is still refused
   * unless {@linkcode ResourceServerOptions.acceptBoundTokensAsBearer} is
   * set.
   */
  dpop?: DpopOptions;
  /**
   * Accepts a DPoP-bound access token (one whose token carries a
   * `confirmation`, the `cnf.jkt` claim) presented under the `Bearer` scheme
   * when {@linkcode ResourceServerOptions.dpop} is not set. Off by default: a
   * bound token is meant to be used only with a proof of its key (RFC 9449
   * §7.1), so a stolen one must not work as a plain bearer token. Turn it on
   * only for an API that cannot check proofs yet and accepts that risk.
   * Ignored when `dpop` is set, which always refuses a bound token presented
   * as `Bearer`.
   */
  acceptBoundTokensAsBearer?: boolean;
  /**
   * The public URI a DPoP proof's `htu` must name for a request, or
   * `undefined` to skip the check. Defaults to the context's
   * {@linkcode ResourceServerContext.origin} plus the request path.
   */
  dpopUrl?: (
    request: Request,
    context: ResourceServerContext<App>,
  ) => string | undefined;
  /**
   * If true, handlers rethrow errors (as {@link OAuth2Error}) instead of
   * catching them and returning a response. Framework adapters that want to
   * build responses themselves should enable this. Default: false.
   */
  throwOnError?: boolean;
}

/** Authentication context returned by the resource server. */
export interface AuthenticatedContext<App extends OAuth2Types> {
  /** The validated access token backing this request. */
  token: Token<App>;
  /** The client the token was issued to. */
  client: App["client"];
  /** The resource owner, absent for client-credentials tokens. */
  user?: App["user"];
  /** The scope granted to the token, if any. */
  scope?: Scope | null;
  /**
   * The token's claims as one checkable object — scope, roles, permissions,
   * and the active organization. Built from {@linkcode Token.claims}; a token
   * with no claims yields an authorization that answers scope checks only.
   */
  authorization: Authorization;
  /**
   * The party acting for {@linkcode user} (RFC 8693 `act`), when the token was
   * issued by token exchange; most recent actor outermost. Absent for a
   * token the user's own client holds.
   */
  actor?: ActorClaim;
}

/** The implementation behind {@linkcode ResourceServer}. */
class ResourceServerClass<App extends OAuth2Types> {
  /** Body format of protected-resource refusals: OAuth2 or RFC 9457 problem details. See {@linkcode ResourceServerOptions.errorFormat}. */
  errorFormat: "oauth2" | "problem-details";
  /** When true, handler boundaries rethrow {@linkcode OAuth2Error} instead of returning a response. */
  throwOnError: boolean;
  #resolveContext: (
    request: Request,
  ) => ResourceServerContext<App> | Promise<ResourceServerContext<App>>;

  readonly #clock: Clock;
  readonly #scopeSatisfies?: (granted: Scope, required: Scope) => boolean;
  #clockSkewSeconds = 0;
  #maxTokenBodyBytes: number;
  #dpop?: DpopOptions;
  #acceptBoundTokensAsBearer: boolean;
  #dpopUrl: (
    request: Request,
    context: ResourceServerContext<App>,
  ) => string | undefined;
  #realm = "Service";

  /** Protection space named in `WWW-Authenticate` challenges. */
  get realm(): string {
    return this.#realm;
  }

  /**
   * Sets the protection space, preserving the previous value if validation
   * fails.
   *
   * @throws {TypeError} If the value contains a character outside printable
   *   ASCII (U+0020 to U+007E).
   */
  set realm(value: string) {
    assertRealm(value);
    this.#realm = value;
  }

  /**
   * Leeway in seconds applied to the access token's expiry. Defaults to `0`.
   * May be reassigned to any non-negative finite number with a finite
   * millisecond conversion, including fractional seconds.
   */
  get clockSkewSeconds(): number {
    return this.#clockSkewSeconds;
  }

  /**
   * Sets the expiry leeway, preserving the previous value if validation fails.
   *
   * @throws {RangeError} If the value is negative, non-finite, or overflows
   *   when converted to milliseconds.
   */
  set clockSkewSeconds(value: number) {
    assertClockSkewSeconds(value);
    this.#clockSkewSeconds = value;
  }

  /**
   * Creates a resource server from the given {@linkcode ResourceServerOptions}.
   *
   * @throws {RangeError} If `clockSkewSeconds` is negative, non-finite, or
   *   overflows when converted to milliseconds, or if `maxTokenBodyBytes` is
   *   not a positive integer.
   * @throws {TypeError} If `realm` contains a character outside printable
   *   ASCII.
   */
  constructor(options: ResourceServerOptions<App>) {
    if (
      options.scopeSatisfies !== undefined &&
      typeof options.scopeSatisfies !== "function"
    ) {
      throw new TypeError("scopeSatisfies must be a function");
    }
    this.#scopeSatisfies = options.scopeSatisfies;
    this.realm = options.realm ?? "Service";
    this.clockSkewSeconds = options.clockSkewSeconds ?? 0;
    this.#maxTokenBodyBytes =
      options.maxTokenBodyBytes ?? DEFAULT_MAX_TOKEN_BODY_BYTES;
    assertMaxBodyBytes(this.#maxTokenBodyBytes, "maxTokenBodyBytes");
    this.errorFormat = options.errorFormat ?? "oauth2";
    this.throwOnError = options.throwOnError ?? false;
    this.#resolveContext = resolverOf(options);
    this.#dpop = options.dpop;
    this.#acceptBoundTokensAsBearer =
      options.acceptBoundTokensAsBearer === true;
    this.#dpopUrl = options.dpopUrl ?? requestDpopUrl;
    this.#clock = options.clock ?? systemClock;
  }

  /**
   * Builds a WWW-Authenticate header value per RFC 6750 Section 3.
   *
   * The header includes:
   * - realm: The protection space
   * - error: The error code (for 401/403 responses)
   * - error_description: Human-readable error description
   * - scope: Required scope (for insufficient_scope errors)
   *
   * RFC 6750 Section 3.1 registers exactly three challenge codes —
   * `invalid_request`, `invalid_token`, `insufficient_scope` — so an error
   * carrying anything else (including the `access_denied` this server raises
   * when a request presents no credentials at all, which the same section says
   * MUST NOT be given a code) produces a bare `realm` challenge. Pick the error
   * class accordingly: a client reads a coded challenge and acts on it, and
   * {@linkcode InsufficientScopeError} is the one that tells it "your token is
   * fine, it just lacks scope" rather than sending it off to refresh.
   *
   * The result is always printable ASCII, so it never makes `Headers` throw.
   * `error_description` is the same text the oauth2 response body uses (the
   * `error_description` extension, else the error's exposed message, so an
   * unexposed message stays out of both), narrowed to the RFC 6750 character
   * set: control characters are dropped, `"` becomes `'`, and any other
   * character outside the set becomes `?`. `scope` is omitted entirely when
   * any of its tokens falls outside the RFC 6750 set.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc6750#section-3
   */
  buildWwwAuthenticate(error?: OAuth2Error, requiredScope?: string): string {
    const parts: string[] = [`realm=${quoteRealm(this.realm)}`];

    const code = error?.extensions.error;
    if (error && code && CHALLENGE_ERROR_CODES.has(code)) {
      parts.push(`error="${code}"`);
      const description = toChallengeDescription(
        error.extensions.error_description ?? error.detail,
      );
      if (description) {
        parts.push(`error_description="${description}"`);
      }
    }

    const scope =
      requiredScope ||
      (error instanceof InsufficientScopeError
        ? (error.extensions as { requiredScope?: string }).requiredScope
        : undefined);
    const challengeScope = scope ? toChallengeScope(scope) : undefined;
    if (challengeScope) {
      parts.push(`scope="${challengeScope}"`);
    }

    const bearer = `Bearer ${parts.join(", ")}`;
    if (!this.#dpop) return bearer;
    return `${bearer}, ${this.#dpopChallenge(error, challengeScope)}`;
  }

  #dpopChallenge(error?: OAuth2Error, challengeScope?: string): string {
    const parts = [
      `realm=${quoteRealm(this.realm)}`,
      `algs="${DPOP_SIGNING_ALGORITHMS.join(" ")}"`,
    ];
    const code = error?.extensions.error;
    if (error && code && DPOP_CHALLENGE_ERROR_CODES.has(code)) {
      parts.push(`error="${code}"`);
      const description = toChallengeDescription(
        error.extensions.error_description ?? error.detail,
      );
      if (description) parts.push(`error_description="${description}"`);
    }
    if (challengeScope) parts.push(`scope="${challengeScope}"`);
    return `DPoP ${parts.join(", ")}`;
  }

  /**
   * Creates an error response for an OAuth2 error.
   *
   * The response body is formatted according to {@link errorFormat}:
   * - `"oauth2"`: `{ error, error_description?, error_uri? }` as JSON.
   * - `"problem-details"`: RFC 9457 Problem Details with OAuth2 extensions.
   *
   * Does **not** set any response headers beyond `Content-Type`. Any extra
   * response headers (`WWW-Authenticate`, `Cache-Control`, `Pragma`) must be
   * set on the error via its `headers` property before calling this method.
   * Only the headers `spec/errors.yaml` allows on the error's code are sent:
   * those three, plus `DPoP-Nonce` on `use_dpop_nonce` and `Retry-After` on
   * `temporarily_unavailable`. Any other header, such as `Set-Cookie`, is
   * removed from the error.
   */
  createErrorResponse(error: unknown): Response {
    const oauth2Error = toOAuth2Error(error);
    if (this.errorFormat !== "problem-details") {
      return oauth2ErrorResponse(oauth2Error);
    }
    return oauth2Error.getResponse();
  }

  /**
   * Normalizes an error at a handler boundary and either rethrows it (when
   * {@link throwOnError} is true) or converts it to a response.
   *
   * The optional `prepare` callback lets a handler annotate the error —
   * usually by setting headers like `Cache-Control` or `WWW-Authenticate`
   * that belong on both the thrown error and the response — before the
   * throw/respond decision is made.
   */
  handleError(
    error: unknown,
    prepare?: (error: OAuth2Error) => void,
  ): Response {
    rethrowCancellation(error);
    const oauth2Error = toOAuth2Error(error);
    prepare?.(oauth2Error);
    if (this.throwOnError) throw oauth2Error;
    return this.createErrorResponse(oauth2Error);
  }

  /**
   * {@link handleError} variant that automatically attaches a
   * `WWW-Authenticate` header (per RFC 6750 Section 3) when the error's
   * status is 401 or 403. Use this at bearer-token boundaries to avoid the
   * boilerplate of building the header for each error response.
   *
   * @example
   * ```ts
   * import { Hono } from "hono";
   * import type { Client } from "@udibo/oauth2/server";
   * import { ResourceServer } from "@udibo/oauth2/server/resource";
   *
   * interface User { id: string }
   *
   * declare const app: Hono;
   * declare const server: ResourceServer<{ client: Client; user: User }>;
   *
   * app.get("/api/me", async (c) => {
   *   try {
   *     const ctx = await server.authenticate(c.req.raw);
   *     return c.json(ctx.user ?? null);
   *   } catch (error) {
   *     return server.handleAuthError(error);
   *   }
   * });
   * ```
   */
  handleAuthError(error: unknown): Response {
    return this.handleError(error, (e) => {
      if (e.status === 401 || e.status === 403) {
        e.headers.set("WWW-Authenticate", this.buildWwwAuthenticate(e));
      }
    });
  }

  /**
   * Extracts an access token from a request.
   * Looks in the Authorization header (Bearer token) first, then in the body
   * of a form-encoded `POST` (RFC 6750 §2.2), read from a clone so the
   * original body stays readable. A body over
   * {@linkcode ResourceServerOptions.maxTokenBodyBytes} is not searched, and
   * no more of it is read than the cap.
   */
  async getAccessToken(request: Request): Promise<string | null> {
    return (await this.#presentedToken(request))?.accessToken ?? null;
  }

  async #presentedToken(
    request: Request,
  ): Promise<{ accessToken: string; scheme: "Bearer" | "DPoP" } | undefined> {
    const authorization = request.headers.get("authorization");
    if (authorization) {
      const bearer = BEARER_TOKEN.exec(authorization);
      if (bearer) return { accessToken: bearer[1], scheme: "Bearer" };
      const dpop = this.#dpop ? DPOP_TOKEN.exec(authorization) : null;
      if (dpop) return { accessToken: dpop[1], scheme: "DPoP" };
    }
    const accessToken = await this.#formAccessToken(request);
    return accessToken === null ? undefined : { accessToken, scheme: "Bearer" };
  }

  async #formAccessToken(request: Request): Promise<string | null> {
    const contentType = request.headers.get("content-type");
    if (
      request.method === "POST" &&
      contentType?.includes("application/x-www-form-urlencoded")
    ) {
      try {
        const bytes = await peekBoundedBody(request, this.#maxTokenBodyBytes);
        if (!bytes) return null;
        const body = await new Response(bytes, {
          headers: { "content-type": contentType },
        }).formData();
        const accessToken = body.get("access_token");
        if (typeof accessToken === "string") return accessToken;
      } catch {
        return null;
      }
    }

    return null;
  }

  /**
   * Retrieves and validates a token by access token string.
   *
   * The token's expiry is compared against now with {@linkcode
   * clockSkewSeconds} of leeway, so the same tolerance applies whichever
   * token reader produced the token. A token without `accessTokenExpiresAt`
   * is never refused as expired here. Revocation is the reader's to report,
   * by resolving no token.
   *
   * @throws {InvalidTokenError} If the reader resolves no token, or the token
   *   has expired beyond the configured leeway
   * @see https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
   */
  async getToken(
    accessToken: string,
    services: ResourceServerServices<App>,
  ): Promise<Token<App>> {
    const { tokenService } = services;
    const token = await tokenService.getToken(accessToken);

    if (!token) {
      throw new InvalidTokenError("invalid access token");
    }

    if (token.accessTokenExpiresAt) {
      if (
        isPast(
          token.accessTokenExpiresAt,
          this.#clock.now(),
          this.clockSkewSeconds,
        )
      ) {
        throw new InvalidTokenError("access token has expired");
      }
    }

    return token;
  }

  /**
   * Authenticates a request and verifies the token has the required scope.
   *
   * @param request The incoming request
   * @param requiredScope Optional scope required to access the resource
   * @returns The authenticated context with token, client, user, and scope
   * @throws {AccessDeniedError} If no token is provided
   * @throws {InvalidTokenError} If the token is invalid or expired
   * @throws {InsufficientScopeError} If the token lacks required scope (HTTP 403)
   * @see https://datatracker.ietf.org/doc/html/rfc6750#section-3.1
   */
  async authenticate(
    request: Request,
    requiredScope?: Scope,
  ): Promise<AuthenticatedContext<App>> {
    const presented = await this.#presentedToken(request);

    if (!presented) {
      throw new AccessDeniedError("authentication required");
    }

    const context = await this.#resolveContext(request);
    const token = await this.getToken(presented.accessToken, context.services);
    await this.#assertSender(request, presented, token, context);

    if (requiredScope) {
      this.assertScope(token.scope, requiredScope);
    }

    return {
      token,
      client: token.client,
      user: token.user,
      scope: token.scope,
      authorization: authorizationFromClaims(token.claims, token.scope),
      ...(token.actor ? { actor: token.actor } : {}),
    };
  }

  async #assertSender(
    request: Request,
    presented: { accessToken: string; scheme: "Bearer" | "DPoP" },
    token: Token<App>,
    context: ResourceServerContext<App>,
  ): Promise<void> {
    const dpop = this.#dpop;
    if (presented.scheme === "Bearer") {
      if (
        token.confirmation &&
        (dpop !== undefined || !this.#acceptBoundTokensAsBearer)
      ) {
        throw new InvalidTokenError("DPoP-bound token presented as bearer");
      }
      return;
    }
    if (!dpop) return;
    if (!token.confirmation) {
      throw new InvalidTokenError("token is not DPoP-bound");
    }
    const url = this.#dpopUrl(request, context);
    if (!url) throw new ServerError("DPoP needs the resource's origin");
    const nonceRequired = dpop.nonce
      ? ((await dpop.nonce.required?.()) ?? true)
      : false;
    const proof = await verifyDpopProof(
      request.headers,
      {
        method: request.method,
        url,
        accessToken: presented.accessToken,
        nonceRequired,
      },
      { clock: this.#clock, ...dpop },
    ).catch((error: unknown) => {
      throw asUnauthorized(error);
    });
    if (!proof)
      throw new InvalidDpopProofError("DPoP proof required", { status: 401 });
    if (proof.jkt !== token.confirmation.jkt) {
      throw new InvalidDpopProofError(
        "DPoP proof key does not match the token",
        { status: 401 },
      );
    }
  }

  /**
   * Throws unless the authenticated context satisfies every condition —
   * the assertion behind the adapters' `require()` middleware, public so a
   * handler authenticating manually can reuse the same checks.
   *
   * Scope conditions go through {@linkcode assertScope}, so their failure is
   * the same RFC 6750 `insufficient_scope` challenge `requireScope` sends.
   * Every other condition is answered by the context's
   * {@linkcode AuthenticatedContext.authorization}; the first unmet one
   * throws a plain 403 naming the failed check.
   *
   * @throws {InsufficientScopeError} If the token lacks a required scope (403,
   *   `insufficient_scope` challenge).
   * @throws {InsufficientPermissionsError} If a permission, role, or
   *   organization condition fails (403, no challenge code).
   */
  assertAuthorized(
    context: AuthenticatedContext<App>,
    conditions: RequireConditions,
  ): void {
    assertRequireConditions(conditions);
    if (conditions.scope !== undefined) {
      this.assertScope(context.scope, conditions.scope);
    }
    const failure = context.authorization.unmet(conditions);
    if (failure) {
      const required =
        failure.kind === "organization"
          ? describeOrganization(failure.required)
          : failure.required;
      throw new InsufficientPermissionsError(
        `${FAILURE_LABELS[failure.kind]}: ${required}`,
      );
    }
  }

  /**
   * Whether `granted` satisfies `required`, the decision behind
   * {@linkcode assertScope}:
   *
   * - An empty `required` asks for nothing and is always satisfied.
   * - Otherwise an absent or empty `granted` never satisfies it, whatever
   *   {@linkcode ResourceServerOptions.scopeSatisfies} says, so a token that
   *   grants nothing is never admitted by a careless predicate.
   * - Otherwise `scopeSatisfies` decides, or set containment when none is
   *   set.
   *
   * @example
   * ```ts
   * import { Scope } from "@udibo/oauth2/server";
   * import { ResourceServer } from "@udibo/oauth2/server/resource";
   *
   * declare const server: ResourceServer<{ client: { id: string }; user: { id: string } }>;
   * server.scopeSatisfies(new Scope("read write"), new Scope("read")); // true
   * server.scopeSatisfies(undefined, new Scope()); // true
   * ```
   */
  scopeSatisfies(granted: Scope | null | undefined, required: Scope): boolean {
    if (!(required instanceof Scope)) {
      throw new TypeError("required scope must be a Scope");
    }
    if (required.isEmpty) return true;
    if (granted === null || granted === undefined) return false;
    if (!(granted instanceof Scope)) {
      throw new TypeError("granted scope must be a Scope");
    }
    if (granted.isEmpty) return false;
    return this.#scopeSatisfies
      ? this.#scopeSatisfies(granted, required) === true
      : granted.isSupersetOf(required);
  }

  /**
   * Whether the authenticated token's scope satisfies `required`, with this
   * server's {@linkcode ResourceServerOptions.scopeSatisfies}. Use it in a
   * handler instead of {@linkcode Authorization.hasScope}, which is literal
   * containment, when the server has a predicate.
   *
   * @example
   * ```ts
   * import { Scope } from "@udibo/oauth2/server";
   * import {
   *   type AuthenticatedContext,
   *   ResourceServer,
   * } from "@udibo/oauth2/server/resource";
   *
   * declare const server: ResourceServer<{ client: { id: string }; user: { id: string } }>;
   * declare const authenticated: AuthenticatedContext<
   *   { client: { id: string }; user: { id: string } }
   * >;
   * if (server.hasScope(authenticated, new Scope("repo:read"))) {
   *   // read the repository
   * }
   * ```
   */
  hasScope(authenticated: AuthenticatedContext<App>, required: Scope): boolean {
    return this.scopeSatisfies(authenticated.scope, required);
  }

  /**
   * Throws {@link InsufficientScopeError} unless `granted` satisfies
   * `requiredScope` ({@linkcode scopeSatisfies}). Shared by
   * {@link authenticate}, {@link assertAuthorized} and the adapters'
   * scope-only guards (`requireScope`) so the comparison and the RFC 6750
   * error stay identical.
   *
   * @throws {InsufficientScopeError} If `granted` does not satisfy
   *   `requiredScope` (403).
   */
  assertScope(granted: Scope | null | undefined, requiredScope: Scope): void {
    if (!this.scopeSatisfies(granted, requiredScope)) {
      throw new InsufficientScopeError("insufficient scope", {
        extensions: { requiredScope: requiredScope.toString() },
      });
    }
  }
}
/**
 * The constructor of {@linkcode ResourceServer}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface ResourceServerConstructor {
  /**
   * Builds a {@linkcode ResourceServer} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <App extends OAuth2Types = never>(
    options: ResourceServerOptions<App>,
  ): ResourceServer<App>;
  /**
   * Builds a {@linkcode ResourceServer}, inferring the client and user types from the
   * services in `options`.
   */
  new <C extends Client, U>(
    options: ResourceServerOptions<{ client: C; user: U }>,
  ): ResourceServer<{ client: C; user: U }>;
  /** The prototype every {@linkcode ResourceServer} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: ResourceServer<any>;
}

/**
 * Validates OAuth2 bearer access tokens (RFC 6750) so API endpoints can require
 * authentication. Framework-agnostic: it works on web `Request`/`Response`, so
 * an adapter (Hono, etc.) wires {@linkcode authenticate} into its middleware.
 *
 * Its services come from the `services` option in
 * {@linkcode ResourceServerOptions}, or per request from `resolve`.
 *
 * {@linkcode authenticate} throws {@linkcode HttpError} subclasses on failure
 * ({@linkcode AccessDeniedError} when no token is sent,
 * {@linkcode InvalidTokenError} for an invalid/expired token, and
 * {@linkcode InsufficientScopeError} when scope is lacking); use
 * {@linkcode handleAuthError} to turn them into RFC 6750 responses.
 *
 * @template App The application's client and user types, `{ client; user }`.
 *
 * @example
 * ```ts
 * import { Hono } from "hono";
 * import type { Client, TokenReader } from "@udibo/oauth2/server";
 * import { ResourceServer } from "@udibo/oauth2/server/resource";
 *
 * interface User { id: string }
 *
 * declare const app: Hono;
 * declare const tokenService: TokenReader<{ client: Client; user: User }>;
 *
 * const server = new ResourceServer({
 *   services: { tokenService },
 * });
 *
 * app.get("/api/me", async (c) => {
 *   try {
 *     const { user } = await server.authenticate(
 *       c.req.raw,
 *       new Scope("identity:read"),
 *     );
 *     return c.json(user ?? null);
 *   } catch (error) {
 *     return server.handleAuthError(error);
 *   }
 * });
 * ```
 */
export const ResourceServer: ResourceServerConstructor = ResourceServerClass;
/** A {@linkcode ResourceServer} instance, typed for the application's `{ client; user }` types. */
export type ResourceServer<App extends OAuth2Types> = ResourceServerClass<App>;

function describeOrganization(requirement: OrganizationRequirement): string {
  if (requirement?.kind === "any") return "an active organization";
  const organization =
    requirement?.kind === "is" ? requirement.organization : undefined;
  switch (organization?.kind) {
    case "id":
      return String(organization.id);
    case "slug":
      return `slug ${String(organization.slug)}`;
    default:
      return "a named organization";
  }
}

export {
  CombinedTokenReader,
  type CombinedTokenReaderOptions,
} from "./combined-token-reader.ts";
export { IntrospectionTokenReader } from "./introspection-token-reader.ts";
export type { IntrospectionTokenReaderOptions } from "./introspection-token-reader.ts";
export { JwksTokenReader } from "./jwks-token-reader.ts";
export type {
  JwksTokenReaderOptions,
  JwtAccessTokenClaims,
} from "./jwks-token-reader.ts";

function resolverOf<App extends OAuth2Types>(
  options: ResourceServerOptions<App>,
): (
  request: Request,
) => ResourceServerContext<App> | Promise<ResourceServerContext<App>> {
  const { resolve, services, origin } = options;
  if (resolve !== undefined && services !== undefined) {
    throw new TypeError("give either services or resolve, not both");
  }
  if (resolve !== undefined) {
    if (typeof resolve !== "function") {
      throw new TypeError("resolve must be a function");
    }
    if (origin !== undefined) {
      throw new TypeError("with resolve, return origin from resolve");
    }
    return resolve;
  }
  if (typeof services !== "object" || services === null) {
    throw new TypeError("give services or resolve");
  }
  const context: ResourceServerContext<App> = Object.freeze({
    services,
    ...(origin === undefined ? {} : { origin }),
  });
  return () => context;
}

function asUnauthorized(error: unknown): unknown {
  if (!isLocalOAuth2Error(error) || error.status !== 400) return error;
  const Refusal =
    error.extensions.error === "use_dpop_nonce"
      ? UseDpopNonceError
      : InvalidDpopProofError;
  return new Refusal(error.message, { status: 401, headers: error.headers });
}

function requestDpopUrl(
  request: Request,
  context: ResourceServerContext<{ client: Client; user: unknown }>,
): string | undefined {
  if (!context.origin) return undefined;
  return `${context.origin}${new URL(request.url).pathname}`;
}
