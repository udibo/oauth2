/**
 * Backend-for-Frontend (BFF) adapter for Hono.
 *
 * Wraps a {@link DirectClient} configured with a client secret
 * and exposes the session endpoints a browser SPA talks to:
 *
 * - `GET|POST /auth/login` — redirects the browser to the authorize endpoint,
 *   persisting a per-request state/verifier record and binding its `state` to
 *   this browser with a short-lived cookie.
 * - `GET  /auth/callback` — requires the browser to present that binding
 *   cookie, exchanges the code, opens a session (or, in
 *   `sessionMode: "shared"`, attaches the tokens to the app's existing
 *   session), and redirects to the app's `return_to` path.
 * - `GET|POST /auth/logout` — destroys the session and (best-effort) revokes
 *   the refresh token upstream. Registered for both methods because the
 *   shipped React client navigates the browser here (a GET).
 * - `GET  /auth/session` — returns `{ isAuthenticated, user }` from the
 *   session, plus `sessionExpiresIn` and `logoutUrl` when signed in.
 *   **Never** exposes tokens to the browser.
 * - `POST /auth/backchannel` — OIDC Back-Channel Logout receiver, mounted only
 *   when `backchannelLogout` is configured. A server-to-server call from the OP
 *   that ends the matching server-side session(s).
 *
 * A companion {@link HonoBff.attachToken} middleware reads the session
 * cookie, looks up / refreshes the access token, and sets
 * `Authorization: Bearer <token>` on the inbound request so a co-located
 * resource-server adapter can validate it normally — all in-process, no
 * outbound HTTP.
 *
 * The credentialed surface is **CSRF-protected by default**: a request that
 * carries the session cookie must also carry a custom `x-csrf` header (the
 * shipped `BffClient` and React adapter send it automatically), and the
 * `GET /auth/logout` navigation — which cannot carry one, and is what the
 * shipped client uses — is guarded by a same-origin check that fails closed.
 * `POST /auth/logout` is the stronger path to adopt. See
 * {@link HonoBffCsrfOptions}; pass `csrf: { enabled: false }` to disable.
 *
 * Sign-in itself is bound to the browser that started it, and that binding is
 * **not** configurable: `/auth/login` records the `state` it minted in a
 * short-lived `HttpOnly` `SameSite=Lax` cookie, and `/auth/callback` refuses
 * any authorization response whose `state` that cookie does not vouch for. A
 * pending authorization is therefore never completable from a browser other
 * than the one that began it, whatever
 * {@link HonoBffOptions.authRequestStorage} it is kept in — without it an
 * attacker could start a sign-in and hand the victim the callback URL to log
 * the victim into the attacker's account.
 *
 * @module
 */

import type { OAuth2Types } from "../../../models/types.ts";
import { Hono } from "hono";
import type { Context, Handler, MiddlewareHandler } from "hono";
import { setCookie } from "hono/cookie";
import { deleteCookie, readCookie } from "./_cookie.ts";
import type { User } from "../../../models/user.ts";
import { Scope } from "../../../models/scope.ts";
import type { HonoAuthorizationServer } from "../authorization-server.ts";
import type { HonoResourceServer } from "../resource-server.ts";
import {
  assertHonoRequestAuthority,
  honoHostEndsInDot,
  OAUTH2_CONTEXT_KEY,
  respondInContext,
} from "../_common.ts";
import type { SessionState } from "../../../client/mod.ts";
import type { Clock } from "../../../utils/clock.ts";
import type { SessionStore } from "./session-store.ts";
import type { AuthRequestStorageFactory } from "./auth-request-store.ts";
import type { HonoBffProxyOptions } from "./proxy.ts";
import {
  BffCore,
  type BffOptions,
  SessionCookieTooLargeError,
} from "../../_shared/bff/bff.ts";
export {
  type BffCookieOptions as HonoBffCookieOptions,
  type BffPaths as HonoBffPaths,
  type BffCsrfOptions as HonoBffCsrfOptions,
  type BffBackchannelOptions as HonoBffBackchannelOptions,
  type BffCallbackError,
  type BackchannelLogoutSubject,
  SessionCookieTooLargeError,
} from "../../_shared/bff/bff.ts";
/**
 * A resource server the BFF can compose with `attachToken()` to expose a
 * single `bff.protect()` middleware.
 *
 * Accepted in two shapes so both deployment topologies stay symmetric:
 *
 * - **Own-issuer**: pass a {@link HonoAuthorizationServer}.
 *   `protect()` validates against the same in-process token service the
 *   issuer uses — no introspection round-trip.
 * - **Third-party-issuer**: pass a {@link HonoResourceServer} configured
 *   with `IntrospectionTokenReader` (RFC 7662 against the upstream) or
 *   `JwksTokenReader` (signed JWT access tokens, verified locally).
 */
export type HonoBffResourceServer<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types<User> = any,
> = HonoResourceServer<App> | HonoAuthorizationServer<App>;
/** Options accepted by the {@link HonoBff} constructor. */
export interface HonoBffOptions extends BffOptions<Context> {
  /** Storage for pending sign-ins, bound to the current Hono context. */
  authRequestStorage: AuthRequestStorageFactory;
  /**
   * Optional resource server. When provided, {@link HonoBff.protect}
   * becomes available — a single middleware that composes
   * {@link HonoBff.attachToken} with `resourceServer.protect(scope)`.
   *
   * Pass a {@link HonoAuthorizationServer} for own-issuer co-located
   * deployments (validation happens against the in-process token service)
   * or a {@link HonoResourceServer} for third-party-issuer deployments
   * (validation goes through its token reader, such as
   * `IntrospectionTokenReader` or `JwksTokenReader`).
   */
  resourceServer?: HonoBffResourceServer;
}
/**
 * Backend-for-Frontend adapter for Hono. Construct once per app, mount
 * `routes()` under `/auth`, and use `attachToken()` as middleware on
 * protected API routes. Apps that own their login surface (a custom sign-in
 * form, create-account, forgot-password) call `loginContinuation()` to hand
 * back to the OAuth2 flow after authenticating a user.
 */
export class HonoBff {
  readonly #options: HonoBffOptions;
  readonly #core: BffCore<Context>;
  /**
   * Defaults are applied for session mode (`"own"`), cookie name, and CSRF.
   * The session store and auth-request storage have no default.
   *
   * @throws {TypeError} When {@linkcode HonoBffOptions.sessionStore} or
   * {@linkcode HonoBffOptions.authRequestStorage} is missing, when
   * `authRequestStorage` has no `forRequest` method, when the client was
   * built with the `dpop` option, or when `csrf` or `rotatedCookieGrace` is
   * given and is not an options object.
   * @throws {Error} When {@linkcode HonoBffOptions.backchannelLogout} is
   * configured against a store that cannot enumerate sessions (e.g.
   * {@linkcode EncryptedCookieSessionStore}), when an explicit
   * {@linkcode HonoBffCookieOptions.name} carries a `__Host-`/`__Secure-`
   * prefix the other cookie options contradict, when
   * {@linkcode HonoBffCookieOptions.sameSite} is `"None"` without
   * {@linkcode HonoBffCookieOptions.secure}, when any
   * {@linkcode HonoBffPaths} entry falls outside a non-empty
   * {@linkcode HonoBffPaths.basePath}, when the session cookie would die
   * before the session behind it (see
   * {@linkcode HonoBffOptions.sessionMaxAgeMs}), when `sessionMaxAgeMs` or a
   * numeric `cookie.maxAge` is not positive or exceeds 400 days, when
   * {@linkcode HonoBffBackchannelOptions.maxBodyBytes} is not a positive
   * integer (a `RangeError`), when
   * {@linkcode HonoBffOptions.maxReturnToLength} is neither a positive
   * integer nor `Infinity` (a `RangeError`), or when
   * {@linkcode HonoBffOptions.extraParams} or
   * {@linkcode HonoBffOptions.forwardedParams} names a reserved authorize
   * parameter, gives one a name that is empty or not equal to its trimmed
   * form (`" state"` and `"organization "` are refused rather than trimmed),
   * names the same parameter in both, pins `scope` in
   * {@linkcode HonoBffOptions.extraParams} while
   * {@linkcode HonoBffOptions.scope} is also set, or pins a `max_age` that is
   * not a non-negative integer.
   */
  constructor(options: HonoBffOptions) {
    this.#options = options;
    this.#core = new BffCore<Context>(
      options,
      { readCookie, setCookie, deleteCookie },
      "HonoBff",
      honoHostEndsInDot,
    );
  }
  /**
   * Cookie name used for the session cookie. Read-only; configured via
   * {@link HonoBffOptions.cookie}.
   */
  get cookieName(): string {
    return this.#core.cookieName;
  }

  /**
   * Name of the cookie `/auth/login` binds the pending sign-in's `state` to
   * and `/auth/callback` requires. Read-only; derived from
   * {@link HonoBffOptions.cookie}'s `secure` / `path` / `domain` (it carries
   * the `__Host-` prefix whenever they allow it). A test that drives the
   * login flow by hand must carry this cookie from the login response into
   * the callback request, exactly as a browser would.
   */
  get loginStateCookieName(): string {
    return this.#core.loginStateCookieName;
  }

  /**
   * The CSRF header name required on credentialed requests, or `undefined`
   * when CSRF is disabled. Useful in tests that seed a session and then call a
   * protected route — they must send `{ [bff.csrfHeaderName!]: "1" }` alongside
   * the cookie. The shipped `BffClient` / React adapter send it
   * automatically in real apps.
   */
  get csrfHeaderName(): string | undefined {
    return this.#core.csrfHeaderName;
  }

  /**
   * The underlying session store. Exposed primarily for testing helpers
   * (e.g. seeding a session directly without driving the login flow);
   * production code should not reach in here.
   */
  get sessionStore(): SessionStore {
    return this.#core.sessionStore;
  }

  /** The time source this BFF reads, from {@linkcode HonoBffOptions.clock}. */
  get clock(): Clock {
    return this.#core.clock;
  }

  /**
   * Returns a Hono app with all session endpoints mounted, each registered
   * relative to {@link HonoBffPaths.basePath} (default `/auth`). Mount it under
   * that same base — `app.route("/auth", bff.routes())` — so the served URLs
   * are the configured {@link HonoBffPaths}. To mount at the app root instead,
   * set `paths.basePath` to `""`.
   */
  routes(): Hono {
    const app = new Hono();
    const p = this.#core.pathsRelative();
    app.get(p.login, this.loginHandler());
    app.post(p.login, this.loginHandler());
    app.get(p.callback, this.callbackHandler());
    app.get(p.logout, this.logoutHandler());
    app.post(p.logout, this.logoutHandler());
    app.get(p.session, this.sessionHandler());
    if (this.#options.backchannelLogout) {
      app.post(p.backchannel, this.backchannelHandler());
    }
    return app;
  }

  /**
   * Builds the URL that (re)starts sign-in toward `returnTo`, for an app that
   * owns its login surface (a custom sign-in form, create-account,
   * forgot-password) and needs to hand back to the OAuth2/BFF flow after it
   * authenticates the user.
   *
   * - When `returnTo` is an **in-flight authorize URL** — its path matches the
   *   client's authorization endpoint, i.e. the user was bounced to your login
   *   surface mid-authorize with the PKCE `state` already minted — it is
   *   returned unchanged so the flow **resumes** without a redundant
   *   `/auth/login` hop.
   * - Otherwise it returns `${login}?return_to=<returnTo>` so the BFF **starts**
   *   a fresh login (mints `state` at the login endpoint, attaches tokens to the
   *   session at the callback).
   *
   * `returnTo` is open-redirect-guarded (`safeReturnTo`), so the result is
   * always a safe same-origin path. This is the mechanism of the own-auth + BFF
   * topology; the credential form, validation, and copy stay in your app. It
   * replaces hand-rolled helpers that hardcode the authorize + login paths —
   * the BFF already knows both from its client config and `paths`.
   *
   * ```ts
   * // after your sign-in / create-account action authenticates the user:
   * return c.redirect(bff.loginContinuation(returnTo));
   * ```
   *
   * Note: the in-flight-authorize check needs the client's authorization
   * endpoint to be known synchronously (an explicit `endpoints.authorization`,
   * or after `client.discover()` has run). For an issuer-only client that has
   * not discovered yet, every `returnTo` is treated as "start a fresh login".
   */
  loginContinuation(returnTo: string | null | undefined): string {
    return this.#core.loginContinuation(returnTo);
  }
  /**
   * Login handler — builds the authorize URL, binds the `state` it minted to
   * this browser with the login-state cookie, and redirects the browser.
   *
   * The authorize request carries every {@link HonoBffOptions.extraParams}
   * entry, plus each {@link HonoBffOptions.forwardedParams} name this
   * request's query string supplies a value for. Nothing else off this
   * request's query string reaches the authorize URL: `scope` falls back to
   * {@link HonoBffOptions.scope} and `prompt` is sent only when one of those
   * two options supplies it.
   *
   * An error the authorization server caused (discovery failing, for one)
   * is thrown as a `ServerError` carrying it as `cause`, so the browser sees
   * none of the upstream's status or text.
   */
  loginHandler(): Handler {
    return this.#core.loginHandler();
  }
  /**
   * Callback handler — checks the response's `iss` (RFC 9207), requires the
   * login-state cookie to vouch for the returned `state`, then exchanges the
   * code and opens a session.
   */
  callbackHandler(): Handler {
    return this.#core.callbackHandler();
  }
  /**
   * Logout handler — revokes the refresh token and clears the session cookie.
   * A `GET` answers `302 Found`; any other method answers `303 See Other`, so
   * the browser follows with a `GET`.
   */
  logoutHandler(): Handler {
    return this.#core.logoutHandler();
  }
  /**
   * Session probe — returns `{ isAuthenticated, user }`, plus
   * `sessionExpiresIn` (seconds until the access token expires, or `null`) and
   * `logoutUrl` when signed in. Never returns tokens.
   */
  sessionHandler(): Handler {
    return this.#core.sessionHandler();
  }
  /**
   * Who is signed in on this request, for a server that renders pages: the
   * answer `GET /auth/session` gives the browser, read without a round trip to
   * it. Seed the React provider's `initialState` with it so a signed-in page
   * renders signed in on the first paint.
   *
   * A session counts exactly when the probe would count it. In `sessionMode:
   * "own"`, a session older than `sessionMaxAgeMs` is destroyed and its cookie
   * cleared on this response, just as the probe does. Shared mode leaves
   * lifetime enforcement to the application and its session store.
   * It never returns a token, and it does
   * not refresh one: `sessionExpiresIn` is `0` once the access token has
   * expired, and the next `attachToken` or `protect` refreshes it when the
   * session holds a refresh token.
   *
   * It skips the CSRF header check, because the answer goes to your server,
   * not to a page that could read it cross-site. Call it only on the server.
   * It sets no caching policy. A response built from its answer is one
   * person's, so send it with a private or `no-store` `Cache-Control`.
   *
   * @param c The request's Hono context. The session cookie is read from it.
   * @returns The same fields as `BffClient.getSession()`. Signed out,
   * `user`, `sessionExpiresIn` and `logoutUrl` are all `null`.
   *
   * @example Seed the React provider from a server-rendered page
   * ```ts
   * import { Hono } from "hono";
   * import type { SessionState } from "@udibo/oauth2/client";
   * import type { HonoBff } from "@udibo/oauth2/hono/bff";
   *
   * declare const bff: HonoBff;
   * declare function renderPage(initialState: SessionState): string;
   *
   * const app = new Hono();
   * app.route("/auth", bff.routes());
   * app.get("/", async (c) => {
   *   c.header("Cache-Control", "private, no-store");
   *   return c.html(renderPage(await bff.readSession(c)));
   * });
   * ```
   */
  async readSession(c: Context): Promise<SessionState> {
    return this.#core.readSession(c);
  }
  /**
   * OIDC Back-Channel Logout receiver. A server-to-server `POST` from the OP
   * carrying a signed `logout_token`; the configured verifier validates it (and
   * returns the subject / OP session id), then the matching server-side
   * session(s) are destroyed. Responds `200` on success and `400` on a
   * missing/invalid token or a body over
   * {@linkcode HonoBffBackchannelOptions.maxBodyBytes}, with
   * `Cache-Control: no-store`, per the spec.
   */
  backchannelHandler(): Handler {
    return this.#core.backchannelHandler();
  }
  /**
   * Middleware that reads the session cookie, refreshes the access token
   * if it's near expiry, and sets `Authorization: Bearer <token>` on the
   * inbound request so downstream middleware can read it from the
   * standard header.
   *
   * Prefer {@link protect} for the common case — it authenticates against
   * the configured `resourceServer` directly without mutating the
   * request, so middleware ordering doesn't matter. Reach for
   * `attachToken` only when composing with downstream middleware that
   * expects a bearer token in the `Authorization` header (e.g. a custom
   * resource-server-like guard, or an in-process proxy).
   *
   * **Ordering caveat**: mount `attachToken` *before* any middleware
   * that reads the request body (CSRF parsers, validators, etc.).
   * `attachToken` replaces `c.req.raw` with a clone that carries the
   * Authorization header, which transfers the body stream from the
   * original Request to the clone. Downstream middleware that reads
   * through `c.req` is fine; middleware that captured a pre-clone
   * reference to `c.req.raw` will see a "used" body on it.
   *
   * A request that already carries `Authorization: Bearer …` is passed on
   * untouched, as {@link protect} does: the session is not read, and the
   * downstream guard validates the inbound token.
   *
   * Unauthenticated requests fall through without a header — the
   * downstream guard returns the proper 401 with `WWW-Authenticate`.
   */
  attachToken(): MiddlewareHandler {
    return this.#core.attachToken();
  }
  /**
   * Returns a Hono middleware that asserts an **already-authenticated**
   * request (guarded upstream by {@link protect}) carries `requiredScope`,
   * **without** re-validating the token — the per-route companion to
   * `protect` for mounts whose routes need different scopes (e.g. `read` vs
   * `write`). Delegates to the configured resource server's `requireScope`;
   * see {@link HonoResourceServer.requireScope}.
   *
   * @throws {Error} When the BFF was constructed without a `resourceServer` —
   * thrown when the middleware is built, not per request.
   *
   * @example
   * ```ts
   * app.use("/api/*", bff.protect()); // session cookie OR bearer
   * app.get("/api/items", bff.requireScope("read"), list);
   * app.post("/api/items", bff.requireScope("write"), create);
   * ```
   */
  requireScope(requiredScope: string): MiddlewareHandler {
    const resourceServer = this.#options.resourceServer;
    if (!resourceServer) {
      throw new Error(
        "HonoBff.requireScope() requires a `resourceServer` option (the same " +
          "one `protect` authenticates against).",
      );
    }
    return resourceServer.requireScope(requiredScope);
  }

  /**
   * Middleware that authenticates the request against the configured
   * `resourceServer`, accepting **either** auth style so one guard protects an
   * API used by both the BFF's own frontend and machine-to-machine clients:
   *
   * - **Browser frontend** — no `Authorization` header; the access token is
   *   resolved from the BFF session cookie (refreshed if near expiry) and
   *   validated. Available only when the BFF was constructed with a
   *   `resourceServer` option.
   * - **Machine-to-machine** — an inbound `Authorization: Bearer <token>` is
   *   validated directly (e.g. a `client_credentials` token), so direct API
   *   clients work without a session cookie.
   *
   * Unlike `attachToken + resourceServer.protect()`, this does **not**
   * mutate `c.req.raw` for the session path — the token is read from the
   * session and handed to `resourceServer.authenticate()` directly, so
   * middleware ordering doesn't matter and earlier middleware that already
   * touched the request body is unaffected.
   *
   * Like `resourceServer.protect()`, it answers `400 invalid_request` before
   * `resolve` runs when the request URL names another host than the `Host`
   * header, or under `@hono/node-server` when an absolute-form target arrives
   * with no `Host` header.
   *
   * ```ts
   * app.use("/api/*", bff.protect("read")); // session cookie OR bearer token
   * ```
   *
   * Without `resourceServer` configured, throws an error with a hint to
   * either pass `resourceServer` or compose the middleware chain manually
   * (`app.use(bff.attachToken(), resourceServer.protect(scope))`).
   */
  protect(requiredScope?: string): MiddlewareHandler {
    const resourceServer = this.#options.resourceServer;
    if (!resourceServer) {
      throw new Error(
        "HonoBff.protect() requires a `resourceServer` option. Either pass " +
          "one to the constructor or compose middleware manually: " +
          "`app.use(bff.attachToken(), resourceServer.protect(scope))`.",
      );
    }
    const scope =
      requiredScope === undefined ? undefined : new Scope(requiredScope);
    return async (c, next) => {
      try {
        assertHonoRequestAuthority(c);
        const authRequest = await this.#core.authenticationRequest(c);
        if (authRequest instanceof Response) return authRequest;
        const ctx = await resourceServer.authenticate(authRequest, scope);
        c.set(OAUTH2_CONTEXT_KEY, ctx);
        await next();
      } catch (error) {
        if (error instanceof SessionCookieTooLargeError) throw error;
        return respondInContext(c, resourceServer.handleAuthError(error));
      }
    };
  }

  /**
   * Handler that forwards the request to a **separate** resource server with
   * the session's access token attached, and streams the response back — the
   * full-proxy BFF of the IETF "OAuth 2.0 for Browser-Based Apps" BCP §6.1.1.
   * Tokens stay server-side and the browser only ever talks to its own origin,
   * so there is no CORS to configure.
   *
   * Reach for this when the API lives in another service. When the resource
   * server is co-located in the same process, {@link protect} is faster and
   * simpler — it validates in-process with no outbound HTTP.
   *
   * Mount it as a catch-all and strip the mount prefix:
   *
   * @example
   * ```ts
   * app.all(
   *   "/api/*",
   *   bff.proxy("https://api.example.com/v1", { stripPrefix: "/api" }),
   * );
   * ```
   *
   * Semantics:
   *
   * - **Session only.** The access token comes from the session cookie
   *   (refreshed when within {@link HonoBffOptions.refreshSkewSeconds} of
   *   expiry, exactly as {@link protect} does). An inbound `Authorization`
   *   header is *not* honored and never forwarded — point machine-to-machine
   *   clients at the resource server directly. No session is `401`
   *   `invalid_token`.
   * - **CSRF.** The same custom-header check the rest of the credentialed BFF
   *   surface enforces, so mounting a proxy cannot reopen it. See
   *   {@link HonoBffCsrfOptions}.
   * - **Retry.** An upstream `401` carrying `error="invalid_token"` triggers
   *   one refresh-and-retry, when the session has a refresh token. A refresh
   *   the authorization server rejects clears the session and answers `401`; a
   *   refresh that merely fails to complete (network error, 5xx, 429) leaves
   *   the session intact and answers `502` `temporarily_unavailable`. Bodied
   *   requests are not retried (the body was streamed). Disable with
   *   `retryOn401: false`.
   * - **Headers.** Only {@link DEFAULT_PROXY_FORWARD_HEADERS} (or your
   *   `forwardHeaders`) travel upstream; the session cookie, inbound
   *   `Authorization`, and hop-by-hop headers never do. Coming back, upstream
   *   `Set-Cookie` and hop-by-hop headers are dropped; the status, body
   *   (problem-details errors included), and remaining headers pass through,
   *   with `Location`/`Content-Location` rewritten into the mount, and the
   *   response marked `Cache-Control: private`, `Vary: Cookie`, and
   *   `X-Content-Type-Options: nosniff`.
   * - **Bodies stream** in both directions; nothing is buffered. Upstream
   *   redirects are returned to the browser rather than followed, so the token
   *   is never replayed to a `Location` the BFF did not vet.
   *
   * A `502` with `temporarily_unavailable` is returned when the upstream
   * cannot be reached, and a `400` `invalid_request` when a path segment has a
   * malformed percent-escape or hides a `..`.
   *
   * **Ordering caveat**: mount this before any middleware that reads the
   * request body — the proxy forwards `c.req.raw.body` as a stream, and a
   * middleware that already consumed it leaves nothing to forward.
   *
   * @param target Upstream base URL. Fixed here, never derived from the
   * request, so the proxy cannot be steered at another host. Query parameters
   * pinned on it are merged into every proxied request and win over an inbound
   * parameter of the same name.
   * @param options Prefix stripping, header allowlist, retry, and `fetch`
   * injection. See {@link HonoBffProxyOptions}.
   * @returns A Hono handler to mount on a catch-all route.
   */
  proxy(target: string, options: HonoBffProxyOptions = {}): Handler {
    return this.#core.proxy(target, options);
  }
}
