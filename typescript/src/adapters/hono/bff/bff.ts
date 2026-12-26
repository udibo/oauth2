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

import { sameSecret, Secret } from "../../../models/secret.ts";
import { type Clock, systemClock } from "../../../utils/clock.ts";
import type { OAuth2Types } from "../../../models/types.ts";
import { Hono } from "hono";
import type { Context, Handler, MiddlewareHandler } from "hono";
import { setCookie } from "hono/cookie";
import { deleteCookie, readCookie } from "./_cookie.ts";
import type { ContentfulStatusCode, StatusCode } from "hono/utils/http-status";
import {
  assertMaxBodyBytes,
  DEFAULT_MAX_BODY_BYTES,
  readBoundedBody,
} from "../../../utils/_body.ts";

import type {
  AuthRequestRecord,
  AuthRequestStorage,
  DirectClient,
  LogoutTokenSubject,
  SessionState,
  TokenBundle,
  UserInfoClaims,
} from "../../../client/mod.ts";
import {
  InvalidRequestError,
  InvalidTokenError,
  isOAuth2Error,
  type OAuth2Error,
  ServerError,
  TemporarilyUnavailableError,
  toOAuth2Error,
} from "../../../errors.ts";
import type { User } from "../../../models/user.ts";
import { withTake } from "../../../client/_auth-request-storage.ts";
import { CLIENTS_WITH_ID_TOKEN_KEYS } from "../../../client/_id-token.ts";
import { Scope } from "../../../models/scope.ts";
import { defaultFetch } from "../../../utils/_default-fetch.ts";
import { inboundRequestWithHeaders } from "../../../utils/_inbound-request.ts";
import { timingSafeMatchIndex } from "../../../utils/_timing-safe.ts";
import type { DpopReplayStore } from "../../../server/dpop.ts";
import { sha256Hash } from "../../../server/utils/hash.ts";
import { decodeBase64Url, encodeBase64Url } from "../../../utils/_encoding.ts";
import type { HonoAuthorizationServer } from "../authorization-server.ts";
import type { HonoResourceServer } from "../resource-server.ts";
import {
  assertHonoRequestAuthority,
  honoHostEndsInDot,
  OAUTH2_CONTEXT_KEY,
  respondInContext,
} from "../_common.ts";
import {
  DEFAULT_MAX_RETURN_TO_LENGTH,
  loginContinuation as computeLoginContinuation,
  safeReturnTo,
} from "../../../utils/url.ts";
import type { AuthRequestStorageFactory } from "./auth-request-store.ts";
import {
  resolveCookieName,
  resolvePrefixConstrainedAttributes,
} from "./cookie-prefix.ts";
import {
  DEFAULT_SESSION_MAX_AGE_MS,
  EncryptedCookieSessionStore,
  type SessionData,
  type SessionStore,
  sessionStoreMaxAgeMs,
  supportsBackchannelLogout,
  type RefreshLease,
  supportsRefreshLock,
} from "./session-store.ts";
import { RotatedCookies } from "./_rotated-cookies.ts";
import { isIssuerRefusal } from "../../../client/_issuer-refusal.ts";
import {
  authorizeParamNameRefusal,
  CLIENT_OWNED_AUTHORIZE_PARAMS,
} from "../../../client/_authorize-param-names.ts";
import {
  buildDownstreamHeaders,
  buildUpstreamHeaders,
  type HonoBffProxyOptions,
  isInvalidTokenChallenge,
  resolveForwardHeaders,
  resolveProxyUrl,
} from "./proxy.ts";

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

/**
 * Cookie settings for the BFF session cookie. Defaults follow the IETF
 * "OAuth 2.0 for Browser-Based Apps" BCP §6.1.3.2: `Secure`, `HttpOnly`,
 * `SameSite=Lax`, `Path=/`, no `Domain`, and the `__Host-` name prefix.
 *
 * The **default** name is prefix-aware: it carries `__Host-` only when every
 * attribute that prefix requires holds, and falls back to the bare name
 * otherwise. An **explicit** {@link name} whose prefix contradicts the other
 * attributes throws from the {@link HonoBff} constructor instead of emitting a
 * cookie every browser silently drops.
 */
export interface HonoBffCookieOptions {
  /**
   * Cookie name. Defaults to `"__Host-oauth2_session"` (the BCP `__Host-`
   * prefix) when the other options satisfy that prefix — {@link secure} on,
   * {@link path} `"/"`, and no {@link domain} — and to `"oauth2_session"`
   * otherwise, because a browser rejects a `__Host-` cookie that breaks any of
   * them.
   *
   * Setting this explicitly to a `__Host-` or `__Secure-` prefixed name throws
   * from the {@link HonoBff} constructor when the other options contradict the
   * prefix. Prefixes are matched case-insensitively, as browsers match them.
   */
  name?: string;
  /**
   * Cookie path. Defaults to `"/"`. Any other value drops the default
   * `__Host-` prefix, which requires `Path=/`.
   */
  path?: string;
  /**
   * Marks the cookie Secure. Defaults to `true`. Turning it off drops the
   * default `__Host-` prefix, which requires `Secure`.
   */
  secure?: boolean;
  /** Marks the cookie HttpOnly. Defaults to `true`. */
  httpOnly?: boolean;
  /**
   * SameSite attribute. Defaults to `"Lax"`, so the browser sends the new
   * session cookie on the redirect that follows the callback from a
   * cross-site authorization server (with `"Strict"` it does not, and the
   * sign-in loops). Cross-site requests other than top-level `GET`
   * navigations still carry no cookie, and CSRF protection is on by default.
   * `"Strict"` suits an authorization server on the same site, or a callback
   * that lands on a page of the app's own before it needs the session.
   *
   * `"None"` requires {@linkcode HonoBffCookieOptions.secure}; the constructor
   * throws on the combination rather than emitting a cookie every modern
   * browser silently drops.
   */
  sameSite?: "Lax" | "Strict" | "None";
  /**
   * Optional cookie domain. The BCP recommends omitting it (host-bound).
   * Setting it drops the default `__Host-` prefix, which forbids `Domain`.
   */
  domain?: string;
  /**
   * `Max-Age` in seconds, for the **cookie only**. In the default
   * `sessionMode: "own"` it defaults to
   * {@linkcode HonoBffOptions.sessionMaxAgeMs}, so the browser keeps the
   * cookie exactly as long as the session behind it is honored; in
   * `sessionMode: "shared"` it has no default and is not cross-checked.
   *
   * Set it to lengthen the cookie past the session (harmless: the session ends
   * first and the stale cookie is cleared). Setting it **shorter** than the
   * session lifetime throws from the {@link HonoBff} constructor — that is the
   * pairing where the browser drops the cookie while the session stays active
   * and listed.
   *
   * Pass `"session"` for a true session cookie (no `Max-Age`, gone when the
   * browser closes). The server-side bound still applies, so the two agree:
   * an ephemeral cookie shortens the window, it never unbounds the session.
   */
  maxAge?: number | "session";
}

/**
 * CSRF defense for the BFF's credentialed surface.
 *
 * The BFF's session cookie is an ambient credential the browser attaches
 * automatically, so a cross-site page can trigger credentialed requests
 * (classic CSRF). The defense requires a **custom request header** on the
 * fetch-driven surface: a custom header makes the request "non-simple", forcing
 * a CORS preflight that an untrusted origin cannot satisfy, so the browser never
 * attaches the cookie. The shipped `BffClient` (and therefore the React
 * adapter) sends this header automatically.
 *
 * Enforced only when the session cookie is actually present (an anonymous
 * request has nothing to abuse). Applies to `GET /auth/session`, the
 * `POST /auth/logout` path, and {@link HonoBff.protect} / {@link HonoBff.attachToken}'s
 * cookie path.
 *
 * `POST /auth/logout` is the **preferred** sign-out path because it is covered
 * by that header check. The `GET /auth/logout` navigation cannot carry a custom
 * header, so it is guarded instead by a same-origin check that reads
 * `Sec-Fetch-Site` (accepting only `same-origin` and `none`) and falls back to
 * comparing `Origin`, else `Referer`, for clients that send no fetch metadata.
 * That comparison accepts the request's own origin and the application's
 * (see {@link HonoBffOptions.rpInitiatedLogout}), so the fallback still passes
 * behind a TLS-terminating proxy that hands the BFF a plain-HTTP request.
 * `same-site` is rejected along with `cross-site`, so a `GET` logout link
 * followed from a sibling subdomain does not pass. That check **fails closed**:
 * a request carrying none of the three signals is rejected. Two residuals come
 * with it. A `GET` logout link followed from a no-referrer page on a browser too
 * old to send `Sec-Fetch-Site` stops working. And because
 * `Sec-Fetch-Site: none` survives redirects by design (W3C Fetch Metadata §4.1),
 * a navigation with no browser initiator — the address bar, a bookmark, or a
 * link opened from a native app such as an email client — that redirects into
 * the `GET` route still passes.
 *
 * **Both residuals apply to the shipped client today**, which signs out by
 * navigating the browser to `GET /auth/logout` (`BffClient.logout()` returns
 * the URL and the React adapter assigns it to `location`). `POST` is the path
 * to **adopt**, not one you already get: wire your sign-out control to post to
 * this route with the `x-csrf` header if a forgeable `GET` sign-out matters to
 * you.
 *
 * Pass `csrf: { enabled: false }` to disable (e.g. an example whose page uses hand-written
 * `fetch` for readability, or an app that has not yet migrated its call sites).
 */
export interface HonoBffCsrfOptions {
  /**
   * Set `false` to turn the CSRF check off, only when something in front of
   * the BFF already stops cross-site requests. Defaults to `true`.
   */
  enabled?: boolean;
  /**
   * Header name required on credentialed fetch requests. Defaults to `"x-csrf"`.
   * Matched case-insensitively.
   */
  headerName?: string;
  /**
   * If set, the header must equal this value. Otherwise any non-empty value is
   * accepted — presence is what forces the CORS preflight. Defaults to presence.
   */
  headerValue?: string;
}

/** Paths for the session endpoints mounted by {@link HonoBff.routes}. */
export interface HonoBffPaths {
  /**
   * The base the caller mounts {@link HonoBff.routes} under — stripped from
   * the paths below so each handler registers at the right sub-path. Defaults
   * to `/auth`, matching the default paths and the documented
   * `app.route("/auth", bff.routes())`.
   *
   * Set it whenever you move the surface: with
   * `basePath: "/session", login: "/session/login"` the router registers
   * `/login`, so `app.route("/session", bff.routes())` serves
   * `/session/login`. Pass `""` to mount the paths verbatim at the app root.
   *
   * A trailing slash is ignored. Unless it is `""`, **every path that gets
   * mounted must sit strictly under it** (`${basePath}/…`) — the constructor
   * throws otherwise, because `routes()` strips the base to mount each handler
   * while {@link HonoBff.loginContinuation} and the session probe's `logoutUrl`
   * hand out the unstripped paths, so a stray path would be served at one URL
   * and advertised at another. {@link HonoBffPaths.backchannel} is exempt
   * unless {@link HonoBffOptions.backchannelLogout} is configured, since
   * `routes()` mounts it only then.
   */
  basePath?: string;
  /** Where the browser is sent to begin sign-in. Defaults to `/auth/login`. */
  login?: string;
  /** Redirect target the IDP returns to after authorization. Defaults to `/auth/callback`. */
  callback?: string;
  /** Ends the session and clears the cookie. Defaults to `/auth/logout`. */
  logout?: string;
  /** Probed by the SPA for `{ isAuthenticated, user }`. Defaults to `/auth/session`. */
  session?: string;
  /** OIDC Back-Channel Logout receiver. Defaults to `/auth/backchannel`. */
  backchannel?: string;
}

/**
 * The subject / OP-session-id a validated OIDC `logout_token` says to log out.
 * Returned by {@link HonoBffBackchannelOptions.verifyLogoutToken}.
 */
export type BackchannelLogoutSubject = LogoutTokenSubject;

/**
 * OIDC Back-Channel Logout configuration. When set, {@link HonoBff.routes}
 * mounts a `POST /auth/backchannel` receiver.
 *
 * By default the receiver verifies the `logout_token` with the BFF's
 * client, against the same keys it verifies ID tokens with
 * ({@linkcode DirectClient.verifyLogoutToken}). Supply `verifyLogoutToken`
 * to replace that, for example to also refuse a replayed `jti`; it must check
 * the signature and every claim rule itself. Throw or return `null` to reject
 * (the receiver responds `400`).
 *
 * Requires a {@link SessionStore} that implements `destroyByLogout`
 * (the in-memory and DB-backed stateful stores do; the stateless encrypted
 * cookie store cannot — construction throws if the store can't support it).
 */
export interface HonoBffBackchannelOptions {
  /**
   * Verifies a raw `logout_token` JWT (signature and claims) and returns the
   * `{ sub, sid }` to log out. Throw or return `null` to reject the request.
   * Defaults to the client's {@linkcode DirectClient.verifyLogoutToken}.
   */
  verifyLogoutToken?: (
    logoutToken: string,
  ) =>
    | Promise<BackchannelLogoutSubject | null>
    | BackchannelLogoutSubject
    | null;
  /**
   * The largest request body, in bytes, the receiver reads. The body is read
   * before the `logout_token` is verified, so the cap bounds what an
   * anonymous caller can make the BFF buffer. Bytes are counted as they
   * arrive, so a chunked body or a `Content-Length` that understates the body
   * cannot get past it. A larger body is refused with `400 invalid_request` —
   * the status OIDC Back-Channel Logout 1.0 §2.8 requires for a failed
   * request — without calling
   * {@linkcode HonoBffBackchannelOptions.verifyLogoutToken}.
   *
   * The default is far above a `logout_token`, a JWT of a few KiB. When an
   * earlier middleware has already read the body, the receiver uses Hono's
   * parsed copy and the cap does not apply; bound the body in that middleware.
   *
   * @default 65536
   */
  maxBodyBytes?: number;
  /**
   * Refuses a `logout_token` whose `jti` was already used (OpenID Connect
   * Back-Channel Logout 1.0 §2.6). After the token verifies, the receiver
   * spends `logout-token:<jti>` until the token's `exp`; a key already spent
   * is refused with `400 invalid_request`, and so is a verified token without
   * a string `jti` or a numeric `exp`. `MemoryDpopReplayStore` from
   * `@udibo/oauth2/server` works for one instance; share a store across instances. Without it a
   * replayed token is accepted again, which only repeats a sign-out.
   */
  replayStore?: DpopReplayStore;
}

/**
 * Why `/auth/callback` could not complete a sign-in. Passed to
 * {@link HonoBffOptions.onCallbackError} so the app can render or redirect to a
 * friendly page instead of the default JSON.
 */
export interface BffCallbackError {
  /**
   * OAuth2-style error code: the authorization server's `error` when it is
   * one an authorization response may carry (RFC 6749 §4.1.2.1, OpenID
   * Connect Core 1.0 §3.1.2.6, RFC 8707), such as `access_denied`, with the
   * fixed description "the authorization server refused the sign-in" (its
   * own `error_description` and any other code are not passed on: anyone can
   * craft the callback URL; read the query from the request if needed),
   * `invalid_request` (an `error` that is not such a code, missing `code`/`state`, a `state` this browser never
   * started — see {@link HonoBffOptions.loginStateTtlMs} — or an `iss` the
   * client refused, see `DirectClient.verifyAuthorizationResponseIssuer`),
   * `server_error` or `temporarily_unavailable` (discovery failed or
   * `resolveOrigin` threw, so `iss` could not be checked; the description is
   * fixed and the failure is in `cause`), `server_error` with a
   * {@link SessionCookieTooLargeError} in `cause` (the session is too large
   * for a cookie, see {@link EncryptedCookieSessionStore}), or `invalid_grant`
   * (the code exchange failed — expired/replayed code, unknown `state` — or
   * a later step threw: `resolveUser` or the session store), or
   * `login_required` (a pinned `max_age` and an ID token whose `auth_time`
   * does not satisfy it — see {@link HonoBffOptions.extraParams}).
   */
  error: string;
  /** Human-readable description; never contains secrets. */
  error_description: string;
  /**
   * The thrown cause for the `invalid_grant` case, for an `iss` that was
   * refused or could not be checked, and for a session too large for a
   * cookie; otherwise `undefined`.
   */
  cause?: unknown;
}

/**
 * Thrown when a session cookie would be larger than every browser is required
 * to store, so the browser would drop it and the user would not stay signed
 * in. `HonoBff` throws it instead of sending that cookie: `/auth/callback`
 * passes it to {@link HonoBffOptions.onCallbackError} as the `cause` of a
 * `server_error`, and a token refresh in `attachToken`, `protect` or `proxy`
 * clears the session cookie and lets the error reach the app's error handler,
 * so the user signs in again.
 *
 * It means the session store put too much in the cookie, most often an
 * {@link EncryptedCookieSessionStore} holding a large access token, such as
 * one signed with ML-DSA, or many cached claims. Either issue the client
 * opaque access tokens, which are small, or keep its sessions in a stateful
 * {@link SessionStore}, whose cookie holds only a session id.
 *
 * @example Reporting it from a failed sign-in
 * ```ts
 * import { HonoBff, SessionCookieTooLargeError } from "@udibo/oauth2/hono/bff";
 * import type { HonoBffOptions } from "@udibo/oauth2/hono/bff";
 *
 * declare const options: HonoBffOptions;
 *
 * const bff = new HonoBff({
 *   ...options,
 *   onCallbackError: (c, error) => {
 *     if (error.cause instanceof SessionCookieTooLargeError) {
 *       console.error(error.cause.message);
 *     }
 *     return c.redirect(`/sign-in?error=${error.error}`);
 *   },
 * });
 * ```
 */
export class SessionCookieTooLargeError extends Error {
  /** The size of the cookie's `name=value` pair, in bytes. */
  readonly size: number;
  /** The most bytes `HonoBff` allows a cookie's `name=value` pair. */
  readonly limit: number;

  /**
   * Builds the error for a cookie that is too large.
   *
   * @param size The size of the cookie's `name=value` pair, in bytes.
   * @param limit The most bytes allowed for that pair.
   */
  constructor(size: number, limit: number) {
    super(
      `The session cookie would be ${size} bytes, over the ${limit}-byte ` +
        "limit for a cookie's name and value that every browser stores " +
        "(RFC 6265 section 6.1 guarantees 4096 bytes with its attributes), " +
        "so the browser would drop it. The session store put the whole " +
        "session in the cookie. Most often the access token is too large, " +
        "such as one signed with ML-DSA: issue this client opaque access " +
        "tokens, or use a stateful SessionStore that keeps tokens on the " +
        "server and puts only a session id in the cookie.",
    );
    this.name = "SessionCookieTooLargeError";
    this.size = size;
    this.limit = limit;
  }
}

/** Options accepted by the {@link HonoBff} constructor. */
export interface HonoBffOptions {
  /**
   * OAuth2 client for the authorization server, constructed with a
   * `clientSecret`. The BFF drives the flows through its
   * `exchangeAuthorizationCode` / `exchangeRefreshToken` primitives; tokens
   * are stored in {@link HonoBffOptions.sessionStore} — **not** in the
   * client's token storage.
   */
  client: DirectClient;
  /**
   * Where session data lives. Required, because the right store depends on
   * how many instances serve the app:
   *
   * - {@link EncryptedCookieSessionStore} keeps the session in an encrypted
   *   cookie, so every instance that shares its secret can read it and no
   *   server-side store is needed. It cannot list sessions, so it does not
   *   support {@link HonoBffOptions.backchannelLogout}, and sign-out cannot
   *   invalidate a copied cookie: it stays valid until its `maxAgeMs`. Use a
   *   shared {@link SessionStore} when you need revocation. Against an
   *   authorization server that rotates refresh tokens, a request still
   *   carrying the cookie from before a refresh replays the old token and
   *   trips reuse detection, unless it reaches the instance that ran the
   *   refresh within {@link HonoBffOptions.rotatedCookieGrace}. The whole
   *   session has to fit in one cookie of about 4 KB. When the id_token
   *   would not fit, the store keeps its claims rather than the id_token, so
   *   an ML-DSA ID token fits, but an ML-DSA access token does not: the BFF
   *   throws
   *   {@link SessionCookieTooLargeError} rather than send a cookie the
   *   browser would drop. Issue such a client opaque access tokens.
   * - A {@link SessionStore} over a database or cache every instance shares,
   *   for server-side revocation and back-channel logout. Implement
   *   `RefreshLockStore` (`withRefreshLock`) on it so instances refresh a
   *   session one at a time, pass each refresh a `RefreshLease` so a holder
   *   whose lock expired cannot overwrite or end the session, and check it
   *   with `runSessionStoreContractTests`.
   * - {@link MemorySessionStore} for a single process, tests and local
   *   development. A session it holds is unknown to every other instance, so
   *   behind a load balancer the user appears signed out.
   */
  sessionStore: SessionStore;
  /**
   * How long a BFF session is meant to live, in milliseconds. Defaults to 14
   * days ({@link DEFAULT_SESSION_MAX_AGE_MS}). Milliseconds match the store's
   * `maxAgeMs` and `loginStateTtlMs`; `cookie.maxAge` stays in seconds because
   * that is the unit of the HTTP `Max-Age` attribute it sets.
   *
   * This is the **one** place the lifetime is stated. It sets the session
   * cookie's `Max-Age` (see {@linkcode HonoBffCookieOptions.maxAge}) and, in
   * the default `sessionMode: "own"`, it is enforced on every read: a session
   * older than this is destroyed and its cookie cleared, so the cookie and the
   * record behind it can never disagree about whether the user is signed in.
   * Measured from `createdAt`, so it caps the session absolutely rather than
   * rolling forward with each token refresh. A store that does not persist
   * `createdAt` therefore opts its sessions out of this cap entirely — they
   * never age out. `runSessionStoreContractTests` pins that round-trip, so run
   * it against any store you write.
   *
   * Applies in the default `sessionMode: "own"` only. In
   * `sessionMode: "shared"` the app owns the session record and its cookie's
   * lifetime — often per session (remember-me vs ephemeral) — so this value is
   * ignored there: the BFF writes only an explicit {@linkcode
   * HonoBffCookieOptions.maxAge}, or an ephemeral cookie the app re-stamps.
   *
   * A store that advertises its own bound (see `BoundedSessionStore`, which
   * {@linkcode EncryptedCookieSessionStore} implements) is cross-checked at
   * construction: if the cookie would die before that store stops honoring the
   * session, the constructor throws instead of shipping the mismatch.
   */
  sessionMaxAgeMs?: number;
  /**
   * Where the pending authorization request (`state` → PKCE verifier,
   * return-to) lives, resolved per request. Required, because `/auth/login`
   * and `/auth/callback` can be served by different instances or isolates.
   * The BFF always uses this, never the client's own `authRequestStorage`.
   *
   * - {@link EncryptedCookieAuthRequestStorage} carries the record in an
   *   encrypted cookie, so any instance sharing its secret completes the
   *   sign-in with no server-side store.
   * - An {@link AuthRequestStorageFactory} over storage every instance shares;
   *   wrap a context-free `AuthRequestStorage` as
   *   `{ forRequest: () => storage }`.
   * - {@link MemoryAuthRequestStorageFactory} for a single process, tests and
   *   local development. A callback that reaches another instance fails with
   *   an unknown `state`.
   *
   * Whatever this resolves to, the pending request is **also** bound to the
   * browser that started it by the login-state cookie, which no option turns
   * off. See {@link loginStateTtlMs}.
   */
  authRequestStorage: AuthRequestStorageFactory;
  /**
   * How long, in ms, the browser keeps the login-state cookie `/auth/login`
   * sets and `/auth/callback` requires — the `Max-Age` on that cookie, and so
   * the window a started sign-in can still be completed in. Defaults to 10
   * minutes, matching `DirectClient`'s `authRequestTtlMs` default; raise both
   * together, since whichever expires first ends the pending sign-in.
   *
   * The cookie holds SHA-256 hashes of the `state` values (the three most
   * recent, so parallel sign-ins in several tabs all stay completable), is
   * `HttpOnly`, `SameSite=Lax` — the strictest value that survives the
   * identity provider's redirect back — and inherits {@link cookie}'s
   * `secure` / `path` / `domain` so plain-HTTP local development works. While
   * a sign-in is still pending after another completes, it also holds the
   * browser's current session cookie value, when {@link sessionMode} is
   * `"own"`, the session cookie is `SameSite=Strict` with a `Max-Age`, and
   * the store is not an {@link EncryptedCookieSessionStore}; see
   * {@link sessionMode}.
   */
  loginStateTtlMs?: number;
  /**
   * Who owns the BFF's session record. Defaults to `"own"`.
   *
   * - `"own"` (default): the BFF creates and owns its session at
   *   `/auth/callback` — it always mints a fresh id (`sessionStore.create`).
   *   A session the inbound cookie names is replaced: once the code exchange
   *   and `resolveUser` succeed, the BFF destroys it (`sessionStore.destroy`)
   *   before creating the new one, so signing in again in the same browser —
   *   switching organization, a step-up — does not leave the earlier session
   *   readable beside the new one. The session the browser held at
   *   `/auth/login` is recorded in the pending authorization request
   *   ({@link AuthRequestRecord.replacesSession}) and destroyed too, so the
   *   replacement holds when the browser leaves a `SameSite=Strict` session
   *   cookie off the return from a cross-site authorization server. It is
   *   recorded when the store is not an {@link EncryptedCookieSessionStore},
   *   the cookie value is at most 512 characters, and `sessionStore.read`
   *   finds it (or fails); a store whose ids are longer gets no record. When
   *   sign-ins run in parallel (several tabs, or a step-up started twice) and
   *   the session cookie is `SameSite=Strict` with a `Max-Age`, a callback
   *   that leaves another sign-in pending records the session it opened in
   *   the `SameSite=Lax` login-state cookie (see {@link loginStateTtlMs}),
   *   and the next callback destroys that session too. Only a session the
   *   browser presented at `/auth/login` or at a callback, or that an
   *   earlier, already answered callback in it opened, is replaced: a
   *   `SameSite=Strict` cookie is not sent when `/auth/login` is reached from
   *   another site, and callbacks or sign-ins from one browser that are
   *   processed at the same moment each see the login-state cookie as it was
   *   before the others answered. With `SameSite=Strict`, link to
   *   `/auth/login` from the app's own pages; the default `SameSite=Lax`
   *   cookie is sent on a cross-site `/auth/login`. Neither changes the case
   *   of two callbacks processed at the same moment. A replaced
   *   session's refresh token is not revoked: an authorization server may
   *   extend a revocation to other tokens of the same grant or sign-in
   *   (RFC 7009 §2.1), the new ones included.
   *   A callback the authorization server refuses, or whose state check,
   *   code exchange or `resolveUser` fails, leaves the existing session as
   *   it was; a store failure while creating the replacement leaves the
   *   browser signed out. Use when the app has no session here until the
   *   OAuth flow completes: standalone BFFs, or apps whose login lives on a
   *   separate / external IDP.
   * - `"shared"`: the app already created the session at its own login step,
   *   and the BFF **attaches** tokens to that existing session at
   *   `/auth/callback` (via `sessionStore.update`) instead of creating its
   *   own. Set {@link HonoBffCookieOptions.name} to the app's session-cookie
   *   name and back `sessionStore` with the app's session record. Use for a
   *   colocated first-party SPA that is also its own IDP, so the user has
   *   **one** session (login + tokens on one record), not two. If no session
   *   cookie is present at the callback the BFF falls back to creating one.
   *   `/auth/logout` destroys the whole shared session (a full sign-out).
   *   The app's cookie stays the app's: the BFF emits `Set-Cookie` only when
   *   the store hands back a **different** value (a stateless store does on
   *   every write), never to re-stamp an unchanged one — re-stamping would
   *   replace the attributes the app chose, turning a remember-me cookie
   *   with a `Max-Age` into a session cookie the browser drops on exit.
   *
   * Note on session fixation: this is the standard "renew the session id on
   * authentication" control. In `"own"` mode the BFF performs the renewal
   * (fresh id at the callback). In `"shared"` mode that responsibility sits
   * with your store and login step. A store for this mode should return a
   * new cookie value from the `sessionStore.update` that signs a user in (the
   * BFF then sets it), unless your login step already mints a fresh session
   * id on success, so a pre-planted cookie can't survive authentication.
   * The BFF keeps the inbound id because the record and every other
   * reference to it belong to the app.
   */
  sessionMode?: "own" | "shared";
  /** Cookie attribute tweaks. */
  cookie?: HonoBffCookieOptions;
  /**
   * CSRF defense for the credentialed surface. Enabled by default with a
   * `"x-csrf"` header requirement; customize the header or turn the check off
   * with {@link HonoBffCsrfOptions}.
   */
  csrf?: HonoBffCsrfOptions;
  /**
   * OIDC RP-Initiated Logout. When `true` **and** the configured client knows
   * an end-session endpoint (`endpoints.endSession`, or via discovery),
   * `/auth/logout` — after destroying the local session — additionally
   * redirects the browser to the OP's `end_session_endpoint` with
   * `id_token_hint` (the session's id_token, if any), `client_id`, and a
   * `post_logout_redirect_uri` built from the application's origin + the
   * open-redirect-guarded `return_to`. This ends the upstream IDP SSO session,
   * not just the local BFF session.
   *
   * The application's origin is {@link resolveOrigin}'s, else the configured
   * client `redirectUri`'s, else the request's — the last only when no
   * `redirectUri` is configured or {@link deriveRedirectUri} is on, matching
   * the origin sign-in sends. Behind a TLS-terminating proxy the request
   * reports `http:`, so a deployment that derives its redirect URI there sets
   * {@link resolveOrigin}; otherwise the URI would miss the registered
   * `https:` one.
   *
   * Defaults to `false` (local logout only): not every IDP supports it, and it
   * adds a redirect hop. When enabled but no end-session endpoint is known,
   * logout falls back to the plain local redirect and warns once via
   * `console.warn` — a client built from an explicit `endpoints` object with no
   * `endSession` and no `issuer` can never learn one by discovery, so the
   * feature would otherwise no-op silently.
   */
  rpInitiatedLogout?: boolean;
  /**
   * OIDC Back-Channel Logout. When set, `routes()` mounts a
   * `POST /auth/backchannel` receiver that ends the matching server-side
   * session(s) when the OP notifies it. See {@link HonoBffBackchannelOptions}.
   */
  backchannelLogout?: HonoBffBackchannelOptions;
  /** Endpoint paths (within whatever base the caller mounts this under). */
  paths?: HonoBffPaths;
  /**
   * Scope string requested at `/auth/login`, and the scope the login flow
   * records for the authorization request it started.
   *
   * Server-chosen: a browser cannot change it by putting `scope` on the login
   * URL. An application that wants the browser to choose lists `scope` in
   * {@link forwardedParams}, and a forwarded value then **replaces** this one
   * rather than narrowing it. An empty forwarded value counts as none
   * supplied, so this value stands: a login link ending `?scope=` would
   * otherwise send no `scope` at all, leaving an authorization server that
   * defaults an absent scope to pick the grant instead.
   */
  scope?: string;
  /**
   * Extra parameters added to every authorize request `/auth/login` builds —
   * `login_hint`, `ui_locales`, `acr_values`, or whatever else the
   * authorization server accepts, such as a parameter naming the organization
   * a sign-in should land in.
   *
   * Server-chosen: these values are fixed when the BFF is constructed, so they
   * carry the same trust as {@link scope} and nothing a browser sends can
   * change them. When the browser is the one that should choose a parameter's
   * value, name it in {@link forwardedParams} instead.
   *
   * `prompt` is an ordinary name here — pin `{ prompt: "login" }` to make
   * every sign-in re-authenticate. A pinned `max_age` must be a non-negative
   * integer, and `/auth/callback` then checks the ID token's `auth_time`
   * (OpenID Connect Core §3.1.3.7): a sign-in whose `auth_time` is missing,
   * more than 60 seconds in the future, or older than `max_age` plus those
   * 60 seconds (an allowance for clock skew between the BFF and the
   * authorization server) fails with
   * `login_required`. `max_age=0` means `prompt=login`: the sign-in must
   * fall within the pending request's ten-minute lifetime, so `auth_time` may
   * be at most ten minutes (plus the 60 seconds) old. A token response without an ID token
   * is not checked, unless {@link HonoBffOptions.forwardedParams} names
   * `scope`: the browser could then leave out `openid` to skip the check, so
   * a missing ID token fails with `login_required` too.
   *
   * Both rules follow the sign-in, not the instance that finishes it.
   * `/auth/login` records the `max_age` it sent, and whether it forwarded
   * `scope`, on the pending authorization request
   * ({@link AuthRequestRecord.maxAge}). `/auth/callback` checks against that
   * record, so a login-only instance that pins `max_age` for a step-up route
   * is enforced by a callback another instance serves. An instance that pins
   * `max_age` does not check a sign-in that carried none. A record without
   * the field, written by an earlier release or kept by an
   * {@link HonoBffOptions.authRequestStorage} that drops fields it does not
   * know, is checked against the callback instance's own options instead.
   *
   * A pinned `scope` is
   * accepted only when
   * {@link scope} is unset; setting both would leave which one applies
   * ambiguous. Either configuration supplies the scope the login flow records
   * for its authorization request.
   *
   * A name the login flow reserves is refused at construction rather than
   * quietly dropped — {@link forwardedParams} carries the list and the reason.
   *
   * @example Pin every sign-in to one organization
   * ```ts
   * declare const client: DirectClient;
   * declare const stores: Pick<
   *   HonoBffOptions,
   *   "sessionStore" | "authRequestStorage"
   * >;
   *
   * const bff = new HonoBff({
   *   client,
   *   ...stores,
   *   extraParams: { organization: "acme" },
   * });
   * ```
   */
  extraParams?: Record<string, string>;
  /**
   * Names of extra authorize parameters `/auth/login` may take off its own
   * query string. Empty by default, so a parameter that is not listed here is
   * not forwarded no matter who puts it on the login URL — `scope` and
   * `prompt` included. `routes()` serves login at `GET` and `POST` alike, and
   * both read the query string only, never a request body.
   *
   * Browser-chosen, and so untrusted: whatever a browser puts in
   * `/auth/login?<name>=…` reaches the authorization server verbatim, and the
   * BFF checks nothing but the name. The test to apply is not "does the
   * authorization server validate this parameter" but **"would I accept every
   * value it could carry"** — the two are different properties, and a
   * parameter can pass the first and fail the second. `acr_values` and
   * `max_age` are refused here, case-insensitively, because browser choices
   * could weaken assurance or lengthen the re-authentication window. Pin these
   * controls in {@link extraParams}, which no browser can change.
   *
   * A parameter already baked into the configured authorization endpoint's
   * own query string is overridable this way too, and silently: the client
   * keeps that query string and then sets each extra parameter over it. The
   * reserved list below cannot know a name a deployment baked into its
   * endpoint URL, so check that URL before listing anything here.
   *
   * Reserved on this option and on {@link extraParams} alike, and refused when
   * the BFF is constructed — matched case-insensitively, since an
   * authorization server that folds parameter-name case would otherwise make
   * `Client_Id` a way around the list:
   *
   * - `response_type`, `client_id`, `redirect_uri`, `state`,
   *   `code_challenge`, `code_challenge_method` — the client mints or derives
   *   each one for the single sign-in in progress, and a supplied value
   *   replaces it, which variously redirects the authorization code, breaks
   *   the PKCE binding the token exchange depends on, or unpicks the `state`
   *   the login-state cookie commits to.
   * - `response_mode` — moves the authorization response out of the callback
   *   URL's query string, the only place `/auth/callback` reads it from.
   * - `nonce` — this client neither sends nor verifies one, so a supplied
   *   value would look like replay protection that nothing checks.
   * - `request`, `request_uri` — a request object supersedes the parameters
   *   beside it at an authorization server implementing RFC 9101, which puts
   *   every name above back within reach.
   *
   * A name with any character other than letters, digits, `_` and `-` is
   * refused at construction too, the same rule `DirectClient.login` applies to
   * its `extraParams`, so a name such as `a.b` fails when the BFF is built
   * rather than at the first sign-in.
   *
   * Naming the same parameter both here and in {@link extraParams} is refused
   * as well: one pins the value every sign-in carries and the other lets the
   * browser choose it, so which one applies would be ambiguous.
   *
   * `scope` and `prompt` are ordinary names on this option, and the two worth
   * the most thought before listing. Listing `scope` lets whoever writes the
   * login link choose the breadth of the grant the session is minted with:
   * the value replaces {@link scope} rather than narrowing it, bounded only
   * by what the authorization server will grant this client. An empty `scope`
   * is the one exception, and counts as absent so {@link scope} stands.
   * Listing `prompt` hands over the authentication ceremony instead of the
   * grant — it is what a SPA needs to start a silent renew with
   * `/auth/login?prompt=none`, and the same entry lets a link suppress a
   * re-authentication the application meant to force. Where the deployment should decide either one, use
   * {@link scope} or a pinned {@link extraParams} entry, which no browser can
   * reach.
   *
   * @example Let a sign-in link choose the organization
   * ```ts
   * declare const client: DirectClient;
   * declare const stores: Pick<
   *   HonoBffOptions,
   *   "sessionStore" | "authRequestStorage"
   * >;
   *
   * const bff = new HonoBff({
   *   client,
   *   ...stores,
   *   forwardedParams: ["organization"],
   * });
   * ```
   *
   * A link to `/auth/login?organization=acme&return_to=/dashboard` then
   * reaches the authorization server as `…&organization=acme`.
   */
  forwardedParams?: readonly string[];
  /** Default `return_to` applied when the browser doesn't pass one. */
  defaultReturnTo?: string;
  /**
   * Longest `return_to` accepted, in characters. `/auth/login` stores the
   * value with the pending sign-in before any authentication, so a longer one
   * is replaced by {@link defaultReturnTo} rather than kept — at login,
   * callback, logout and in {@link HonoBff.loginContinuation}. Defaults to
   * 2048; `Infinity` accepts any length.
   */
  maxReturnToLength?: number;
  /**
   * Optional hook run after the authorization code is exchanged. Lets
   * apps enrich the session with database-backed user info before the
   * session cookie is set.
   */
  resolveUser?: (
    tokens: TokenBundle,
    idTokenClaims: UserInfoClaims | null,
  ) => Promise<UserInfoClaims | null> | UserInfoClaims | null;
  /**
   * Optional hook invoked when `/auth/callback` cannot complete the sign-in
   * (see {@link BffCallbackError} for the cases). The browser reaches the
   * callback via a full-page navigation, so the default JSON `400` is not
   * user-friendly — return a redirect to a sign-in/error page instead, e.g.
   * `c.redirect(`/sign-in?error=${err.error}`)`. When omitted, the BFF responds
   * with a `400` JSON body `{ error, error_description }`.
   */
  onCallbackError?: (
    c: Context,
    error: BffCallbackError,
  ) => Response | Promise<Response>;
  /**
   * Clock skew (seconds) applied when deciding whether the access token
   * is close enough to expiry that {@link HonoBff.attachToken} should
   * refresh proactively. Defaults to 30s.
   */
  refreshSkewSeconds?: number;
  /**
   * How this instance answers a request that still carries the session cookie
   * a refresh replaced. Applies when a refresh hands the browser a new cookie
   * value, as {@link EncryptedCookieSessionStore} does on every refresh.
   *
   * A browser that sent several requests before the refresh's response arrived
   * still sends the old cookie on the others. Against an authorization server
   * that rotates refresh tokens, a request that arrives after the refresh has
   * finished would present the rotated-out token: reuse detection revokes the
   * family and the user is signed out. With this grace, the instance that ran
   * the refresh remembers which cookie replaced which for `ttlMs` and answers
   * such a request with the new session and its cookie, spending nothing.
   *
   * Defaults to `{ ttlMs: 10_000, maxEntries: 1000 }`. Pass
   * `{ enabled: false }` to turn it off. Beyond `maxEntries` the oldest entry is dropped. A session that ends
   * on this instance (sign-out, a sign-in replacing it, a refused refresh)
   * forgets its whole chain, including a refresh still in flight.
   *
   * The cost is that a stolen pre-refresh cookie replayed to the same
   * instance within `ttlMs` receives the new session, where without the grace
   * it would trip reuse detection. Only the instance that ran the refresh
   * remembers, so a request on another instance still replays the token. See
   * the session limitations in
   * {@link https://github.com/udibo/oauth2/blob/main/docs/known-limitations.md#bff-sessions | Known limitations}.
   */
  rotatedCookieGrace?: {
    enabled?: boolean;
    ttlMs?: number;
    maxEntries?: number;
  };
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
  /**
   * Resolves the per-request origin (scheme + host) used to build the
   * browser-facing authorize URL and `redirect_uri`. Lets ONE build-once BFF
   * serve every deployment host (preview URLs, per-application subdomains): the
   * configured client's authorize/redirect paths are retargeted at this
   * origin per request. Return only allowlisted/trusted origins (never a raw
   * forged `Host`). When omitted, the client's configured origin is used.
   */
  resolveOrigin?: (c: Context) => string;
  /**
   * Derive the OAuth2 `redirect_uri` from the mounted callback path instead of
   * requiring it in the client config. When `true`, every login/callback uses
   * `redirect_uri = <origin><callback path>` (origin from {@link resolveOrigin},
   * else the request's). The same value is sent at authorize and at the token
   * exchange (RFC 6749 §4.1.3), re-derived from the request each time. Pairs
   * with an `issuer`-configured client (discovery) for a BFF you configure by
   * issuer alone — no restated endpoints or redirect URI. Defaults to `false`
   * (use the client's configured `redirectUri`).
   */
  deriveRedirectUri?: boolean;
  /** Time source for session age, token expiry and the rotated-cookie window. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

interface SessionEntry {
  cookieValue: string;
  data: SessionData;
}

type SessionResolution =
  | { status: "active"; entry: SessionEntry }
  | { status: "anonymous" }
  | { status: "unavailable" };

// Only `revoked` ends a session: a network blip, 5xx, or 429 must not.
type RefreshOutcome =
  | { status: "refreshed"; entry: SessionEntry }
  | { status: "revoked" }
  | { status: "unavailable" };

const DEFAULT_ROTATED_COOKIE_GRACE_MS = 10_000;
const DEFAULT_ROTATED_COOKIE_MAX_ENTRIES = 1000;
const MAX_ROTATED_COOKIE_HOPS = 4;

function rotatedCookies(
  grace: HonoBffOptions["rotatedCookieGrace"],
  clock: Clock,
): RotatedCookies | undefined {
  assertOptionsObject(grace, "rotatedCookieGrace");
  if (grace?.enabled === false) return undefined;
  const ttlMs = grace?.ttlMs ?? DEFAULT_ROTATED_COOKIE_GRACE_MS;
  const maxEntries = grace?.maxEntries ?? DEFAULT_ROTATED_COOKIE_MAX_ENTRIES;
  if (!Number.isFinite(ttlMs) || ttlMs <= 0) {
    throw new RangeError(
      `rotatedCookieGrace.ttlMs must be a positive number of milliseconds, got ${ttlMs}`,
    );
  }
  if (!Number.isSafeInteger(maxEntries) || maxEntries < 1) {
    throw new RangeError(
      `rotatedCookieGrace.maxEntries must be a positive integer, got ${maxEntries}`,
    );
  }
  return new RotatedCookies(ttlMs, maxEntries, clock);
}

function refreshedSince(seen: SessionData, current: SessionData): boolean {
  return (
    !sameSecret(current.refreshToken, seen.refreshToken) ||
    !sameSecret(current.tokens.accessToken, seen.tokens.accessToken)
  );
}

function isRevokedGrant(error: unknown): boolean {
  if (!isOAuth2Error(error)) return false;
  const code = error.extensions.error;
  return code === "invalid_grant" || code === "invalid_token";
}

interface ResolvedPaths {
  basePath: string;
  login: string;
  callback: string;
  logout: string;
  session: string;
  backchannel: string;
}

const BFF_PATH_KEYS = [
  "login",
  "callback",
  "logout",
  "session",
  "backchannel",
] as const;

function resolvePaths(
  paths: HonoBffPaths = {},
  options: { backchannelMounted: boolean },
): ResolvedPaths {
  const basePath = (paths.basePath ?? "/auth").replace(/\/+$/, "");
  const resolved: ResolvedPaths = {
    basePath,
    login: paths.login ?? "/auth/login",
    callback: paths.callback ?? "/auth/callback",
    logout: paths.logout ?? "/auth/logout",
    session: paths.session ?? "/auth/session",
    backchannel: paths.backchannel ?? "/auth/backchannel",
  };
  if (basePath === "") return resolved;
  const stray = BFF_PATH_KEYS.filter(
    (key) => key !== "backchannel" || options.backchannelMounted,
  )
    .filter((key) => !resolved[key].startsWith(`${basePath}/`))
    .map((key) => `${key} ("${resolved[key]}")`);
  if (stray.length > 0) {
    throw new Error(
      `HonoBff paths must sit under paths.basePath "${basePath}", but ` +
        `${stray.join(", ")} ${stray.length === 1 ? "does" : "do"} not. ` +
        `routes() strips the base to mount each handler while ` +
        `loginContinuation() and the session probe's logoutUrl hand out the ` +
        `unstripped paths, so a stray path is served at one URL and ` +
        `advertised at another. Move it under "${basePath}/", or set ` +
        `paths.basePath to "" to mount every path verbatim.`,
    );
  }
  return resolved;
}

function sessionCookieName(opts: HonoBffCookieOptions | undefined): string {
  return resolveCookieName({
    name: opts?.name,
    base: "oauth2_session",
    attributes: resolvePrefixConstrainedAttributes(opts),
    consequence: "the session would silently never persist",
  });
}

interface ResolvedCsrf {
  headerName: string;
  headerValue?: string;
}

function resolveCsrf(opt: HonoBffCsrfOptions | undefined): ResolvedCsrf | null {
  assertOptionsObject(opt, "csrf");
  if (opt?.enabled === false) return null;
  return {
    headerName: (opt?.headerName ?? "x-csrf").toLowerCase(),
    headerValue: opt?.headerValue,
  };
}

const BFF_RESERVED_AUTHORIZE_PARAMS = ["response_mode"];

const RESERVED_AUTHORIZE_PARAMS = [
  ...CLIENT_OWNED_AUTHORIZE_PARAMS.filter((name) => name !== "scope"),
  ...BFF_RESERVED_AUTHORIZE_PARAMS,
];

interface ResolvedExtraAuthorizeParams {
  fixed: Record<string, string>;
  forwarded: readonly string[];
  maxAge: number | undefined;
  scopeForwarded: boolean;
}

const AUTH_TIME_LEEWAY_SECONDS = 60;
const MAX_AGE_ZERO_WINDOW_SECONDS = 600;

function pinnedMaxAge(fixed: Record<string, string>): number | undefined {
  let strictest: number | undefined;
  for (const [name, value] of Object.entries(fixed)) {
    if (name.toLowerCase() !== "max_age" || value === "") continue;
    const seconds = Number(value);
    if (!/^\d+$/.test(value) || !Number.isSafeInteger(seconds)) {
      throw new Error(
        `extraParams pins ${JSON.stringify(name)} to ${JSON.stringify(value)}, ` +
          "which is not a non-negative integer number of seconds. The " +
          "authorization server refuses such a max_age, and the callback " +
          "could not check the ID token's auth_time against it.",
      );
    }
    strictest =
      strictest === undefined ? seconds : Math.min(strictest, seconds);
  }
  return strictest;
}

const MAX_RECORDED_SESSION_ID_LENGTH = 512;

function recordingAuthenticationControls(
  storage: AuthRequestStorage,
  controls: Pick<
    AuthRequestRecord,
    "maxAge" | "scopeForwarded" | "replacesSession"
  >,
): AuthRequestStorage {
  withTake(storage);
  return {
    get: storage.get.bind(storage),
    set: (state, value) => storage.set(state, { ...value, ...controls }),
    take: storage.take.bind(storage),
    delete: storage.delete.bind(storage),
    clear: storage.clear.bind(storage),
  };
}

function recordedAuthenticationControls(recorded: {
  maxAge?: unknown;
  scopeForwarded?: unknown;
}): { maxAge: number | undefined; scopeForwarded: boolean } {
  const { maxAge } = recorded;
  const scopeForwarded = recorded.scopeForwarded !== false;
  if (maxAge === null) return { maxAge: undefined, scopeForwarded };
  if (
    typeof maxAge === "number" &&
    Number.isSafeInteger(maxAge) &&
    maxAge >= 0
  ) {
    return { maxAge, scopeForwarded };
  }
  throw new CallbackRefusal({
    error: "login_required",
    error_description:
      "the pending authorization request recorded a max_age that is not a " +
      "non-negative integer, so the ID token's auth_time could not be checked",
  });
}

class CallbackRefusal extends Error {
  readonly refusal: BffCallbackError;

  constructor(refusal: BffCallbackError) {
    super(refusal.error_description);
    this.refusal = refusal;
  }
}

function authTimeShortfall(
  claims: unknown,
  maxAge: number,
  now: number,
): string | undefined {
  const authTime =
    typeof claims === "object" && claims !== null
      ? (claims as { auth_time?: unknown }).auth_time
      : undefined;
  if (typeof authTime !== "number" || !Number.isFinite(authTime)) {
    return "the ID token has no auth_time, which the max_age this sign-in requested requires";
  }
  const age = Math.floor(now / 1000) - authTime;
  if (age < -AUTH_TIME_LEEWAY_SECONDS) {
    return "the ID token's auth_time is in the future";
  }
  // max_age=0 asks for a sign-in during this request, which lives at most
  // MAX_AGE_ZERO_WINDOW_SECONDS; an older auth_time shows the issuer reused a
  // session.
  const limit = maxAge === 0 ? MAX_AGE_ZERO_WINDOW_SECONDS : maxAge;
  if (age > limit + AUTH_TIME_LEEWAY_SECONDS) {
    return "the ID token's auth_time is older than the max_age this sign-in requested";
  }
  return undefined;
}

function assertUsableAuthorizeParamName(name: string, option: string): void {
  const refusal = authorizeParamNameRefusal(name);
  if (refusal === "malformed") {
    throw new Error(
      `${option} may not use ${JSON.stringify(name)} as an ` +
        "authorize-parameter name: a name is letters, digits, `_` and `-` " +
        "only, the names the client accepts at sign-in. A blank name " +
        "addresses nothing at the authorization server, and a server may " +
        `fold a dot, a space or a bracket onto "_" or trim padding — " state" ` +
        "would slip past the reserved list below while reading as a name on " +
        "that list. Splitting a list out of an environment variable without " +
        "trimming is the usual source.",
    );
  }
  const folded = name.toLowerCase();
  const reserved =
    (refusal === "owned" && folded !== "scope") ||
    BFF_RESERVED_AUTHORIZE_PARAMS.includes(folded);
  if (!reserved) return;
  throw new Error(
    `${option} may not name the authorize parameter "${name}". The login ` +
      `flow reserves ${RESERVED_AUTHORIZE_PARAMS.join(", ")}, and must be ` +
      "the only source of their values: one supplied from outside it would " +
      "variously redirect the authorization code, break the PKCE binding " +
      "the token exchange depends on, unpick the state the login-state " +
      "cookie commits to, move the authorization response off the callback " +
      "URL, pass off replay protection nothing verifies, or supersede the " +
      "parameters beside it. None of them has a supported override.",
  );
}

function resolveExtraAuthorizeParams(
  options: HonoBffOptions,
): ResolvedExtraAuthorizeParams {
  const fixed = Object.freeze({ ...options.extraParams });
  const forwarded = Object.freeze([...(options.forwardedParams ?? [])]);
  const pinnedByFoldedName = new Map<string, string>();
  for (const name of Object.keys(fixed)) {
    assertUsableAuthorizeParamName(name, "extraParams");
    if (name.toLowerCase() === "scope" && options.scope !== undefined) {
      throw new Error(
        `extraParams may not set ${JSON.stringify(name)} while ` +
          "HonoBffOptions.scope is set: both fix the scope every authorize " +
          "request carries, so which one a sign-in should send would be " +
          "ambiguous. The two are compared case-insensitively, since an " +
          "authorization server that folds parameter-name case would read " +
          "them as one parameter. Keep HonoBffOptions.scope, which is also " +
          "the value the login flow records as the scope it requested.",
      );
    }
    pinnedByFoldedName.set(name.toLowerCase(), name);
  }
  for (const name of forwarded) {
    assertUsableAuthorizeParamName(name, "forwardedParams");
    if (["acr_values", "max_age"].includes(name.toLowerCase())) {
      throw new Error(
        `forwardedParams may not name the authentication control "${name}"; ` +
          "pin it in extraParams so the server chooses the assurance and freshness requirements.",
      );
    }
    const pinned = pinnedByFoldedName.get(name.toLowerCase());
    if (pinned !== undefined) {
      throw new Error(
        `forwardedParams may not list "${name}" while extraParams sets ` +
          `"${pinned}": one pins the value every authorize request carries ` +
          "and the other lets the browser choose it, so which value a " +
          "sign-in should send would be ambiguous. The two are compared " +
          "case-insensitively, since an authorization server that folds " +
          "parameter-name case would read them as one parameter. Keep the " +
          "fixed value in extraParams, or list the name in forwardedParams " +
          "alone.",
      );
    }
  }
  return {
    fixed,
    forwarded,
    maxAge: pinnedMaxAge(fixed),
    scopeForwarded: forwarded.some((name) => name.toLowerCase() === "scope"),
  };
}

interface RequestAuthorizeParams {
  scope?: string;
  prompt?: string;
  extraParams?: Record<string, string>;
}

function authorizeParamsForRequest(
  resolved: ResolvedExtraAuthorizeParams,
  requestParams: URLSearchParams,
): RequestAuthorizeParams {
  const entries = Object.entries(resolved.fixed);
  for (const name of resolved.forwarded) {
    const value = requestParams.get(name);
    if (value !== null) entries.push([name, value]);
  }
  const resolvedParams: RequestAuthorizeParams = {};
  const extraEntries: [string, string][] = [];
  for (const [name, value] of entries) {
    const folded = name.toLowerCase();
    if (folded === "scope") resolvedParams.scope = value || undefined;
    else if (folded === "prompt") resolvedParams.prompt = value;
    else extraEntries.push([name, value]);
  }
  if (extraEntries.length > 0) {
    resolvedParams.extraParams = Object.fromEntries(extraEntries);
  }
  return resolvedParams;
}

function cookieOpts(
  opts: HonoBffCookieOptions | undefined,
  maxAgeSeconds: number | undefined,
) {
  const { secure, path, domain } = resolvePrefixConstrainedAttributes(opts);
  return {
    path,
    secure,
    httpOnly: opts?.httpOnly ?? true,
    sameSite: (opts?.sameSite ?? "Lax") as "Lax" | "Strict" | "None",
    domain,
    ...(maxAgeSeconds === undefined ? {} : { maxAge: maxAgeSeconds }),
  };
}

// RFC 6265 §6.1 only guarantees 4096 bytes per cookie, attributes included.
const MAX_SESSION_COOKIE_NAME_VALUE_BYTES = 3900;

const stringClaim = (value: unknown): string | undefined =>
  typeof value === "string" ? value : undefined;
const MAX_COOKIE_MAX_AGE_SECONDS = 400 * 24 * 60 * 60;
const MAX_SESSION_MAX_AGE_MS = MAX_COOKIE_MAX_AGE_SECONDS * 1000;

function positiveSeconds(value: number, field: string): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(
      `${field} must be a positive number of seconds, got ${value}.`,
    );
  }
  if (value > MAX_COOKIE_MAX_AGE_SECONDS) {
    throw new Error(
      `${field} must not exceed 400 days (${MAX_COOKIE_MAX_AGE_SECONDS} ` +
        `seconds), got ${value}. Browsers cap cookie lifetimes there, so a ` +
        "larger value would fail when the cookie is written, not here.",
    );
  }
  return value;
}

function positiveMs(value: number, field: string): number {
  if (!Number.isFinite(value) || value <= 0) {
    throw new Error(
      `${field} must be a positive number of milliseconds, got ${value}.`,
    );
  }
  if (value > MAX_SESSION_MAX_AGE_MS) {
    throw new Error(
      `${field} must not exceed 400 days (${MAX_SESSION_MAX_AGE_MS} ` +
        `milliseconds), got ${value}. Browsers cap cookie lifetimes there, so ` +
        "a larger value would fail when the cookie is written, not here.",
    );
  }
  return value;
}

const LOGIN_STATE_BASE_NAME = "oauth2_login_state";
const DEFAULT_LOGIN_STATE_TTL_MS = 10 * 60 * 1000;
const MAX_PENDING_LOGIN_STATES = 3;
const LOGIN_STATE_SEPARATOR = ".";
const LOGIN_STATE_SESSION_PREFIX = "s";

interface LoginState {
  hashes: string[];
  session?: string;
}

function encodeRecordedSession(cookieValue: string): string {
  return (
    LOGIN_STATE_SESSION_PREFIX +
    encodeBase64Url(new TextEncoder().encode(cookieValue))
  );
}

function decodeRecordedSession(part: string): string | undefined {
  try {
    const cookieValue = new TextDecoder("utf-8", { fatal: true }).decode(
      decodeBase64Url(part.slice(LOGIN_STATE_SESSION_PREFIX.length)),
    );
    return cookieValue.length > 0 &&
      cookieValue.length <= MAX_RECORDED_SESSION_ID_LENGTH
      ? cookieValue
      : undefined;
  } catch {
    return undefined;
  }
}

function loginStateCookieName(opts: HonoBffCookieOptions | undefined): string {
  return resolveCookieName({
    name: undefined,
    base: LOGIN_STATE_BASE_NAME,
    attributes: resolvePrefixConstrainedAttributes(opts),
    consequence: "every sign-in would fail at the callback",
  });
}

function loginStateCookieOpts(
  opts: HonoBffCookieOptions | undefined,
  maxAgeSeconds?: number,
) {
  const { secure, path, domain } = resolvePrefixConstrainedAttributes(opts);
  return {
    path,
    secure,
    httpOnly: true,
    sameSite: "Lax" as const,
    ...(domain ? { domain } : {}),
    ...(maxAgeSeconds === undefined ? {} : { maxAge: maxAgeSeconds }),
  };
}

const MISSING_SESSION_STORE =
  "HonoBff requires options.sessionStore. Pass EncryptedCookieSessionStore " +
  "to keep sessions in an encrypted cookie any instance can read (sign-out " +
  "cannot revoke a copied cookie), a " +
  "SessionStore over a database or cache every instance shares, or " +
  "MemorySessionStore for a single process, tests and local development.";

const MISSING_AUTH_REQUEST_STORAGE =
  "HonoBff requires options.authRequestStorage. Pass " +
  "EncryptedCookieAuthRequestStorage to keep pending sign-ins in an " +
  "encrypted cookie any instance can read, an AuthRequestStorageFactory " +
  "over storage every instance shares, or MemoryAuthRequestStorageFactory " +
  "for a single process, tests and local development.";

function assertStoresConfigured(options: Partial<HonoBffOptions>): void {
  const missing = [
    ...(options.sessionStore ? [] : [MISSING_SESSION_STORE]),
    ...(options.authRequestStorage ? [] : [MISSING_AUTH_REQUEST_STORAGE]),
  ];
  if (missing.length > 0) throw new TypeError(missing.join(" "));
  if (typeof options.authRequestStorage?.forRequest !== "function") {
    throw new TypeError(
      "HonoBff options.authRequestStorage must be an " +
        "AuthRequestStorageFactory, an object whose forRequest(c) returns the " +
        "storage for that request. Wrap an AuthRequestStorage that needs no " +
        "request context as { forRequest: () => storage }.",
    );
  }
}

const AUTHORIZATION_RESPONSE_ERRORS: ReadonlySet<string> = new Set([
  "invalid_request",
  "unauthorized_client",
  "access_denied",
  "unsupported_response_type",
  "invalid_scope",
  "server_error",
  "temporarily_unavailable",
  "invalid_target",
  "interaction_required",
  "login_required",
  "account_selection_required",
  "consent_required",
  "invalid_request_uri",
  "invalid_request_object",
  "request_not_supported",
  "request_uri_not_supported",
  "registration_not_supported",
]);

const AUTHORIZATION_REFUSED = "the authorization server refused the sign-in";

/**
 * Backend-for-Frontend adapter for Hono. Construct once per app, mount
 * `routes()` under `/auth`, and use `attachToken()` as middleware on
 * protected API routes. Apps that own their login surface (a custom sign-in
 * form, create-account, forgot-password) call `loginContinuation()` to hand
 * back to the OAuth2 flow after authenticating a user.
 */
export class HonoBff {
  readonly #options: HonoBffOptions;
  readonly #client: DirectClient;
  readonly #store: SessionStore;
  readonly #paths: ResolvedPaths;
  readonly #cookieName: string;
  readonly #loginStateCookieName: string;
  readonly #loginStateTtlMs: number;
  readonly #sessionMaxAgeMs: number;
  readonly #cookieMaxAgeSeconds: number | undefined;
  #warnedLogoutIsLocalOnly = false;
  readonly #sessionMode: "own" | "shared";
  readonly #csrf: ResolvedCsrf | null;
  readonly #extraAuthorizeParams: ResolvedExtraAuthorizeParams;
  readonly #maxReturnToLength: number;
  readonly #refreshes = new Map<string, Promise<RefreshOutcome>>();
  readonly #rotatedCookies: RotatedCookies | undefined;
  readonly #clock: Clock;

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
    assertStoresConfigured(options);
    if (options.client.usesDpop) {
      throw new TypeError(
        "HonoBff needs a client without the `dpop` option: the browser never holds the BFF's tokens, so the session cookie already constrains who can use them, and the BFF sends its tokens as bearer tokens.",
      );
    }
    if (!CLIENTS_WITH_ID_TOKEN_KEYS.has(options.client)) {
      throw new TypeError(
        "HonoBff signs users in with ID tokens, which must be verified: build its client with `issuer`, or with `endpoints.jwks` or `idTokenKeys` and `expectedIssuer`.",
      );
    }
    this.#options = options;
    this.#client = options.client;
    this.#store = options.sessionStore;
    this.#paths = resolvePaths(options.paths, {
      backchannelMounted: options.backchannelLogout !== undefined,
    });
    this.#cookieName = sessionCookieName(options.cookie);
    this.#loginStateCookieName = loginStateCookieName(options.cookie);
    this.#loginStateTtlMs =
      options.loginStateTtlMs ?? DEFAULT_LOGIN_STATE_TTL_MS;
    this.#sessionMode = options.sessionMode ?? "own";
    this.#csrf = resolveCsrf(options.csrf);
    this.#extraAuthorizeParams = resolveExtraAuthorizeParams(options);
    this.#maxReturnToLength =
      options.maxReturnToLength ?? DEFAULT_MAX_RETURN_TO_LENGTH;
    if (
      this.#maxReturnToLength !== Infinity &&
      !(
        Number.isInteger(this.#maxReturnToLength) && this.#maxReturnToLength > 0
      )
    ) {
      throw new RangeError(
        "HonoBff maxReturnToLength must be a positive integer or Infinity, " +
          `got ${this.#maxReturnToLength}.`,
      );
    }

    const sessionMaxAgeMs = positiveMs(
      options.sessionMaxAgeMs ?? DEFAULT_SESSION_MAX_AGE_MS,
      "sessionMaxAgeMs",
    );
    this.#sessionMaxAgeMs = sessionMaxAgeMs;
    if (this.#sessionMode === "shared") {
      const maxAge = options.cookie?.maxAge;
      this.#cookieMaxAgeSeconds =
        maxAge === undefined || maxAge === "session"
          ? undefined
          : positiveSeconds(maxAge, "cookie.maxAge");
    } else {
      const configuredMaxAge =
        options.cookie?.maxAge ?? Math.ceil(sessionMaxAgeMs / 1000);
      this.#cookieMaxAgeSeconds =
        configuredMaxAge === "session"
          ? undefined
          : positiveSeconds(configuredMaxAge, "cookie.maxAge");
      if (this.#cookieMaxAgeSeconds !== undefined) {
        const storeMaxAgeMs = sessionStoreMaxAgeMs(this.#store);
        const sessionSeconds = Math.ceil(
          Math.max(sessionMaxAgeMs, storeMaxAgeMs ?? 0) / 1000,
        );
        if (this.#cookieMaxAgeSeconds < sessionSeconds) {
          const cookieSource =
            options.cookie?.maxAge !== undefined
              ? `cookie.maxAge (${this.#cookieMaxAgeSeconds}s)`
              : `the session cookie's Max-Age (${this.#cookieMaxAgeSeconds}s, ` +
                "taken from sessionMaxAgeMs)";
          const storeDrivesIt = (storeMaxAgeMs ?? 0) > sessionMaxAgeMs;
          const remedy = storeDrivesIt
            ? `Set sessionMaxAgeMs to ${sessionSeconds * 1000} so it matches ` +
              "the session store's maxAgeMs, or lower that maxAgeMs to match " +
              "the lifetime you want."
            : "Raise cookie.maxAge, lower sessionMaxAgeMs (and the " +
              'store\'s maxAgeMs) to match, or pass cookie.maxAge: "session" ' +
              "for a deliberately ephemeral cookie.";
          throw new Error(
            `${cookieSource} is shorter than the session lifetime ` +
              `(${sessionSeconds}s): the browser drops the cookie while the ` +
              "session stays active and listed, so the user is signed out " +
              `with no way to reach the session they still have. ${remedy}`,
          );
        }
      }
    }

    this.#clock = options.clock ?? systemClock;
    this.#rotatedCookies = rotatedCookies(
      options.rotatedCookieGrace,
      this.#clock,
    );

    if (options.backchannelLogout?.maxBodyBytes !== undefined) {
      assertMaxBodyBytes(
        options.backchannelLogout.maxBodyBytes,
        "backchannelLogout.maxBodyBytes",
      );
    }

    if (options.backchannelLogout && !supportsBackchannelLogout(this.#store)) {
      throw new Error(
        "backchannelLogout requires a SessionStore that implements " +
          "destroyByLogout() (a stateful store). The stateless " +
          "EncryptedCookieSessionStore cannot enumerate sessions.",
      );
    }
  }

  /**
   * Cookie name used for the session cookie. Read-only; configured via
   * {@link HonoBffOptions.cookie}.
   */
  get cookieName(): string {
    return this.#cookieName;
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
    return this.#loginStateCookieName;
  }

  /**
   * The CSRF header name required on credentialed requests, or `undefined`
   * when CSRF is disabled. Useful in tests that seed a session and then call a
   * protected route — they must send `{ [bff.csrfHeaderName!]: "1" }` alongside
   * the cookie. The shipped `BffClient` / React adapter send it
   * automatically in real apps.
   */
  get csrfHeaderName(): string | undefined {
    return this.#csrf?.headerName;
  }

  /**
   * The underlying session store. Exposed primarily for testing helpers
   * (e.g. seeding a session directly without driving the login flow);
   * production code should not reach in here.
   */
  get sessionStore(): SessionStore {
    return this.#store;
  }

  /** The time source this BFF reads, from {@linkcode HonoBffOptions.clock}. */
  get clock(): Clock {
    return this.#clock;
  }

  #hasSessionCookie(c: Context): boolean {
    return readCookie(c, this.#cookieName) !== undefined;
  }

  #cookieOptions() {
    return cookieOpts(this.#options.cookie, this.#cookieMaxAgeSeconds);
  }

  #isBeyondSessionMaxAge(data: SessionData): boolean {
    if (this.#sessionMode !== "own") return false;
    const { createdAt } = data;
    if (!Number.isFinite(createdAt) || createdAt <= 0) return false;
    return this.#clock.now() - createdAt > this.#sessionMaxAgeMs;
  }

  async #readLiveSession(
    c: Context,
    cookieValue: string,
  ): Promise<SessionData | null> {
    const data = await this.#store.read(cookieValue);
    if (!data) return null;
    if (!this.#isBeyondSessionMaxAge(data)) return data;
    await this.#destroySession(cookieValue);
    deleteCookie(c, this.#cookieName, this.#cookieOptions());
    return null;
  }

  #authRequestStorage(c: Context): AuthRequestStorage {
    const storage = this.#options.authRequestStorage.forRequest(c);
    if (!storage) {
      throw new TypeError(
        "HonoBff options.authRequestStorage.forRequest(c) returned no storage.",
      );
    }
    return storage;
  }

  #noStore(c: Context): void {
    c.header("Cache-Control", "no-store");
    c.header("Vary", "Cookie");
  }

  #loginState(c: Context): LoginState {
    const value = readCookie(c, this.#loginStateCookieName);
    const state: LoginState = { hashes: [] };
    if (!value) return state;
    for (const part of value.split(LOGIN_STATE_SEPARATOR)) {
      if (part.startsWith(LOGIN_STATE_SESSION_PREFIX)) {
        const session = decodeRecordedSession(part);
        if (session !== undefined) state.session = session;
      } else if (part.length > 0) {
        state.hashes.push(part);
      }
    }
    return state;
  }

  #recordsSessionForPendingSignIns(cookieValue: string): boolean {
    return (
      this.#sessionMode === "own" &&
      !(this.#store instanceof EncryptedCookieSessionStore) &&
      this.#cookieOptions().sameSite.toLowerCase() === "strict" &&
      this.#cookieMaxAgeSeconds !== undefined &&
      cookieValue.length <= MAX_RECORDED_SESSION_ID_LENGTH
    );
  }

  #followRecordedSession(
    c: Context,
    previous: string,
    successor: string,
  ): void {
    const loginState = this.#loginState(c);
    if (loginState.session !== previous) return;
    this.#writeLoginState(c, {
      hashes: loginState.hashes,
      session: this.#recordsSessionForPendingSignIns(successor)
        ? successor
        : undefined,
    });
  }

  #sessionCookieTooLarge(
    cookieValue: string,
  ): SessionCookieTooLargeError | undefined {
    const size =
      this.#cookieName.length + 1 + encodeURIComponent(cookieValue).length;
    return size > MAX_SESSION_COOKIE_NAME_VALUE_BYTES
      ? new SessionCookieTooLargeError(
          size,
          MAX_SESSION_COOKIE_NAME_VALUE_BYTES,
        )
      : undefined;
  }

  #writeLoginState(c: Context, { hashes, session }: LoginState): void {
    if (hashes.length === 0) {
      deleteCookie(
        c,
        this.#loginStateCookieName,
        loginStateCookieOpts(this.#options.cookie),
      );
      return;
    }
    const parts = hashes.slice(-MAX_PENDING_LOGIN_STATES);
    if (session !== undefined) parts.push(encodeRecordedSession(session));
    setCookie(
      c,
      this.#loginStateCookieName,
      parts.join(LOGIN_STATE_SEPARATOR),
      loginStateCookieOpts(
        this.#options.cookie,
        Math.ceil(this.#loginStateTtlMs / 1000),
      ),
    );
  }

  #safeReturnTo(value: string | null | undefined): string {
    return safeReturnTo(value, this.#options.defaultReturnTo ?? "/", {
      maxLength: this.#maxReturnToLength,
    });
  }

  #appOrigin(c: Context): string {
    const resolved = this.#options.resolveOrigin?.(c);
    if (resolved !== undefined) return resolved;
    const configured = this.#options.deriveRedirectUri
      ? undefined
      : this.#client.redirectUri;
    return new URL(configured ?? c.req.url).origin;
  }

  #derivedRedirectUri(
    c: Context,
    origin: string | undefined,
  ): string | undefined {
    if (!this.#options.deriveRedirectUri) return undefined;
    const base = origin ?? new URL(c.req.url).origin;
    return new URL(this.#paths.callback, base).toString();
  }

  #csrfHeaderOk(c: Context): boolean {
    if (!this.#csrf) return true;
    const value = c.req.header(this.#csrf.headerName);
    if (this.#csrf.headerValue !== undefined) {
      return value === this.#csrf.headerValue;
    }
    return typeof value === "string" && value.length > 0;
  }

  #sameOriginOk(c: Context): boolean {
    const fetchSite = c.req.header("sec-fetch-site");
    if (fetchSite) return fetchSite === "same-origin" || fetchSite === "none";
    const targets = [new URL(c.req.url).origin, this.#appOrigin(c)];
    const check = (val: string | undefined): boolean | undefined => {
      if (!val) return undefined;
      try {
        return targets.includes(new URL(val).origin);
      } catch {
        return false;
      }
    };
    const fromOrigin = check(c.req.header("origin"));
    if (fromOrigin !== undefined) return fromOrigin;
    const fromReferer = check(c.req.header("referer"));
    if (fromReferer !== undefined) return fromReferer;
    return false;
  }

  #csrfReject(c: Context): Response {
    return c.json(
      {
        error: "csrf_validation_failed",
        error_description:
          "Missing or invalid CSRF header on a credentialed request.",
      },
      403,
    );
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
    const p = this.#pathsRelative();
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
    return computeLoginContinuation(returnTo, {
      authorizeEndpoint: this.#client.authorizationEndpoint,
      loginPath: this.#paths.login,
      defaultReturnTo: this.#options.defaultReturnTo,
      maxReturnToLength: this.#maxReturnToLength,
    });
  }

  #pathsRelative(): ResolvedPaths {
    const { basePath } = this.#paths;
    const strip = (p: string) =>
      basePath && p.startsWith(`${basePath}/`) ? p.slice(basePath.length) : p;
    return {
      basePath,
      login: strip(this.#paths.login),
      callback: strip(this.#paths.callback),
      logout: strip(this.#paths.logout),
      session: strip(this.#paths.session),
      backchannel: strip(this.#paths.backchannel),
    };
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
    return async (c) => {
      this.#noStore(c);
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      const returnTo = this.#safeReturnTo(c.req.query("return_to"));
      const origin = this.#options.resolveOrigin?.(c);
      const requested = authorizeParamsForRequest(
        this.#extraAuthorizeParams,
        new URL(c.req.url).searchParams,
      );
      const { url, state } = await this.#client
        .login({
          returnTo,
          scope: requested.scope ?? this.#options.scope,
          origin,
          prompt: requested.prompt,
          extraParams: requested.extraParams,
          redirectUri: this.#derivedRedirectUri(c, origin),
          authRequestStorage: recordingAuthenticationControls(
            this.#authRequestStorage(c),
            {
              maxAge: this.#extraAuthorizeParams.maxAge ?? null,
              scopeForwarded: this.#extraAuthorizeParams.scopeForwarded,
              ...(await this.#sessionToReplace(c)),
            },
          ),
        })
        .catch((error: unknown) => {
          throw toOAuth2Error(error);
        });
      const loginState = this.#loginState(c);
      this.#writeLoginState(c, {
        ...loginState,
        hashes: [...loginState.hashes, await sha256Hash(state)],
      });
      return c.redirect(url);
    };
  }

  /**
   * Callback handler — checks the response's `iss` (RFC 9207), requires the
   * login-state cookie to vouch for the returned `state`, then exchanges the
   * code and opens a session.
   */
  callbackHandler(): Handler {
    return async (c) => {
      this.#noStore(c);
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      const params = new URL(c.req.url).searchParams;

      const fail = (error: BffCallbackError) =>
        this.#options.onCallbackError
          ? this.#options.onCallbackError(c, error)
          : c.json(
              {
                error: error.error,
                error_description: error.error_description,
              },
              400,
            );

      const issuerRefusal = await this.#issuerRefusal(c, params);
      if (issuerRefusal) return await fail(issuerRefusal);

      const refused = params.get("error");
      if (refused) {
        return await fail({
          error: AUTHORIZATION_RESPONSE_ERRORS.has(refused)
            ? refused
            : "invalid_request",
          error_description: AUTHORIZATION_REFUSED,
        });
      }

      const code = params.get("code");
      const state = params.get("state");
      if (!code || !state) {
        return await fail({
          error: "invalid_request",
          error_description: "missing code/state",
        });
      }

      const loginState = this.#loginState(c);
      const matched = timingSafeMatchIndex(
        loginState.hashes,
        await sha256Hash(state),
      );
      if (matched === undefined) {
        return await fail({
          error: "invalid_request",
          error_description: "state was not started in this browser",
        });
      }
      const stillPending = loginState.hashes.filter(
        (_, index) => index !== matched,
      );
      let recordedSession = loginState.session;

      try {
        const origin = this.#options.resolveOrigin?.(c);
        const exchanged = await this.#client.exchangeAuthorizationCode(
          code,
          state,
          {
            origin,
            redirectUri: this.#derivedRedirectUri(c, origin),
            authRequestStorage: this.#authRequestStorage(c),
          },
        );
        const { tokens, refreshToken, returnTo, raw } = exchanged;

        let user: UserInfoClaims | null = null;
        let sid: string | undefined;
        let sub: string | undefined;
        let iss: string | undefined;
        const idToken = (raw as { id_token?: string }).id_token;
        const { maxAge, scopeForwarded } =
          exchanged.maxAge === undefined
            ? this.#extraAuthorizeParams
            : recordedAuthenticationControls(exchanged);
        if (maxAge !== undefined && (idToken || scopeForwarded)) {
          let claims: unknown;
          try {
            claims = idToken ? this.#client.decodeIdToken(idToken) : undefined;
          } catch {
            claims = undefined;
          }
          const shortfall = authTimeShortfall(
            claims,
            maxAge,
            this.#clock.now(),
          );
          if (shortfall) {
            throw new CallbackRefusal({
              error: "login_required",
              error_description: shortfall,
            });
          }
        }
        if (idToken) {
          try {
            const claims = this.#client.decodeIdToken(idToken);
            user = claims;
            const claimSid = (claims as { sid?: unknown }).sid;
            if (typeof claimSid === "string") sid = claimSid;
            if (typeof claims.sub === "string") sub = claims.sub;
            if (typeof claims.iss === "string") iss = claims.iss;
          } catch {
            user = null;
          }
        }
        if (this.#options.resolveUser) {
          user = await this.#options.resolveUser(tokens, user);
        }

        const now = this.#clock.now();
        const data: SessionData = {
          tokens,
          refreshToken,
          user,
          sid,
          sub,
          iss,
          createdAt: now,
          updatedAt: now,
        };
        const inbound = readCookie(c, this.#cookieName);
        const existing = this.#sessionMode === "shared" ? inbound : undefined;
        if (!existing) {
          const replaced = new Set([
            inbound,
            exchanged.replacesSession?.expose(),
            this.#sessionMode === "own" ? loginState.session : undefined,
          ]);
          for (const cookieValue of replaced) {
            if (cookieValue) await this.#destroySession(cookieValue);
          }
          recordedSession = undefined;
        }
        const cookieValue = existing
          ? await this.#store.update(existing, data)
          : await this.#store.create(data);
        if (cookieValue !== existing) {
          const tooLarge = this.#sessionCookieTooLarge(cookieValue);
          if (tooLarge) {
            if (!existing) await this.#destroySession(cookieValue);
            throw tooLarge;
          }
          setCookie(c, this.#cookieName, cookieValue, this.#cookieOptions());
        }
        if (!existing && this.#recordsSessionForPendingSignIns(cookieValue)) {
          recordedSession = cookieValue;
        }

        this.#writeLoginState(c, {
          hashes: stillPending,
          session: recordedSession,
        });
        return c.redirect(this.#safeReturnTo(returnTo));
      } catch (cause) {
        this.#writeLoginState(c, {
          hashes: stillPending,
          session: recordedSession,
        });
        if (cause instanceof CallbackRefusal) return await fail(cause.refusal);
        if (cause instanceof SessionCookieTooLargeError) {
          return await fail({
            error: "server_error",
            error_description: "the session is too large to store in a cookie",
            cause,
          });
        }
        return await fail({
          error: "invalid_grant",
          error_description: "code exchange failed",
          cause,
        });
      }
    };
  }

  async #issuerRefusal(
    c: Context,
    params: URLSearchParams,
  ): Promise<BffCallbackError | undefined> {
    try {
      await this.#client.verifyAuthorizationResponseIssuer(params, {
        origin: this.#options.resolveOrigin?.(c),
      });
      return undefined;
    } catch (cause) {
      if (isIssuerRefusal(cause)) {
        return {
          error: "invalid_request",
          error_description: cause.message,
          cause,
        };
      }
      const unreachable =
        isOAuth2Error(cause) &&
        cause.extensions.error === "temporarily_unavailable";
      return {
        error: unreachable ? "temporarily_unavailable" : "server_error",
        error_description:
          "the authorization response issuer could not be checked",
        cause,
      };
    }
  }

  /**
   * Logout handler — revokes the refresh token and clears the session cookie.
   * A `GET` answers `302 Found`; any other method answers `303 See Other`, so
   * the browser follows with a `GET`.
   */
  logoutHandler(): Handler {
    return async (c) => {
      this.#noStore(c);
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      const cookieValue = readCookie(c, this.#cookieName);
      if (cookieValue && this.#csrf) {
        const ok =
          c.req.method === "GET"
            ? this.#sameOriginOk(c)
            : this.#csrfHeaderOk(c);
        if (!ok) return this.#csrfReject(c);
      }
      let idToken: Secret | undefined;
      if (cookieValue) {
        const data = await this.#store.read(cookieValue);
        idToken = data?.tokens?.idToken;
        if (data?.refreshToken) {
          try {
            await this.#client.revoke(data.refreshToken, {
              tokenTypeHint: "refresh_token",
            });
          } catch {
            // best-effort
          }
        }
        await this.#destroySession(cookieValue);
        deleteCookie(c, this.#cookieName, this.#cookieOptions());
      }

      const returnTo = this.#safeReturnTo(c.req.query("return_to"));
      const status = c.req.method === "GET" ? 302 : 303;

      if (this.#options.rpInitiatedLogout) {
        const endSession = this.#client.endSessionEndpoint;
        if (endSession) {
          const origin = this.#appOrigin(c);
          const url = new URL(endSession, origin);
          if (idToken) url.searchParams.set("id_token_hint", idToken.expose());
          url.searchParams.set("client_id", this.#client.clientId);
          url.searchParams.set(
            "post_logout_redirect_uri",
            new URL(returnTo, origin).toString(),
          );
          return c.redirect(url.toString(), status);
        }
        this.#warnLogoutIsLocalOnly();
      }

      return c.redirect(returnTo, status);
    };
  }

  #warnLogoutIsLocalOnly(): void {
    if (this.#warnedLogoutIsLocalOnly) return;
    this.#warnedLogoutIsLocalOnly = true;
    console.warn(
      "[@udibo/oauth2] rpInitiatedLogout is enabled but no end_session " +
        "endpoint is known, so logout only clears this app's session — the " +
        "identity provider's stays alive and the next sign-in will be " +
        "silent. Give the client an `issuer` so discovery can find the " +
        "endpoint, or add `endpoints.endSession` explicitly.",
    );
  }

  /**
   * Session probe — returns `{ isAuthenticated, user }`, plus
   * `sessionExpiresIn` (seconds until the access token expires, or `null`) and
   * `logoutUrl` when signed in. Never returns tokens.
   */
  sessionHandler(): Handler {
    return async (c) => {
      this.#noStore(c);
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      const cookieValue = readCookie(c, this.#cookieName);
      if (!cookieValue) {
        return c.json({ isAuthenticated: false, user: null });
      }
      if (this.#csrf && !this.#csrfHeaderOk(c)) return this.#csrfReject(c);
      const data = await this.#readLiveSession(c, cookieValue);
      if (!data) {
        return c.json({ isAuthenticated: false, user: null });
      }
      return c.json(this.#signedInState(data));
    };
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
    const cookieValue = readCookie(c, this.#cookieName);
    const data = cookieValue
      ? await this.#readLiveSession(c, cookieValue)
      : null;
    if (!data) {
      return {
        isAuthenticated: false,
        user: null,
        sessionExpiresIn: null,
        logoutUrl: null,
      };
    }
    return this.#signedInState(data);
  }

  #signedInState(data: SessionData): SessionState {
    const expiresAt = finiteExpiry(data.tokens.accessTokenExpiresAt);
    return {
      isAuthenticated: true,
      user: data.user ?? null,
      sessionExpiresIn:
        expiresAt !== undefined
          ? Math.max(0, Math.round((expiresAt - this.#clock.now()) / 1000))
          : null,
      logoutUrl: this.#paths.logout,
    };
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
    return async (c) => {
      c.header("Cache-Control", "no-store");
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      const opts = this.#options.backchannelLogout;
      if (!opts) return c.json({ error: "not_supported" }, 400);

      let logoutToken: string | undefined;
      try {
        const form = c.req.raw.bodyUsed
          ? await c.req.formData()
          : await this.#readBackchannelForm(c, opts);
        if (!form) {
          return c.json(
            {
              error: "invalid_request",
              error_description: "request body is too large",
            },
            400,
          );
        }
        logoutToken = form.get("logout_token")?.toString();
      } catch {
        logoutToken = undefined;
      }
      if (!logoutToken) {
        return c.json(
          {
            error: "invalid_request",
            error_description: "missing logout_token",
          },
          400,
        );
      }

      let subject: BackchannelLogoutSubject | null;
      try {
        subject = opts.verifyLogoutToken
          ? await opts.verifyLogoutToken(logoutToken)
          : await this.#client.verifyLogoutToken(logoutToken);
      } catch {
        subject = null;
      }
      if (
        !subject ||
        (subject.sub === undefined && subject.sid === undefined)
      ) {
        return c.json(
          {
            error: "invalid_request",
            error_description: "invalid logout_token",
          },
          400,
        );
      }

      if (!supportsBackchannelLogout(this.#store)) {
        return c.json({ error: "not_supported" }, 400);
      }
      const refused = opts.replayStore
        ? await this.#spendLogoutToken(logoutToken, opts.replayStore)
        : undefined;
      if (refused) {
        return c.json(
          { error: "invalid_request", error_description: refused },
          400,
        );
      }
      await this.#store.destroyByLogout({ sub: subject.sub, sid: subject.sid });
      return c.body(null, 200);
    };
  }

  /**
   * Spends a verified logout_token's `jti` until its `exp`: why it is
   * refused, or `undefined` when it was not spent before.
   */
  async #spendLogoutToken(
    logoutToken: string,
    replayStore: DpopReplayStore,
  ): Promise<string | undefined> {
    let claims: Record<string, unknown>;
    try {
      claims = this.#client.decodeIdToken(logoutToken);
    } catch {
      return "invalid logout_token";
    }
    const { jti, exp } = claims;
    const expiresAt = typeof exp === "number" ? new Date(exp * 1000) : null;
    if (
      typeof jti !== "string" ||
      jti === "" ||
      !expiresAt ||
      Number.isNaN(expiresAt.getTime())
    ) {
      return "invalid logout_token";
    }
    return (await replayStore.spend(`logout-token:${jti}`, expiresAt))
      ? undefined
      : "logout_token already used";
  }

  async #readBackchannelForm(
    c: Context,
    opts: HonoBffBackchannelOptions,
  ): Promise<FormData | null> {
    const bytes = await readBoundedBody(
      c.req.raw,
      opts.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES,
    );
    if (!bytes) return null;
    return await new Response(bytes, {
      headers: { "content-type": c.req.header("content-type") ?? "" },
    }).formData();
  }

  async #resolveSessionEntry(c: Context): Promise<SessionResolution> {
    const cookieValue = readCookie(c, this.#cookieName);
    if (!cookieValue) return { status: "anonymous" };
    const data = await this.#readLiveSession(c, cookieValue);
    if (!data) return { status: "anonymous" };

    const skew = (this.#options.refreshSkewSeconds ?? 30) * 1000;
    const expiresAt = finiteExpiry(data.tokens.accessTokenExpiresAt);
    const needsRefresh =
      expiresAt !== undefined ? expiresAt - skew < this.#clock.now() : false;
    if (!needsRefresh || !data.refreshToken) {
      return { status: "active", entry: { cookieValue, data } };
    }

    const outcome = await this.#refreshSessionEntry(c, { cookieValue, data });
    if (outcome.status === "refreshed") {
      return { status: "active", entry: outcome.entry };
    }
    return outcome.status === "unavailable"
      ? { status: "unavailable" }
      : { status: "anonymous" };
  }

  #temporarilyUnavailable(c: Context): Response {
    return this.#errorResponse(
      c,
      new TemporarilyUnavailableError("token refresh temporarily unavailable", {
        status: 502,
      }),
    );
  }

  async #refreshSessionEntry(
    c: Context,
    entry: SessionEntry,
  ): Promise<RefreshOutcome> {
    const outcome = await this.#sharedRefresh(
      entry,
      this.#options.resolveOrigin?.(c),
    );
    if (outcome.status === "refreshed") {
      if (outcome.entry.cookieValue !== entry.cookieValue) {
        const tooLarge = this.#sessionCookieTooLarge(outcome.entry.cookieValue);
        if (tooLarge) {
          deleteCookie(c, this.#cookieName, this.#cookieOptions());
          throw tooLarge;
        }
        setCookie(
          c,
          this.#cookieName,
          outcome.entry.cookieValue,
          this.#cookieOptions(),
        );
        this.#followRecordedSession(
          c,
          entry.cookieValue,
          outcome.entry.cookieValue,
        );
      }
    } else if (outcome.status === "revoked") {
      deleteCookie(c, this.#cookieName, this.#cookieOptions());
    }
    return outcome;
  }

  #sharedRefresh(
    entry: SessionEntry,
    origin: string | undefined,
  ): Promise<RefreshOutcome> {
    const inFlight = this.#refreshes.get(entry.cookieValue);
    if (inFlight) return inFlight;
    const pending = this.#refreshUnlessReplaced(entry, origin).finally(() => {
      this.#refreshes.delete(entry.cookieValue);
    });
    this.#refreshes.set(entry.cookieValue, pending);
    return pending;
  }

  async #refreshUnlessReplaced(
    entry: SessionEntry,
    origin: string | undefined,
  ): Promise<RefreshOutcome> {
    const memo = this.#rotatedCookies;
    if (!memo) return await this.#lockedRefresh(entry, origin);
    let latest = entry.cookieValue;
    for (let hop = 0; hop < MAX_ROTATED_COOKIE_HOPS; hop++) {
      const next = await memo.successor(latest);
      if (next === undefined) break;
      latest = next;
    }
    if (latest !== entry.cookieValue) {
      try {
        const data = await this.#store.read(latest);
        return data
          ? { status: "refreshed", entry: { cookieValue: latest, data } }
          : { status: "revoked" };
      } catch {
        return { status: "unavailable" };
      }
    }
    const pending = await memo.start(entry.cookieValue);
    let successor: string | undefined;
    try {
      const outcome = await this.#lockedRefresh(entry, origin);
      if (
        outcome.status === "refreshed" &&
        outcome.entry.cookieValue !== entry.cookieValue
      ) {
        successor = outcome.entry.cookieValue;
      }
      return outcome;
    } finally {
      await memo.finish(pending, successor);
    }
  }

  async #sessionToReplace(
    c: Context,
  ): Promise<Pick<AuthRequestRecord, "replacesSession">> {
    if (this.#sessionMode !== "own") return {};
    if (this.#store instanceof EncryptedCookieSessionStore) return {};
    const inbound = readCookie(c, this.#cookieName);
    if (!inbound || inbound.length > MAX_RECORDED_SESSION_ID_LENGTH) return {};
    try {
      return (await this.#store.read(inbound))
        ? { replacesSession: new Secret(inbound) }
        : {};
    } catch {
      return { replacesSession: new Secret(inbound) };
    }
  }

  async #destroySession(cookieValue: string): Promise<void> {
    await this.#rotatedCookies?.forget(cookieValue);
    await this.#store.destroy(cookieValue);
  }

  async #lockedRefresh(
    entry: SessionEntry,
    origin: string | undefined,
  ): Promise<RefreshOutcome> {
    const store = this.#store;
    if (!supportsRefreshLock(store)) {
      return await this.#exchangeRefresh(entry, origin);
    }
    const { cookieValue } = entry;
    try {
      return await store.withRefreshLock(
        cookieValue,
        async (lease?: RefreshLease): Promise<RefreshOutcome> => {
          const current = await store.read(cookieValue);
          if (!current) return { status: "revoked" };
          if (refreshedSince(entry.data, current)) {
            return {
              status: "refreshed",
              entry: { cookieValue, data: current },
            };
          }
          return await this.#exchangeRefresh(
            { cookieValue, data: current },
            origin,
            lease,
          );
        },
      );
    } catch {
      return { status: "unavailable" };
    }
  }

  #assertSameIdTokenSubject(data: SessionData, idToken: Secret): void {
    const sub = data.sub ?? data.user?.sub;
    if (sub === undefined) return;
    const claims = this.#client.decodeIdToken(idToken.expose());
    if (
      claims.sub !== sub ||
      (data.iss !== undefined && claims.iss !== data.iss)
    ) {
      throw new ServerError(
        "the refreshed id_token names another issuer or subject than the session's",
      );
    }
  }

  #heldIdTokenClaims(idToken: Secret): UserInfoClaims | undefined {
    try {
      return this.#client.decodeIdToken(idToken.expose());
    } catch {
      return undefined;
    }
  }

  async #exchangeRefresh(
    entry: SessionEntry,
    origin: string | undefined,
    lease?: RefreshLease,
  ): Promise<RefreshOutcome> {
    const { cookieValue, data } = entry;
    const refreshToken = data.refreshToken;
    if (!refreshToken) return { status: "unavailable" };
    try {
      const result = await this.#client.exchangeRefreshToken(refreshToken, {
        origin,
        ...(data.tokens?.idToken ? { idToken: data.tokens.idToken } : {}),
      });
      const earlierIdToken = data.tokens?.idToken;
      if (!earlierIdToken && result.tokens.idToken) {
        this.#assertSameIdTokenSubject(data, result.tokens.idToken);
      }
      const held =
        earlierIdToken && (data.sub === undefined || data.iss === undefined)
          ? this.#heldIdTokenClaims(earlierIdToken)
          : undefined;
      const refreshed: SessionData = {
        tokens:
          result.tokens.idToken === undefined && earlierIdToken
            ? { ...result.tokens, idToken: earlierIdToken }
            : result.tokens,
        refreshToken: result.refreshToken ?? refreshToken,
        user: data.user,
        sid: data.sid,
        sub: data.sub ?? stringClaim(held?.sub),
        iss: data.iss ?? stringClaim(held?.iss),
        createdAt: data.createdAt,
        updatedAt: this.#clock.now(),
      };
      const newCookieValue = lease
        ? await lease.update(refreshed)
        : await this.#store.update(cookieValue, refreshed);
      return {
        status: "refreshed",
        entry: { cookieValue: newCookieValue, data: refreshed },
      };
    } catch (error) {
      if (!isRevokedGrant(error)) return { status: "unavailable" };
      const current = await this.#store.read(cookieValue);
      if (current && !sameSecret(current.refreshToken, refreshToken)) {
        return { status: "refreshed", entry: { cookieValue, data: current } };
      }
      if (!lease) {
        await this.#destroySession(cookieValue);
        return { status: "revoked" };
      }
      if (current && !(await lease.destroy(refreshToken))) {
        return await this.#afterRefusedDestroy(cookieValue, refreshToken);
      }
      await this.#rotatedCookies?.forget(cookieValue);
      return { status: "revoked" };
    }
  }

  async #afterRefusedDestroy(
    cookieValue: string,
    refreshToken: Secret,
  ): Promise<RefreshOutcome> {
    const current = await this.#store.read(cookieValue);
    if (!current) return { status: "revoked" };
    if (!sameSecret(current.refreshToken, refreshToken)) {
      return { status: "refreshed", entry: { cookieValue, data: current } };
    }
    return { status: "unavailable" };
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
    return async (c, next) => {
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      const inboundAuth = c.req.header("Authorization") ?? "";
      if (/^bearer\s+\S/i.test(inboundAuth)) {
        await next();
        return;
      }
      if (this.#csrf && this.#hasSessionCookie(c) && !this.#csrfHeaderOk(c)) {
        return this.#csrfReject(c);
      }
      const resolution = await this.#resolveSessionEntry(c);
      if (resolution.status === "unavailable") {
        return this.#temporarilyUnavailable(c);
      }
      if (resolution.status !== "active") {
        await next();
        return;
      }
      const headers = new Headers(c.req.raw.headers);
      headers.set(
        "Authorization",
        `Bearer ${resolution.entry.data.tokens.accessToken.expose()}`,
      );
      c.req.raw = inboundRequestWithHeaders(c.req.raw, headers);
      await next();
    };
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
        const inboundAuth = c.req.header("Authorization") ?? "";
        const hasBearer = /^bearer\s+\S/i.test(inboundAuth);

        if (
          !hasBearer &&
          this.#csrf &&
          this.#hasSessionCookie(c) &&
          !this.#csrfHeaderOk(c)
        ) {
          return this.#csrfReject(c);
        }

        let authRequest: Request;
        if (hasBearer) {
          authRequest = c.req.raw;
        } else {
          const resolution = await this.#resolveSessionEntry(c);
          if (resolution.status === "unavailable") {
            return this.#temporarilyUnavailable(c);
          }
          if (resolution.status === "active") {
            const headers = new Headers(c.req.raw.headers);
            headers.set(
              "Authorization",
              `Bearer ${resolution.entry.data.tokens.accessToken.expose()}`,
            );
            authRequest = new Request(c.req.raw.url, { headers });
          } else {
            authRequest = new Request(c.req.raw.url);
          }
        }
        const ctx = await resourceServer.authenticate(authRequest, scope);
        c.set(OAUTH2_CONTEXT_KEY, ctx);
        await next();
      } catch (error) {
        if (error instanceof SessionCookieTooLargeError) throw error;
        return respondInContext(c, resourceServer.handleAuthError(error));
      }
    };
  }

  #errorResponse(c: Context, error: OAuth2Error): Response {
    if (error.status === 401) {
      c.header(
        "WWW-Authenticate",
        `Bearer error="${error.extensions.error ?? "invalid_token"}"`,
      );
    }
    return c.json(
      {
        error: error.extensions.error,
        error_description: error.message,
      },
      error.status as ContentfulStatusCode,
    );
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
    const base = new URL(target);
    const allowedHeaders = resolveForwardHeaders(
      options.forwardHeaders,
      this.#csrf?.headerName,
    );
    const fetchImpl = options.fetch ?? defaultFetch;
    const retryOn401 = options.retryOn401 ?? true;
    const mountPrefix = (options.stripPrefix ?? "").endsWith("/")
      ? options.stripPrefix!.slice(0, -1)
      : (options.stripPrefix ?? "");

    return async (c) => {
      if (honoHostEndsInDot(c))
        return c.json({ error: "invalid_request" }, 400);
      if (this.#csrf && this.#hasSessionCookie(c) && !this.#csrfHeaderOk(c)) {
        return this.#csrfReject(c);
      }

      let url: URL;
      try {
        url = resolveProxyUrl(base, c.req.url, options.stripPrefix);
      } catch {
        return this.#errorResponse(
          c,
          new InvalidRequestError("invalid proxy path"),
        );
      }

      const resolution = await this.#resolveSessionEntry(c);
      if (resolution.status === "unavailable") {
        return this.#temporarilyUnavailable(c);
      }
      if (resolution.status !== "active") {
        return this.#errorResponse(
          c,
          new InvalidTokenError("no active session"),
        );
      }
      const entry = resolution.entry;

      const body = c.req.raw.body;
      const send = (
        accessToken: string,
        requestBody: ReadableStream<Uint8Array> | null,
      ): Promise<Response> => {
        const init: RequestInit & { duplex?: "half" } = {
          method: c.req.method,
          headers: buildUpstreamHeaders(
            c.req.raw.headers,
            allowedHeaders,
            accessToken,
          ),
          body: requestBody,
          redirect: "manual",
        };
        if (requestBody) init.duplex = "half";
        return fetchImpl(url, init);
      };

      let response: Response;
      try {
        response = await send(entry.data.tokens.accessToken.expose(), body);
      } catch (cause) {
        return this.#errorResponse(
          c,
          new TemporarilyUnavailableError("upstream request failed", {
            status: 502,
            cause,
          }),
        );
      }

      const canRetry =
        retryOn401 && body === null && entry.data.refreshToken !== undefined;
      if (canRetry && isInvalidTokenChallenge(response)) {
        await response.body?.cancel();
        const outcome = await this.#refreshSessionEntry(c, entry);
        if (outcome.status === "revoked") {
          return this.#errorResponse(
            c,
            new InvalidTokenError("session refresh failed"),
          );
        }
        if (outcome.status === "unavailable") {
          return this.#temporarilyUnavailable(c);
        }
        try {
          response = await send(
            outcome.entry.data.tokens.accessToken.expose(),
            null,
          );
        } catch (cause) {
          return this.#errorResponse(
            c,
            new TemporarilyUnavailableError("upstream request failed", {
              status: 502,
              cause,
            }),
          );
        }
      }

      const downstream = response.body;
      const init = {
        status: response.status as StatusCode,
        headers: buildDownstreamHeaders(response, {
          upstreamUrl: url,
          base,
          mountPrefix,
        }),
      };
      return downstream === null
        ? c.body(null, init)
        : c.body(downstream, {
            ...init,
            status: response.status as ContentfulStatusCode,
          });
    };
  }
}

function assertOptionsObject(value: unknown, name: string): void {
  if (value !== undefined && (typeof value !== "object" || value === null)) {
    throw new TypeError(
      `${name} must be an options object; pass { enabled: false } to turn it off`,
    );
  }
}

function finiteExpiry(expiresAt: unknown): number | undefined {
  return typeof expiresAt === "number" && Number.isFinite(expiresAt)
    ? expiresAt
    : undefined;
}
