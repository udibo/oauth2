/**
 * Thin, optional Hono route factory over {@link IdentityService} for the
 * **password-credential** flows.
 *
 * `honoIdentityRoutes(service, opts)` mounts exactly five POST endpoints —
 * `/signup`, `/signin`, `/password/reset-request`, `/password/reset`, and
 * `/email/verify` — by delegating to the service's methods. It is deliberately
 * **not** an opinionated framework: the service methods are the real API, and
 * this just wires the password path to routes for apps that want them mounted
 * (the `IdentityService` stays usable directly from your own
 * routes/loaders/actions).
 *
 * **Scope — password path only, by design.** The other flows are intentionally
 * *not* mounted here, because their safe wiring carries app-owned policy the
 * factory can't guess. Drive them by calling the service methods from your own
 * handlers, as each guide shows:
 * - **MFA** (enroll / confirm / verify / disable / regenerate, via `MfaService`):
 *   *when* a challenge is required, where the pending challenge state lives, and
 *   the cookie shape are all yours — see `docs/guides/add-mfa.md`.
 * - **Passwordless** (`requestSignInLink` / `consumeSignInLink`,
 *   `requestSignInCode` / `verifySignInCode`): the enumeration-safe response
 *   shape, whether `rate_limited` is swallowed, and IP throttling are yours —
 *   see `docs/guides/passwordless.md`.
 * - **Social / OIDC** (start / callback, via `@udibo/oauth2/identity/external`):
 *   transient `state`/PKCE custody and the account-resolution/linking policy
 *   (where the account-takeover bugs live) are yours — see
 *   `docs/guides/social-sign-in.md`.
 *
 * Session creation stays in your app: the `signup`/`signin` routes call your
 * `onAuthenticated(c, user)` hook on success, where you mint your session and
 * return a `Response` (e.g. a redirect via `bff.loginContinuation`). Omit the
 * hook to leave those two routes unmounted. `/email/verify` reads your session
 * through the `sessionUserId(c)` option and is mounted only when you pass it.
 *
 * Accepts JSON or form-encoded bodies. Responses are simple JSON
 * (`{ ok: true }` / `{ error }`); render your own UI around them. Because a
 * form-encoded POST is exactly what a cross-site page can forge, the routes
 * refuse requests a browser reports as cross-site — see
 * {@link HonoIdentityOptions.csrf}.
 *
 * @module
 */

import { Hono } from "hono";
import type { Context, Handler, MiddlewareHandler } from "hono";

import {
  type IdentityErrorCode,
  identityErrorStatus,
  isIdentityError,
} from "../../identity/errors.ts";
import type { IdentityService, IdentityUser } from "../../identity/service.ts";
import { honoHostEndsInDot } from "./_common.ts";
import {
  assertMaxBodyBytes,
  DEFAULT_MAX_BODY_BYTES,
  readBoundedBody,
} from "../../utils/_body.ts";

/** Paths for the routes mounted by {@link honoIdentityRoutes}. */
export interface HonoIdentityPaths {
  /** `POST` sign-up. Default `/signup`. */
  signUp?: string;
  /** `POST` sign-in. Default `/signin`. */
  signIn?: string;
  /** `POST` password-reset request (enumeration-safe). Default `/password/reset-request`. */
  requestPasswordReset?: string;
  /** `POST` password reset (consume token). Default `/password/reset`. */
  resetPassword?: string;
  /**
   * `POST` email verification (consume token), mounted only with
   * {@link HonoIdentityOptions.sessionUserId}. Default `/email/verify`.
   */
  verifyEmail?: string;
}

/**
 * Tunes the same-origin guard {@link honoIdentityRoutes} mounts by default.
 */
export interface HonoIdentityCsrfOptions {
  /**
   * Set `false` to turn the guard off entirely, only when something in front
   * of these routes already stops cross-site requests. Defaults to `true`.
   */
  enabled?: boolean;
  /**
   * Additional origins allowed to post to these routes, as exact
   * `scheme://host[:port]` strings (e.g. `"https://app.example.com"`). Use it
   * when the page holding your sign-in form is served from a different origin
   * than the routes. The origin serving the routes is always allowed.
   */
  allowedOrigins?: string[];
}

/** Options for {@link honoIdentityRoutes}. */
export interface HonoIdentityOptions<U extends IdentityUser> {
  /**
   * Cross-site request protection, **on by default**. These routes carry no
   * token of their own, so the guard reads what the browser states about the
   * request: a `Sec-Fetch-Site` of `same-origin`/`none` passes, any other value
   * is refused unless `Origin` is in
   * {@link HonoIdentityCsrfOptions.allowedOrigins}, and browsers too old to
   * send it fall back to matching `Origin` against that list or the request's
   * own origin. That fallback also accepts an `https` page on the routes' own
   * host when the routes see an `http` URL behind a TLS-terminating proxy, and
   * refuses an `http` page when they see an `https` one. A request with neither header
   * — curl, a server-side call, a native app — passes, since cross-site request
   * forgery needs a browser.
   *
   * Refusals get `403` `{ error: "forbidden_origin" }` before any handler runs.
   * Set {@link HonoIdentityCsrfOptions.allowedOrigins} for a legitimate
   * cross-origin caller, or {@link HonoIdentityCsrfOptions.enabled} `false`
   * to disable the guard when a proxy or an outer middleware already
   * terminates CSRF.
   */
  csrf?: HonoIdentityCsrfOptions;
  /**
   * The most bytes a route reads from a request body. Every route reads its
   * body before anyone is authenticated, so the cap bounds what an anonymous
   * request can make the server buffer. Bytes are counted as they arrive, so a
   * chunked body or an understated `Content-Length` cannot get past it. A
   * larger body is refused with `413` `{ error: "invalid_request" }` before
   * the service is called.
   *
   * When a middleware mounted before these routes has already read the body
   * (for example with `c.req.parseBody()`), the routes read Hono's parsed copy
   * and the cap does not apply, so that middleware needs its own limit.
   *
   * @default 65536
   * @throws {RangeError} From {@linkcode honoIdentityRoutes} when it is not a
   *   positive integer.
   */
  maxBodyBytes?: number;
  /**
   * Called after `signup`/`signin` authenticates a user. Your app owns what
   * happens next — create your session and return a `Response` (e.g. a redirect
   * via `bff.loginContinuation`). **Required to mount the signup/signin routes**;
   * omit it to mount only the stateless reset/verify routes.
   */
  onAuthenticated?: (
    c: Context,
    user: U,
    action: "signUp" | "signIn",
  ) => Response | Promise<Response>;
  /** Override the default paths. */
  paths?: HonoIdentityPaths;
  /**
   * Reads the id of the user your app has signed in on this request, or
   * `null`/`undefined` when there is no session. **Required to mount the
   * `/email/verify` route**, which passes it to
   * {@link IdentityService.verifyEmail}: a link verifies only for the account
   * it was minted for. A live link posted with no session answers `401`
   * `{ error: "sign_in_required" }`, and with another account's session `403`
   * `{ error: "wrong_account" }`; both leave the link unspent, so send the
   * person to sign in and post the same token again.
   *
   * @example
   * ```ts
   * import { honoIdentityRoutes } from "@udibo/oauth2/hono/identity";
   * import type { IdentityService } from "@udibo/oauth2/identity";
   * import type { Context } from "hono";
   *
   * declare const identity: IdentityService<{ id: string }>;
   * declare function readSession(c: Context): { userId: string } | undefined;
   *
   * honoIdentityRoutes(identity, {
   *   sessionUserId: (c) => readSession(c)?.userId,
   * });
   * ```
   */
  sessionUserId?: (
    c: Context,
  ) => string | null | undefined | Promise<string | null | undefined>;
}

function handle(fn: (c: Context) => Response | Promise<Response>): Handler {
  return async (c) => {
    try {
      return await fn(c);
    } catch (error) {
      if (error instanceof BodyTooLargeError) {
        return c.json({ error: "invalid_request" }, 413);
      }
      if (!isIdentityError(error)) throw error;
      if (error.retryAfterMs !== undefined) {
        c.header("Retry-After", String(Math.ceil(error.retryAfterMs / 1000)));
      }
      return c.json({ error: error.code }, identityErrorStatus(error.code));
    }
  };
}

const STRING_FIELDS = new Set(["password", "identifier", "email", "token"]);

class BodyTooLargeError extends Error {}

async function boundedBody(
  c: Context,
  maxBytes: number,
): Promise<Pick<Request, "json" | "formData">> {
  if (c.req.raw.bodyUsed) return c.req;
  const bytes = await readBoundedBody(c.req.raw, maxBytes).catch(
    () => new Uint8Array(),
  );
  if (!bytes) throw new BodyTooLargeError();
  return new Response(bytes, {
    headers: { "content-type": c.req.header("content-type") ?? "" },
  });
}

async function readBody(
  c: Context,
  maxBytes: number,
): Promise<Record<string, unknown>> {
  const contentType = c.req.header("content-type") ?? "";
  const source = await boundedBody(c, maxBytes);
  if (contentType.includes("application/json")) {
    try {
      const body = await source.json();
      if (typeof body !== "object" || body === null || Array.isArray(body)) {
        return {};
      }
      const out: Record<string, unknown> = {};
      for (const [key, value] of Object.entries(body)) {
        out[key] =
          STRING_FIELDS.has(key) && value !== null && value !== undefined
            ? String(value)
            : value;
      }
      return out;
    } catch {
      return {};
    }
  }
  try {
    const form = await source.formData();
    const out: Record<string, string> = {};
    for (const [key, value] of form) out[key] = String(value);
    return out;
  } catch {
    return {};
  }
}

const FORBIDDEN_ORIGIN: IdentityErrorCode = "forbidden_origin";
const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

function isOwnOrigin(origin: string, requestUrl: string): boolean {
  let originUrl: URL;
  try {
    originUrl = new URL(origin);
  } catch {
    return false;
  }
  const request = new URL(requestUrl);
  if (originUrl.host !== request.host) return false;
  return (
    originUrl.protocol === request.protocol ||
    (originUrl.protocol === "https:" && request.protocol === "http:")
  );
}

function isTrustedOrigin(c: Context, allowedOrigins: Set<string>): boolean {
  const origin = c.req.header("origin");
  const site = c.req.header("sec-fetch-site");
  if (site) {
    return (
      site === "same-origin" ||
      site === "none" ||
      (!!origin && allowedOrigins.has(origin))
    );
  }
  if (!origin) return true;
  return allowedOrigins.has(origin) || isOwnOrigin(origin, c.req.url);
}

function sameOriginGuard(options: HonoIdentityCsrfOptions): MiddlewareHandler {
  const allowedOrigins = new Set(options.allowedOrigins ?? []);
  return async (c, next) => {
    if (
      !SAFE_METHODS.has(c.req.method) &&
      !isTrustedOrigin(c, allowedOrigins)
    ) {
      return c.json(
        { error: FORBIDDEN_ORIGIN },
        identityErrorStatus(FORBIDDEN_ORIGIN),
      );
    }
    await next();
  };
}

/**
 * Build a Hono app mounting the password-credential endpoints
 * (`/signup`, `/signin`, `/password/reset-request`, `/password/reset`,
 * `/email/verify`) over `service`. `/signup` and `/signin` need
 * {@link HonoIdentityOptions.onAuthenticated}, and `/email/verify` needs
 * {@link HonoIdentityOptions.sessionUserId}. Mount it wherever you like, e.g.
 * `app.route("/auth", honoIdentityRoutes(service, …))`.
 *
 * A JSON body keeps each field's type except `password`, `identifier`, `email`,
 * and `token`, which are coerced to strings when present; on the sign-up route
 * every other field is passed to `service.signUp` as `profile`. A form-encoded
 * body is all strings.
 *
 * Every mounted route sits behind the same-origin guard described in
 * {@link HonoIdentityOptions.csrf}, which is on unless you pass
 * `csrf: { enabled: false }`.
 *
 * Every route answers `400` when the request's host name ends in `.`.
 *
 * Every route reads at most {@link HonoIdentityOptions.maxBodyBytes} of its
 * body and answers a larger one with `413`.
 *
 * Passwordless, MFA, and social are intentionally not mounted — see the module
 * doc for why and where to hand-wire each.
 *
 * @throws {RangeError} If `maxBodyBytes` is not a positive integer.
 * @throws {TypeError} If `csrf` is given and is not an options object.
 */
export function honoIdentityRoutes<U extends IdentityUser>(
  service: IdentityService<U>,
  options: HonoIdentityOptions<U> = {},
): Hono {
  const maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
  assertMaxBodyBytes(maxBodyBytes, "maxBodyBytes");
  const app = new Hono();
  const paths: Required<HonoIdentityPaths> = {
    signUp: "/signup",
    signIn: "/signin",
    requestPasswordReset: "/password/reset-request",
    resetPassword: "/password/reset",
    verifyEmail: "/email/verify",
    ...options.paths,
  };
  const { onAuthenticated, sessionUserId } = options;
  const csrf: unknown = options.csrf;
  if (csrf !== undefined && (typeof csrf !== "object" || csrf === null)) {
    throw new TypeError(
      "csrf must be an options object; pass { enabled: false } to turn it off",
    );
  }
  app.use("*", async (c, next) => {
    if (honoHostEndsInDot(c)) return c.json({ error: "invalid_request" }, 400);
    await next();
  });
  if (options.csrf?.enabled !== false) {
    app.use("*", sameOriginGuard(options.csrf ?? {}));
  }

  if (onAuthenticated) {
    app.post(
      paths.signUp,
      handle(async (c) => {
        const { password, ...profile } = await readBody(c, maxBodyBytes);
        if (typeof password !== "string" || !password) {
          return c.json({ error: "invalid_request" }, 400);
        }
        const user = await service.signUp({ password, profile });
        return await onAuthenticated(c, user, "signUp");
      }),
    );

    app.post(
      paths.signIn,
      handle(async (c) => {
        const body = await readBody(c, maxBodyBytes);
        const user = await service.signIn({
          identifier: String(body.identifier ?? ""),
          password: String(body.password ?? ""),
        });
        if (!user) return c.json({ error: "invalid_credentials" }, 401);
        return await onAuthenticated(c, user, "signIn");
      }),
    );
  }

  app.post(
    paths.requestPasswordReset,
    handle(async (c) => {
      const body = await readBody(c, maxBodyBytes);
      await service.requestPasswordReset(String(body.email ?? ""));
      return c.json({ ok: true });
    }),
  );

  app.post(
    paths.resetPassword,
    handle(async (c) => {
      const body = await readBody(c, maxBodyBytes);
      const result = await service.resetPassword({
        token: String(body.token ?? ""),
        password: String(body.password ?? ""),
      });
      return result
        ? c.json({ ok: true })
        : c.json({ error: "invalid_token" }, 400);
    }),
  );

  if (sessionUserId) {
    app.post(
      paths.verifyEmail,
      handle(async (c) => {
        const body = await readBody(c, maxBodyBytes);
        const result = await service.verifyEmail({
          token: String(body.token ?? ""),
          sessionUserId: (await sessionUserId(c)) ?? null,
        });
        switch (result.status) {
          case "success":
            return c.json({ ok: true, userId: result.userId });
          case "sign-in-required":
            return c.json({ error: "sign_in_required" }, 401);
          case "wrong-account":
            return c.json({ error: "wrong_account" }, 403);
          default:
            return c.json({ error: `token_${result.status}` }, 400);
        }
      }),
    );
  }

  return app;
}
