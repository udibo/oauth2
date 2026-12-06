/**
 * Hono adapter for the core {@link ResourceServer}.
 *
 * Provides middleware and accessors that let a Hono app authenticate
 * requests against an OAuth2 authorization server. The core server
 * implementation is framework-agnostic; this adapter is the only place that
 * knows about `Context` and middleware wiring.
 *
 * @example
 * ```ts
 * import { Hono } from "hono";
 * import {
 *   HonoResourceServer,
 *   type HonoResourceServerVariables,
 * } from "@udibo/oauth2/hono/resource-server";
 *
 * const resourceServer = new HonoResourceServer({
 *   resolve: () => ({ services: { tokenService } }),
 * });
 * const app = new Hono<{
 *   Variables: HonoResourceServerVariables<{ client: Client; user: User }>;
 * }>();
 *
 * app.use("/api/*", resourceServer.protect());
 * app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));
 * ```
 *
 * @module
 */

import type { ResourceServerOptions } from "../../server/resource-server.ts";
import type { Context, MiddlewareHandler } from "hono";
import type { OAuth2Types } from "../../models/types.ts";

import type { Client } from "../../models/client.ts";
import { Scope } from "../../models/scope.ts";
import {
  type AuthenticatedContext,
  ResourceServer,
} from "../../server/resource-server.ts";

import type { RequireConditions } from "../../models/authorization.ts";
import {
  authenticateHonoRequest,
  createProtectMiddleware,
  createRequireMiddleware,
  createRequireScopeMiddleware,
  readContext,
} from "./_common.ts";

export {
  type HonoResourceServerVariables,
  OAUTH2_CONTEXT_KEY,
} from "./_common.ts";

/** The implementation behind {@linkcode HonoResourceServer}. */
class HonoResourceServerClass<
  App extends OAuth2Types,
> extends ResourceServer<App> {
  /**
   * Returns a Hono middleware that validates the bearer token.
   *
   * On success, sets the authenticated context at `c.get("@udibo/oauth2")`
   * (typed via {@link HonoResourceServerVariables}) and calls `next()`. On
   * failure, returns an error response, with a `WWW-Authenticate` challenge
   * (RFC 6750 Section 3) on a 401 or 403, or rethrows when `throwOnError` is
   * set.
   */
  protect(requiredScope?: string): MiddlewareHandler {
    return createProtectMiddleware(
      this,
      requiredScope === undefined ? undefined : new Scope(requiredScope),
    );
  }

  /**
   * Returns a Hono middleware that asserts the **already-authenticated**
   * request carries `requiredScope`, **without** re-validating the token.
   *
   * Mount it downstream of {@link protect} (or a BFF `protect`, which sets the
   * same context) when one authenticated mount exposes routes needing
   * different scopes — e.g. `read` on GETs, `write` on mutations — that a
   * single `protect(scope)` can't express. It reads the context `protect`
   * already populated and checks the scope in memory, so unlike a second
   * `protect(scope)` it performs no token lookup. On insufficient scope it
   * returns the same RFC 6750 `insufficient_scope` response (403 with a
   * `WWW-Authenticate` header) as `protect`.
   *
   * @example
   * ```ts
   * app.use("/api/*", resourceServer.protect()); // authenticate once
   * app.get("/api/items", resourceServer.requireScope("read"), list);
   * app.post("/api/items", resourceServer.requireScope("write"), create);
   * ```
   */
  requireScope(requiredScope: string): MiddlewareHandler {
    return createRequireScopeMiddleware(
      this,
      "HonoResourceServer",
      new Scope(requiredScope),
    );
  }

  /**
   * Middleware asserting the already-authenticated request satisfies every
   * condition — AND semantics across keys, arrays mean all-of (see
   * {@linkcode RequireConditions}). Scope failures answer the RFC 6750
   * `insufficient_scope` challenge exactly as {@linkcode requireScope} does;
   * permission, role, and organization failures answer a plain 403. Mount a
   * {@linkcode protect} first — this middleware does not validate the token.
   *
   * @example
   * ```ts
   * app.use("/api/*", resourceServer.protect());
   * app.post(
   *   "/api/posts",
   *   resourceServer.require({
   *     scope: new Scope("posts:write"),
   *     permission: ["posts:write"],
   *   }),
   *   create,
   * );
   * ```
   */
  require(conditions: RequireConditions): MiddlewareHandler {
    return createRequireMiddleware(this, "HonoResourceServer", conditions);
  }

  /**
   * Authenticates a Hono {@link Context} or a raw {@link Request} manually,
   * for handlers that want to authenticate inline instead of using
   * {@link protect} as middleware. Throws on failure — pair with
   * {@link ResourceServer.handleAuthError} to convert to a response.
   *
   * A request whose URL names another host than its `Host` header is refused
   * with a 400 `invalid_request` error. Pass the {@link Context} where you have
   * one: only from it can the `@hono/node-server` request target be read, so
   * only then is an absolute-form target sent with no `Host` header refused
   * too. A raw {@link Request} gets the `Host` comparison alone.
   */
  override authenticate(
    c: Context | Request,
    requiredScope?: Scope,
  ): Promise<AuthenticatedContext<App>> {
    return authenticateHonoRequest(this, c, requiredScope);
  }

  /** Typed accessor for the authenticated OAuth2 context. */
  getContext(c: Context): AuthenticatedContext<App> {
    return readContext<App>(c, "HonoResourceServer");
  }
}
/**
 * The constructor of {@linkcode HonoResourceServer}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface HonoResourceServerConstructor {
  /**
   * Builds a {@linkcode HonoResourceServer} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <App extends OAuth2Types = never>(
    options: ResourceServerOptions<App>,
  ): HonoResourceServer<App>;
  /**
   * Builds a {@linkcode HonoResourceServer}, inferring the client and user types from the
   * services in `options`.
   */
  new <C extends Client, U>(
    options: ResourceServerOptions<{ client: C; user: U }>,
  ): HonoResourceServer<{ client: C; user: U }>;
  /** The prototype every {@linkcode HonoResourceServer} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: HonoResourceServer<any>;
}

/**
 * Hono-specific wrapper around {@link ResourceServer}. Construction options
 * are identical to the core server; the subclass only adds Hono middleware
 * helpers.
 *
 * `protect` refuses a request whose URL names another host than its `Host`
 * header, as an absolute-form request target does, with `400
 * invalid_request` before `resolve` runs; `authenticate` throws it. Under
 * `@hono/node-server` it also refuses an absolute-form target that arrives
 * with no `Host` header; a request built in process, such as
 * `app.request("/path")`, is not refused. The scheme is never compared, and
 * a middleware that rebuilds `c.req.raw` with a public URL must set its
 * `Host` header to the same host.
 */
export const HonoResourceServer: HonoResourceServerConstructor =
  HonoResourceServerClass;
/** A {@linkcode HonoResourceServer} instance, typed for the application's `{ client; user }` types. */
export type HonoResourceServer<App extends OAuth2Types> =
  HonoResourceServerClass<App>;
