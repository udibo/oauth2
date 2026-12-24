/**
 * Internal helpers shared by the Hono adapters.
 *
 * Not part of the public API — use {@link HonoResourceServer} or
 * {@link HonoAuthorizationServer} instead. Only {@link OAUTH2_CONTEXT_KEY}
 * and {@link HonoResourceServerVariables} are re-exported publicly.
 *
 * @module
 */

import type { Context, MiddlewareHandler } from "hono";
import type { OAuth2Types } from "../../models/types.ts";

import {
  assertRequireConditions,
  type RequireConditions,
} from "../../models/authorization.ts";
import type { Scope } from "../../models/scope.ts";
import type { AuthenticatedContext } from "../../server/resource-server.ts";
import { ResourceServer } from "../../server/resource-server.ts";
import { assertRequestAuthority } from "../../utils/_request-authority.ts";

/**
 * Key under which the authenticated OAuth2 context is stored on the Hono
 * context. Namespaced to avoid collisions with other middleware.
 */
export const OAUTH2_CONTEXT_KEY = "@udibo/oauth2" as const;

/**
 * Variables shape to plug into `Hono<{ Variables: ... }>` so
 * `c.get("@udibo/oauth2")` / `server.getContext(c)` is typed.
 */
export interface HonoResourceServerVariables<App extends OAuth2Types> {
  /** The authenticated OAuth2 context set by the protect middleware. */
  [OAUTH2_CONTEXT_KEY]: AuthenticatedContext<App>;
}

/**
 * Answers with `response` while keeping the headers earlier middleware set on
 * `c`, such as the `Set-Cookie` a BFF sets when a refresh rotates or ends the
 * session. A middleware returning a bare `Response` would drop them.
 */
export function respondInContext(c: Context, response: Response): Response {
  return c.newResponse(response.body, response);
}

/**
 * Builds a Hono middleware that authenticates bearer tokens, stores the
 * authenticated context at {@link OAUTH2_CONTEXT_KEY}, and on failure returns
 * the server's auth error response.
 */
export function createProtectMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  requiredScope?: Scope,
): MiddlewareHandler {
  return async (c, next) => {
    try {
      assertHonoRequestAuthority(c);
      const ctx = await baseAuthenticate(server, c.req.raw, requiredScope);
      c.set(OAUTH2_CONTEXT_KEY, ctx);
      await next();
    } catch (error) {
      return respondInContext(c, server.handleAuthError(error));
    }
  };
}

/**
 * Builds a Hono middleware that asserts the **already-authenticated** request
 * (whose context a prior adapter or BFF `protect` set) carries
 * `requiredScope`, without re-validating the token. Shared by both adapter
 * classes' `requireScope` so the check and error stay identical to `protect`'s
 * scope enforcement. `adapterName` names the class in the "context missing"
 * developer error.
 */
export function createRequireScopeMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  adapterName: string,
  requiredScope: Scope,
): MiddlewareHandler {
  return async (c, next) => {
    const { scope } = readContext<App>(c, adapterName);
    try {
      server.assertScope(scope, requiredScope);
    } catch (error) {
      return respondInContext(c, server.handleAuthError(error));
    }
    await next();
  };
}

/**
 * Builds a Hono middleware that asserts the **already-authenticated** request
 * (whose context a prior `protect` set) satisfies `conditions`, without
 * re-validating the token. Shared by both adapter classes' `require` so the
 * checks and errors stay identical to {@link ResourceServer.assertAuthorized}.
 */
export function createRequireMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  adapterName: string,
  conditions: RequireConditions,
): MiddlewareHandler {
  assertRequireConditions(conditions);
  return async (c, next) => {
    const context = readContext<App>(c, adapterName);
    try {
      server.assertAuthorized(context, conditions);
    } catch (error) {
      return respondInContext(c, server.handleAuthError(error));
    }
    await next();
  };
}

/**
 * Authenticates a Hono {@link Context} or raw {@link Request} with the base
 * {@link ResourceServer.authenticate}, bypassing the adapters'
 * Context-accepting override.
 *
 * @throws {InvalidRequestError} When the request URL names another host than
 * the `Host` header.
 */
export async function authenticateHonoRequest<App extends OAuth2Types>(
  server: ResourceServer<App>,
  c: Context | Request,
  requiredScope?: Scope,
): Promise<AuthenticatedContext<App>> {
  const request = c instanceof Request ? c : c.req.raw;
  if (c instanceof Request) assertRequestAuthority(c);
  else assertHonoRequestAuthority(c);
  return await baseAuthenticate(server, request, requiredScope);
}

/**
 * {@linkcode assertRequestAuthority} for a Hono context, given the raw request
 * target when `@hono/node-server` exposes it as `c.env.incoming.url`.
 *
 * @throws {InvalidRequestError} When the request URL names another host than
 * the `Host` header, or a wire request's absolute-form target has no `Host`.
 */
export function assertHonoRequestAuthority(c: Context): void {
  assertRequestAuthority(c.req.raw, nodeServerTarget(c.env));
}

/**
 * Whether the request's URL or `Host` header names a host that ends in `.`, a
 * second spelling of the same host.
 */
export function honoHostEndsInDot(c: Context): boolean {
  return (
    new URL(c.req.url).hostname.endsWith(".") ||
    /(?:\.|%2e)(?=[:,\s]|$)/i.test(c.req.header("host") ?? "")
  );
}

function nodeServerTarget(env: unknown): string | undefined {
  if (typeof env !== "object" || env === null || !("incoming" in env)) {
    return undefined;
  }
  const { incoming } = env;
  if (typeof incoming !== "object" || incoming === null) return undefined;
  const url = (incoming as { url?: unknown }).url;
  return typeof url === "string" ? url : undefined;
}

// Base method on purpose: the Hono subclasses' override would recurse.
function baseAuthenticate<App extends OAuth2Types>(
  server: ResourceServer<App>,
  request: Request,
  requiredScope?: Scope,
): Promise<AuthenticatedContext<App>> {
  // oxlint-disable-next-line typescript/no-explicit-any
  const base: any = ResourceServer.prototype;
  return base.authenticate.call(server, request, requiredScope);
}

/**
 * Reads the authenticated OAuth2 context off the Hono context.
 *
 * @throws {Error} If no `protect` (the adapter's or the BFF's) middleware set
 * it first; the message names `adapterName`.
 */
export function readContext<App extends OAuth2Types>(
  c: Context,
  adapterName: string,
): AuthenticatedContext<App> {
  const ctx = c.get(OAUTH2_CONTEXT_KEY) as
    | AuthenticatedContext<App>
    | undefined;
  if (!ctx) {
    throw new Error(
      `OAuth2 context missing; ensure ${adapterName}.protect() middleware ` +
        `runs before this handler.`,
    );
  }
  return ctx;
}
