/**
 * Internal helpers shared by the Express adapters.
 *
 * Not part of the public API — use {@link ExpressResourceServer} or
 * {@link ExpressAuthorizationServer} instead. The structural request,
 * response and middleware types are re-exported publicly.
 *
 * @module
 */

import type { IncomingMessage, ServerResponse } from "node:http";
import type { OAuth2Types } from "../../models/types.ts";

import {
  assertRequireConditions,
  type RequireConditions,
} from "../../models/authorization.ts";
import type { Scope } from "../../models/scope.ts";
import { InvalidRequestError, isOAuth2Error } from "../../errors.ts";
import { oauth2ErrorResponse } from "../../server/_error-response.ts";
import type { AuthenticatedContext } from "../../server/resource-server.ts";
import { ResourceServer } from "../../server/resource-server.ts";
import {
  assertRequestAuthority,
  urlAuthorityMatchesHost,
} from "../../utils/_request-authority.ts";

/**
 * Key under which the authenticated OAuth2 context is stored on
 * `res.locals`. Namespaced to avoid collisions with other middleware.
 */
export const OAUTH2_CONTEXT_KEY = "@udibo/oauth2" as const;

/**
 * The parts of an Express request the adapters read. An Express 4 or 5
 * `Request` satisfies it, so handlers accept either without a dependency on
 * `express` or its types.
 */
export interface ExpressRequestLike extends IncomingMessage {
  /** The URL as received, before any mount path was stripped. */
  originalUrl?: string;
  /**
   * Express's scheme, which reads `X-Forwarded-Proto` under `trust proxy`.
   * Only an exact `https` makes the request URL `https`; anything else is
   * `http`.
   */
  protocol?: string;
  /**
   * Express's host name, which reads `X-Forwarded-Host` under `trust proxy`.
   * A request whose `hostname` differs from its `Host` header is refused.
   */
  hostname?: string;
  /** Whatever a body parser that already ran left behind. */
  body?: unknown;
}

/** The parts of an Express response the adapters write. */
export interface ExpressResponseLike extends ServerResponse {
  /** Express's per-request locals, where `protect` stores its context. */
  locals: Record<string, unknown>;
}

/** Express's `next`: call with no argument to continue, or with an error. */
export type ExpressNextFunction = (error?: unknown) => void;

/** A middleware or route handler Express can mount. */
export type ExpressMiddleware<
  Req extends ExpressRequestLike = ExpressRequestLike,
  Res extends ExpressResponseLike = ExpressResponseLike,
> = (req: Req, res: Res, next: ExpressNextFunction) => void;

/**
 * How {@link toFetchRequest} supplies the body: `stream` hands the core the
 * unread request stream, and refuses one a body parser already consumed;
 * `parsed` never drains the stream, re-encoding the single-valued fields of a
 * form body a parser left on `req.body` so a form-encoded bearer token still
 * reaches the core; a repeated or nested field is left out.
 */
export type BodySource = "stream" | "parsed";

const BODYLESS_METHODS = new Set(["GET", "HEAD"]);
const FORM_TYPE = "application/x-www-form-urlencoded";
// Read from the header because the URL parser drops the dot after an IPv4 address.
const DOTTED_HOST = /^[^/?#@\\]*(?:\.|%2e)(?::\d*)?$/;

/**
 * Builds the web {@link Request} the core servers read from an Express
 * request: the full original URL, every header as received, and the body as
 * `source` says.
 *
 * @throws {InvalidRequestError} When the host name in `Host` ends in `.`.
 * @throws {Error} When `Host` is missing, repeated, or not a plain host and
 * port, when `req.hostname` or the request target would give the URL another
 * host, when the target has a backslash or a `.` or `..` segment, which the
 * URL would read differently from the path Express routes on, or, with
 * `stream`, when a body parser already read the body.
 */
export function toFetchRequest(
  req: ExpressRequestLike,
  source: BodySource,
): Request {
  const method = req.method ?? "GET";
  const headers = new Headers();
  for (let i = 0; i < req.rawHeaders.length; i += 2) {
    const name = req.rawHeaders[i];
    if (!name.startsWith(":")) headers.append(name, req.rawHeaders[i + 1]);
  }
  const url = requestUrl(req);
  if (BODYLESS_METHODS.has(method)) {
    return new Request(url, { method, headers });
  }
  if (source === "stream") {
    if (req.readableEnded) {
      throw new Error(
        "The request body was already read, likely by a body parser. Mount " +
          "the @udibo/oauth2 Express handlers before any body-parsing " +
          "middleware.",
      );
    }
    const init: RequestInit & { duplex: "half" } = {
      method,
      headers,
      body: requestBody(req),
      duplex: "half",
    };
    return new Request(url, init);
  }
  headers.delete("content-length");
  headers.delete("transfer-encoding");
  return new Request(url, { method, headers, body: parsedFormBody(req) });
}

// Cancelling Readable.toWeb(req) destroys the socket before a bounded
// reader can send its rejection. Stop reading and let Node drain the rest.
function requestBody(req: IncomingMessage): ReadableStream<Uint8Array> {
  const chunks = req.iterator({ destroyOnReturn: false });
  return new ReadableStream<Uint8Array>(
    {
      async pull(controller) {
        const chunk = await chunks.next();
        if (chunk.done) controller.close();
        else controller.enqueue(chunk.value as Uint8Array);
      },
      async cancel() {
        await chunks.return?.();
        req.resume();
      },
    },
    { highWaterMark: 0 },
  );
}

function hostHeaderCount(rawHeaders: string[]): number {
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i].toLowerCase() === "host") count++;
  }
  return count;
}

function requestUrl(req: ExpressRequestLike): URL {
  const host = req.headers.host?.toLowerCase();
  if (!host) throw new Error("The request has no Host header.");
  if (hostHeaderCount(req.rawHeaders) > 1) {
    throw new Error("The request has more than one Host header.");
  }
  const scheme = req.protocol === "https" ? "https" : "http";
  const origin = new URL(`${scheme}://${host}`);
  if (origin.hostname.endsWith(".") || DOTTED_HOST.test(host)) {
    throw new InvalidRequestError("request host ends in a dot");
  }
  const defaultPort = scheme === "https" ? "443" : "80";
  if (host !== origin.host && host !== `${origin.host}:${defaultPort}`) {
    throw new Error("The Host header is not a plain host and port.");
  }
  if (
    req.hostname !== undefined &&
    req.hostname.toLowerCase() !== origin.hostname
  ) {
    throw new Error(
      "req.hostname differs from the Host header, likely through " +
        "X-Forwarded-Host under trust proxy. Have the proxy forward the " +
        "original Host header.",
    );
  }
  const target = req.originalUrl ?? req.url ?? "/";
  const url = new URL(target, origin);
  if (!target.startsWith("/") || !urlAuthorityMatchesHost(url, host)) {
    throw new Error("The request target is not a path on this host.");
  }
  if (!isPlainPath(target)) {
    throw new Error(
      "The request target has a backslash or a dot segment, which the URL " +
        "would read differently from Express's routing.",
    );
  }
  return url;
}

function isPlainPath(target: string): boolean {
  const path = target.split(/[?#]/, 1)[0];
  return (
    !path.includes("\\") &&
    !path.split("/").some((segment) => /^(?:\.|%2e){1,2}$/i.test(segment))
  );
}

function parsedFormBody(req: ExpressRequestLike): string | null {
  if (!req.readableEnded) return null;
  if (!req.headers["content-type"]?.includes(FORM_TYPE)) return null;
  const { body } = req;
  if (typeof body === "string") return body;
  if (Buffer.isBuffer(body)) return body.toString("utf8");
  if (body === null || typeof body !== "object") return null;
  const params = new URLSearchParams();
  for (const [name, value] of Object.entries(body)) {
    if (typeof value === "string") params.append(name, value);
  }
  return params.toString();
}

/**
 * Writes a core {@link Response} to `res`, keeping headers earlier
 * middleware set — `Set-Cookie` values are added to theirs, not replaced.
 */
export async function sendFetchResponse(
  res: ServerResponse,
  response: Response,
): Promise<void> {
  writeResponseHeaders(res, response);
  const body = response.body
    ? Buffer.from(await response.arrayBuffer())
    : undefined;
  res.end(body);
}

/** Copy status and headers before buffering or streaming the body. */
export function writeResponseHeaders(
  res: ServerResponse,
  response: Response,
): void {
  res.statusCode = response.status;
  for (const [name, value] of response.headers) {
    if (name !== "set-cookie") res.setHeader(name, value);
  }
  const cookies = response.headers.getSetCookie();
  if (cookies.length > 0) {
    const existing = res.getHeader("set-cookie");
    const earlier =
      existing === undefined
        ? []
        : Array.isArray(existing)
          ? existing
          : [String(existing)];
    res.setHeader("set-cookie", [...earlier, ...cookies]);
  }
}

/**
 * Wraps a core handler as Express middleware that writes its response, and
 * passes anything it throws to `next` (Express 4 does not catch a rejected
 * handler on its own). A request {@link toFetchRequest} refuses with an
 * OAuth2 error is answered with it, unless `server` has `throwOnError` set.
 */
export function fetchHandler<
  Req extends ExpressRequestLike,
  Res extends ExpressResponseLike,
>(
  server: { readonly throwOnError: boolean },
  handle: (request: Request, req: Req, res: Res) => Promise<Response>,
): ExpressMiddleware<Req, Res> {
  return (req, res, next) => {
    Promise.resolve()
      .then(() => {
        let request: Request;
        try {
          request = toFetchRequest(req, "stream");
        } catch (error) {
          if (server.throwOnError || !isOAuth2Error(error)) throw error;
          return oauth2ErrorResponse(error);
        }
        return handle(request, req, res);
      })
      .then((response) => sendFetchResponse(res, response))
      .catch(next);
  };
}

/**
 * Builds an Express middleware that authenticates bearer tokens, stores the
 * authenticated context at `res.locals[OAUTH2_CONTEXT_KEY]`, and on failure
 * writes the server's auth error response.
 */
export function createProtectMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  requiredScope?: Scope,
): ExpressMiddleware {
  return (req, res, next) => {
    Promise.resolve()
      .then(() =>
        baseAuthenticate(server, toFetchRequest(req, "parsed"), requiredScope),
      )
      .then(
        (context) => {
          res.locals[OAUTH2_CONTEXT_KEY] = context;
          next();
        },
        (error: unknown) =>
          sendFetchResponse(res, server.handleAuthError(error)),
      )
      .catch(next);
  };
}

/**
 * Builds an Express middleware that asserts the **already-authenticated**
 * request carries `requiredScope`, without re-validating the token.
 * `adapterName` names the class in the "context missing" developer error.
 */
export function createRequireScopeMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  adapterName: string,
  requiredScope: Scope,
): ExpressMiddleware {
  return assertingMiddleware(server, adapterName, ({ scope }) =>
    server.assertScope(scope, requiredScope),
  );
}

/**
 * Builds an Express middleware that asserts the **already-authenticated**
 * request satisfies `conditions`, without re-validating the token.
 */
export function createRequireMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  adapterName: string,
  conditions: RequireConditions,
): ExpressMiddleware {
  assertRequireConditions(conditions);
  return assertingMiddleware(server, adapterName, (context) =>
    server.assertAuthorized(context, conditions),
  );
}

function assertingMiddleware<App extends OAuth2Types>(
  server: ResourceServer<App>,
  adapterName: string,
  assert: (context: AuthenticatedContext<App>) => void,
): ExpressMiddleware {
  return (_req, res, next) => {
    let context: AuthenticatedContext<App>;
    try {
      context = readContext<App>(res, adapterName);
    } catch (error) {
      next(error);
      return;
    }
    try {
      assert(context);
    } catch (error) {
      Promise.resolve()
        .then(() => sendFetchResponse(res, server.handleAuthError(error)))
        .catch(next);
      return;
    }
    next();
  };
}

/**
 * Authenticates an Express request or a raw {@link Request} with the base
 * {@link ResourceServer.authenticate}, bypassing the adapters' override.
 * Rejects with `InvalidRequestError` for a raw request whose URL names
 * another host than its `Host` header.
 */
export function authenticateExpressRequest<App extends OAuth2Types>(
  server: ResourceServer<App>,
  req: ExpressRequestLike | Request,
  requiredScope?: Scope,
): Promise<AuthenticatedContext<App>> {
  if (!(req instanceof Request)) {
    return baseAuthenticate(
      server,
      toFetchRequest(req, "parsed"),
      requiredScope,
    );
  }
  return Promise.resolve()
    .then(() => assertRequestAuthority(req))
    .then(() => baseAuthenticate(server, req, requiredScope));
}

// Base method on purpose: the Express subclasses' override would recurse.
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
 * Reads the authenticated OAuth2 context off `res.locals`.
 *
 * @throws {Error} If no `protect` middleware set it first; the message names
 * `adapterName`.
 */
export function readContext<App extends OAuth2Types>(
  res: ExpressResponseLike,
  adapterName: string,
): AuthenticatedContext<App> {
  const context = res.locals[OAUTH2_CONTEXT_KEY] as
    | AuthenticatedContext<App>
    | undefined;
  if (!context) {
    throw new Error(
      `OAuth2 context missing; ensure ${adapterName}.protect() middleware ` +
        `runs before this handler.`,
    );
  }
  return context;
}
