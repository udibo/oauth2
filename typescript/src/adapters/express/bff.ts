/**
 * Backend-for-Frontend routes and page middleware for Express 4 and 5.
 * @module
 */
import {
  MemoryAuthRequestStorage,
  type AuthRequestStorage,
  type MemoryAuthRequestStorageOptions,
  type SessionState,
} from "../../client/mod.ts";
import { Scope } from "../../models/scope.ts";
import type { OAuth2Types } from "../../models/types.ts";
import type { User } from "../../models/user.ts";
import type { ExpressAuthorizationServer } from "./authorization-server.ts";
import type { ExpressResourceServer } from "./resource-server.ts";
import {
  type ExpressRequestLike,
  type ExpressResponseLike,
  type ExpressMiddleware,
  OAUTH2_CONTEXT_KEY,
} from "./_common.ts";
import { cookies, type ExpressContext, middleware } from "./_bff-http.ts";
import {
  BffCore,
  type BffOptions,
  type BffCallbackError,
  SessionCookieTooLargeError,
} from "../_shared/bff/bff.ts";
import {
  PendingSignIns,
  type EncryptedCookieAuthRequestStorageOptions,
} from "../_shared/bff/auth-request-store.ts";
import type { BffProxyOptions } from "../_shared/bff/proxy.ts";

export type {
  ExpressRequestLike,
  ExpressResponseLike,
  ExpressMiddleware,
} from "./_common.ts";
export {
  type BffCookieOptions as ExpressBffCookieOptions,
  type BffPaths as ExpressBffPaths,
  type BffCsrfOptions as ExpressBffCsrfOptions,
  type BffBackchannelOptions as ExpressBffBackchannelOptions,
  type BffCallbackError,
  type BackchannelLogoutSubject,
  SessionCookieTooLargeError,
} from "../_shared/bff/bff.ts";
export type {
  AuthRequestCookieOptions,
  EncryptedCookieAuthRequestStorageOptions,
} from "../_shared/bff/auth-request-store.ts";
export {
  DEFAULT_PROXY_FORWARD_HEADERS,
  type BffProxyOptions as ExpressBffProxyOptions,
} from "../_shared/bff/proxy.ts";
export {
  type BackchannelLogoutStore,
  type BoundedSessionStore,
  DEFAULT_SESSION_MAX_AGE_MS,
  EncryptedCookieSessionStore,
  type EncryptedCookieSessionStoreOptions,
  matchesLogout,
  MemorySessionStore,
  type MemorySessionStoreOptions,
  type RefreshLease,
  type RefreshLockStore,
  restoreSessionData,
  type SessionData,
  type SessionStore,
  sessionStoreMaxAgeMs,
  type StoredSessionData,
  storedSessionData,
  supportsBackchannelLogout,
} from "../_shared/bff/session-store.ts";

/** Binds pending sign-in storage to one Express request and response. */
export interface AuthRequestStorageFactory {
  /** Return storage for this browser. A shared store may ignore both arguments. */
  forRequest(
    req: ExpressRequestLike,
    res: ExpressResponseLike,
  ): AuthRequestStorage;
}

/** Keeps pending sign-ins in the same encrypted browser cookie as the Hono adapter. */
export class EncryptedCookieAuthRequestStorage implements AuthRequestStorageFactory {
  readonly #pending: PendingSignIns<
    Pick<ExpressContext, "request" | "response">
  >;
  /** Validate cookie settings and bind the encryption key to this application. */
  constructor(options: EncryptedCookieAuthRequestStorageOptions) {
    this.#pending = new PendingSignIns(options, cookies);
  }
  /** Read from the request and append changes to the response. */
  forRequest(
    request: ExpressRequestLike,
    response: ExpressResponseLike,
  ): AuthRequestStorage {
    return this.#pending.forRequest({ request, response });
  }
}

/** Create encrypted cookie storage for pending sign-ins. */
export function encryptedCookieAuthRequestStorage(
  options: EncryptedCookieAuthRequestStorageOptions,
): EncryptedCookieAuthRequestStorage {
  return new EncryptedCookieAuthRequestStorage(options);
}

/** In-process pending sign-ins. Use only when callbacks reach the same instance. */
export class MemoryAuthRequestStorageFactory implements AuthRequestStorageFactory {
  readonly #storage: MemoryAuthRequestStorage;
  /** Configure pending sign-in expiry and capacity. */
  constructor(options: MemoryAuthRequestStorageOptions = {}) {
    this.#storage = new MemoryAuthRequestStorage(options);
  }
  /** Return this instance's shared storage. */
  forRequest(
    _req: ExpressRequestLike,
    _res: ExpressResponseLike,
  ): AuthRequestStorage {
    return this.#storage;
  }
}

/** A co-located authorization server or a standalone resource server. */
export type ExpressBffResourceServer<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types<User> = any,
> = ExpressAuthorizationServer<App> | ExpressResourceServer<App>;

/** BFF configuration with Express-native request hooks. */
export interface ExpressBffOptions extends Omit<
  BffOptions<never>,
  "authRequestStorage" | "resolveOrigin" | "onCallbackError"
> {
  /** Pending sign-ins, scoped to the browser or stored server-side. */
  authRequestStorage: AuthRequestStorageFactory;
  /** Return a trusted, allowlisted browser origin. Never echo an unchecked Host. */
  resolveOrigin?: (req: ExpressRequestLike) => string;
  /** Return a web Response for a refused callback. The adapter sends it. */
  onCallbackError?: (
    req: ExpressRequestLike,
    error: BffCallbackError,
  ) => Response | Promise<Response>;
  /** Authenticates bearer tokens for protect and requireScope. */
  resourceServer?: ExpressBffResourceServer;
}

/** Mount routes under the configured base path and session middleware on pages. */
export class ExpressBff {
  readonly #core: BffCore<ExpressContext>;
  readonly #pages = new WeakMap<ExpressResponseLike, SessionState>();
  readonly #options: ExpressBffOptions;
  /** Construct once per application. Both stores are required. */
  constructor(options: ExpressBffOptions) {
    this.#options = options;
    const { authRequestStorage, resolveOrigin, onCallbackError, ...common } =
      options;
    if (typeof authRequestStorage?.forRequest !== "function")
      throw new TypeError(
        "ExpressBff requires authRequestStorage.forRequest(req, res)",
      );
    this.#core = new BffCore<ExpressContext>(
      {
        ...common,
        authRequestStorage: {
          forRequest: ({ request, response }) =>
            authRequestStorage.forRequest(request, response),
        },
        ...(resolveOrigin
          ? { resolveOrigin: ({ request }) => resolveOrigin(request) }
          : {}),
        ...(onCallbackError
          ? {
              onCallbackError: ({ request }, error) =>
                onCallbackError(request, error),
            }
          : {}),
      },
      cookies,
      "ExpressBff",
    );
  }

  /** Name of the session cookie, including any security prefix. */
  get cookieName(): string {
    return this.#core.cookieName;
  }
  /** Name of the browser binding cookie for pending sign-ins. */
  get loginStateCookieName(): string {
    return this.#core.loginStateCookieName;
  }
  /** Header required for credentialed API calls, unless disabled. */
  get csrfHeaderName(): string | undefined {
    return this.#core.csrfHeaderName;
  }

  /** Mount with app.use("/auth", bff.routes()). Unmatched routes fall through. */
  routes(): ExpressMiddleware {
    const p = this.#core.pathsRelative();
    const routes = new Map<string, ExpressMiddleware>();
    const get = (path: string, handler: ExpressMiddleware) => {
      routes.set("GET " + path, handler);
      routes.set("HEAD " + path, handler);
    };
    const login = middleware(this.#core.loginHandler());
    const logout = middleware(this.#core.logoutHandler());
    get(p.login, login);
    routes.set("POST " + p.login, login);
    get(p.logout, logout);
    routes.set("POST " + p.logout, logout);
    get(p.callback, middleware(this.#core.callbackHandler()));
    get(p.session, middleware(this.#core.sessionHandler()));
    if (this.#options.backchannelLogout)
      routes.set(
        "POST " + p.backchannel,
        middleware(this.#core.backchannelHandler(), "form"),
      );
    return (req, res, next) => {
      const path = (req.url ?? "/").split("?", 1)[0];
      const handler = routes.get(req.method + " " + path);
      if (handler) handler(req, res, next);
      else next();
    };
  }

  /** Build a safe sign-in or authorization continuation URL. */
  loginContinuation(returnTo: string | null | undefined): string {
    return this.#core.loginContinuation(returnTo);
  }

  /** Read a GET or HEAD page's session without refreshing it. Access the result with getSession(res). */
  readSession(): ExpressMiddleware {
    return this.#page(false);
  }

  /** On GET or HEAD, redirect signed-out visitors back through login with the original page as return_to. */
  requireSession(): ExpressMiddleware {
    return this.#page(true);
  }

  #page(required: boolean): ExpressMiddleware {
    return middleware(async (c) => {
      c.header("Cache-Control", "private, no-store");
      if (c.req.method !== "GET" && c.req.method !== "HEAD") {
        c.header("Allow", "GET, HEAD");
        return c.json({ error: "invalid_request" }, 405);
      }
      const state = await this.#core.readSession(c);
      this.#pages.set(c.response, state);
      if (required && !state.isAuthenticated)
        return c.redirect(
          this.loginContinuation(c.request.originalUrl ?? c.request.url),
          303,
        );
    });
  }

  /** Read the token-free page state after readSession or requireSession. */
  getSession(res: ExpressResponseLike): SessionState {
    const session = this.#pages.get(res);
    if (!session)
      throw new Error("Mount readSession() or requireSession() first.");
    return session;
  }

  /** Forward session-authenticated requests to a fixed upstream. Mount before body parsers. */
  proxy(target: string, options: BffProxyOptions = {}): ExpressMiddleware {
    return middleware(this.#core.proxy(target, options), "stream");
  }

  /** Authenticate a bearer token or the browser session with the configured resource server. */
  protect(requiredScope?: string): ExpressMiddleware {
    const server = this.#options.resourceServer;
    if (!server)
      throw new Error("ExpressBff.protect requires a resourceServer");
    const scope =
      requiredScope === undefined ? undefined : new Scope(requiredScope);
    return middleware(async (c) => {
      try {
        const request = await this.#core.authenticationRequest(c);
        if (request instanceof Response) return request;
        c.response.locals[OAUTH2_CONTEXT_KEY] = await server.authenticate(
          request,
          scope,
        );
      } catch (error) {
        if (error instanceof SessionCookieTooLargeError) throw error;
        return server.handleAuthError(error);
      }
    });
  }

  /** Require a scope after protect has authenticated the request. */
  requireScope(requiredScope: string): ExpressMiddleware {
    const server = this.#options.resourceServer;
    if (!server)
      throw new Error("ExpressBff.requireScope requires a resourceServer");
    return server.requireScope(requiredScope);
  }
}
