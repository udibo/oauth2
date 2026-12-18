/**
 * Mount OAuth 2.0 endpoints and protect API routes with Hono.
 *
 * Use `tokenHandler()` for the token endpoint alone. For a login flow,
 * `routes({ authenticateUser })` mounts the standard endpoints together.
 * See [the full Hono sign-in app](https://www.udibo.com/docs/oauth2/typescript/examples/hono/app-with-own-auth#running-it).
 *
 * Test a client credentials grant without a user or a listening socket.
 * With Node.js 22.18 or later, run `npm install @udibo/oauth2 hono@4`,
 * save this as `routes.mts` and run `node routes.mts`. Expect
 * `401 200 reports`. The first API call lacks a token. The second sends
 * a token issued to the reports client, so `getContext(c)` identifies
 * that client. Use the in-memory services only for tests.
 *
 * @example
 * ```ts
 * import { Hono } from "hono";
 * import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
 * import { ClientCredentialsGrant } from "@udibo/oauth2/server/authorization";
 * import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";
 *
 * const issuer = "https://login.example";
 * const secret = crypto.randomUUID();
 * const { services } = await createMemoryAuthorizationServer({
 *   clients: [{ client: { id: "reports", grants: ["client_credentials"] }, secret }],
 * });
 * const server = new HonoAuthorizationServer({
 *   issuer,
 *   tokenEndpoint: issuer + "/oauth2/token",
 *   services,
 *   grants: { clientCredentials: new ClientCredentialsGrant() },
 * });
 * const app = new Hono();
 * app.post("/oauth2/token", server.tokenHandler());
 * app.use("/api/*", server.protect());
 * app.get("/api/me", (c) => c.json({ client: server.getContext(c).client.id }));
 *
 * const denied = await app.request("/api/me");
 * const token = await app.request("/oauth2/token", {
 *   method: "POST",
 *   headers: { Authorization: "Basic " + btoa("reports:" + secret) },
 *   body: new URLSearchParams({ grant_type: "client_credentials" }),
 * });
 * if (token.status !== 200) throw new Error("Token request failed");
 * const { access_token } = await token.json();
 * const allowed = await app.request("/api/me", {
 *   headers: { Authorization: "Bearer " + access_token },
 * });
 * if (denied.status !== 401 || allowed.status !== 200) {
 *   throw new Error("Unexpected route access");
 * }
 * console.log(denied.status, allowed.status, (await allowed.json()).client);
 * ```
 *
 * @module
 */

import { Hono } from "hono";
import type { OAuth2Types } from "../../models/types.ts";
import type { Context, Handler, MiddlewareHandler } from "hono";

import type { RequireConditions } from "../../models/authorization.ts";
import type {
  AuthenticationContext,
  AuthenticationRequest,
} from "../../models/authentication.ts";
import type { Client } from "../../models/client.ts";
import type { User } from "../../models/user.ts";
import { Scope } from "../../models/scope.ts";
import {
  type AuthenticateUserFn,
  type AuthorizeAuthenticationRequest,
  AuthorizationServer,
  type AuthorizationServerOptions,
  type AuthorizationServerServices,
  type UncheckedServices,
  ENDPOINT_METHODS,
  ENDPOINT_PATHS,
  type HandleConsentFn,
} from "../../server/authorization-server.ts";
import { oauth2ErrorResponse } from "../../server/_error-response.ts";
import type { AuthenticatedContext } from "../../server/resource-server.ts";
import { isOAuth2Error } from "../../errors.ts";

import {
  assertHonoRequestAuthority,
  authenticateHonoRequest,
  createProtectMiddleware,
  createRequireMiddleware,
  createRequireScopeMiddleware,
  readContext,
} from "./_common.ts";

/**
 * Authenticates the resource owner during an authorization request.
 *
 * Receives the Hono {@link Context} directly so the callback can read cookies
 * or session variables without reconstructing a {@link Request}. Return one
 * of:
 *
 * - `{ user, authorizedScope?, authenticationContext?, reauthenticated? }` —
 *   user is authenticated; the authorize flow continues. Supply only verified
 *   event claims in `authenticationContext`; the code and its tokens retain
 *   that snapshot. Set `reauthenticated: true` only when the user actively
 *   authenticated in response to this authorization request.
 * - `null` — explicit denial; the framework redirects to `redirect_uri` with
 *   `error=access_denied`.
 * - A `Response` (typically `c.redirect(...)` to a login page) —
 *   short-circuits the authorize flow and is returned to the browser as-is.
 *   This is how login redirects, interstitials, etc. are wired without
 *   wrapping the framework handler. Under `prompt=none` the server answers
 *   `login_required` instead.
 *
 * The second argument, always passed, carries the request's validated
 * `prompt`, `max_age` and `acr_values`, and the `client`, `requestedScope`
 * and `redirectUri` the server validated. Name the client on a sign-in page
 * from those fields, not from `c.req.query()`, so the page and the issued
 * code cannot disagree about it. `requestedScope` is only what was asked
 * for; the code may be issued for another scope, so show the granted scope
 * from `handleConsent`. The server answers `login_required`
 * when the returned user fails `satisfiesAuthenticationRequest`, so send the
 * user to sign in again whenever the session cannot meet it.
 */
export type HonoAuthenticateUserFn<App extends OAuth2Types = OAuth2Types> = (
  c: Context,
  authentication?: AuthorizeAuthenticationRequest<App["client"]>,
) => Promise<
  | {
      user: App["user"];
      authorizedScope?: Scope;
      authenticationContext?: AuthenticationContext;
      reauthenticated?: boolean;
    }
  | Response
  | null
>;

/**
 * Collects consent from the resource owner for the requested scope.
 *
 * Receives the Hono {@link Context} so the callback can render a consent
 * page, read form input, etc. Return one of:
 *
 * - `{ approved: true, scope? }` — consent granted. `scope`, when set,
 *   replaces the granted scope (RFC 6749 §3.3) and is not checked against the
 *   request, so return a subset.
 * - `{ approved: false }` — consent denied; the framework redirects to
 *   `redirect_uri` with `error=access_denied`.
 * - A `Response` (typically `c.html(...)` rendering a consent page) —
 *   short-circuits the authorize flow and is returned to the browser as-is.
 *   The consent UI should resubmit to the authorize endpoint with a
 *   decision parameter the callback can read on the next request. Under
 *   `prompt=none` the server answers `consent_required` instead.
 *
 * With `prompt=consent` the server calls it even when the scope is already
 * authorized, and the fifth argument, always passed, says so.
 */
export type HonoHandleConsentFn<C extends Client> = (
  c: Context,
  client: C,
  requestedScope: Scope | undefined,
  user: unknown,
  authentication?: AuthenticationRequest,
) => Promise<{ approved: boolean; scope?: Scope } | Response>;

/** Options for {@link HonoAuthorizationServer.routes}. */
export interface HonoRoutesOptions<App extends OAuth2Types> {
  /** Authenticates the resource owner at the authorize endpoint. */
  authenticateUser: HonoAuthenticateUserFn<App>;
  /** Collects consent for the requested scope. Omit to auto-consent. */
  handleConsent?: HonoHandleConsentFn<App["client"]>;
}

/** Options for {@link HonoAuthorizationServer.authorizeHandler}. */
export type HonoAuthorizeHandlerOptions<App extends OAuth2Types> =
  HonoRoutesOptions<App>;

/** The implementation behind {@linkcode HonoAuthorizationServer}. */
class HonoAuthorizationServerClass<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
> extends AuthorizationServer<App, Services> {
  /** Forwards `options` to the core {@linkcode AuthorizationServer}. */
  constructor(options: AuthorizationServerOptions<App, Services>) {
    super(options);
  }

  /**
   * Returns a Hono middleware that validates the bearer token against this
   * server's token service. On success, sets the authenticated context at
   * `c.get("@udibo/oauth2")`; on failure returns an error response, with a
   * `WWW-Authenticate` challenge (RFC 6750 Section 3) on a 401 or 403, or
   * rethrows when `throwOnError` is set.
   */
  protect(requiredScope?: string): MiddlewareHandler {
    return createProtectMiddleware(
      this.resourceServer,
      requiredScope === undefined ? undefined : new Scope(requiredScope),
    );
  }

  /**
   * Returns a Hono middleware that asserts an **already-authenticated** request
   * carries `requiredScope` without re-validating the token — the per-route
   * companion to {@link protect} for mounts that need different scopes per
   * route. See {@link HonoResourceServer.requireScope}.
   */
  requireScope(requiredScope: string): MiddlewareHandler {
    return createRequireScopeMiddleware(
      this.resourceServer,
      "HonoAuthorizationServer",
      new Scope(requiredScope),
    );
  }

  /**
   * Middleware asserting the already-authenticated request satisfies every
   * condition (scope, permission, role, organization) on this server's own
   * protected routes. See {@link HonoResourceServer.require}.
   */
  require(conditions: RequireConditions): MiddlewareHandler {
    return createRequireMiddleware(
      this.resourceServer,
      "HonoAuthorizationServer",
      conditions,
    );
  }

  /**
   * Authenticates a Hono {@link Context} or a raw {@link Request} manually.
   * Throws on failure — pair with
   * {@link handleAuthError} to convert to a response.
   *
   * A request whose URL names another host than its `Host` header is refused
   * with a 400 `invalid_request` error. Pass the {@link Context} where you have
   * one: only from it can the `@hono/node-server` request target be read, so
   * only then is an absolute-form target sent with no `Host` header refused
   * too. A raw {@link Request} gets the `Host` comparison alone.
   */
  authenticate(
    c: Context | Request,
    requiredScope?: Scope,
  ): Promise<AuthenticatedContext<App>> {
    return authenticateHonoRequest(this.resourceServer, c, requiredScope);
  }

  /**
   * Converts an error thrown by {@link authenticate} into the protected-resource
   * response, with its `WWW-Authenticate` challenge. Rethrows when
   * `throwOnError` is set.
   */
  handleAuthError(error: unknown): Response {
    return this.resourceServer.handleAuthError(error);
  }

  /** Typed accessor for the authenticated OAuth2 context. */
  getContext(c: Context): AuthenticatedContext<App> {
    return readContext<App>(c, "HonoAuthorizationServer");
  }

  #endpoint(
    handle: (request: Request, c: Context) => Promise<Response>,
  ): Handler {
    return (c) => {
      try {
        assertHonoRequestAuthority(c);
      } catch (error) {
        if (this.throwOnError || !isOAuth2Error(error)) throw error;
        return oauth2ErrorResponse(error);
      }
      return handle(c.req.raw, c);
    };
  }

  /**
   * Handler for the token endpoint (RFC 6749 Section 3.2).
   * Mount at `POST /token`.
   */
  tokenHandler(): Handler {
    return this.#endpoint((request) => this.handleTokenRequest(request));
  }

  /**
   * Handler for the authorization endpoint (RFC 6749 Section 3.1).
   * Mount at `GET` and `POST /authorize`. Callbacks receive the Hono {@link Context}.
   */
  authorizeHandler(options: HonoAuthorizeHandlerOptions<App>): Handler {
    const { authenticateUser, handleConsent } = options;
    return this.#endpoint((request, c) => {
      const auth: AuthenticateUserFn<App> = (_request, authentication) =>
        authenticateUser(c, authentication);
      const consent: HandleConsentFn<App["client"]> | undefined = handleConsent
        ? (client, requestedScope, user, authentication) =>
            handleConsent(c, client, requestedScope, user, authentication)
        : undefined;
      return this.handleAuthorizeRequest(request, auth, consent);
    });
  }

  /**
   * Handler for the token revocation endpoint (RFC 7009).
   * Mount at `POST /revoke`.
   */
  revocationHandler(): Handler {
    return this.#endpoint((request) => this.handleRevocationRequest(request));
  }

  /**
   * Handler for the token introspection endpoint (RFC 7662).
   * Mount at `POST /introspect`.
   */
  introspectionHandler(): Handler {
    return this.#endpoint((request) =>
      this.handleIntrospectionRequest(request),
    );
  }

  /**
   * Handler for the authorization server metadata endpoint (RFC 8414).
   * Mount at `GET /.well-known/oauth-authorization-server`.
   */
  metadataHandler(): Handler {
    return this.#endpoint((request) => this.handleMetadataRequest(request));
  }

  /**
   * Handler for the OIDC discovery endpoint.
   * Mount at `GET /.well-known/openid-configuration`. 404s when OIDC issuance
   * is not configured.
   */
  oidcMetadataHandler(): Handler {
    return this.#endpoint((request) => this.handleOidcMetadataRequest(request));
  }

  /**
   * Handler for the JWKS endpoint (OIDC Discovery).
   * Mount at `GET /jwks`. 404s when OIDC issuance is not configured.
   */
  jwksHandler(): Handler {
    return this.#endpoint((request) => this.handleJwksRequest(request));
  }

  /**
   * Handler for the OIDC UserInfo endpoint.
   * Mount at `GET`/`POST /userinfo`.
   */
  userInfoHandler(): Handler {
    return this.#endpoint((request) => this.handleUserInfoRequest(request));
  }

  /**
   * Handler for the OIDC RP-Initiated Logout end-session endpoint.
   * Mount at `GET|POST /end_session`. Answers 404 unless the server was
   * constructed with an `endSession` callback.
   */
  endSessionHandler(): Handler {
    return this.#endpoint((request) => this.handleEndSessionRequest(request));
  }

  /**
   * Handler for the device authorization endpoint (RFC 8628).
   * Mount at `POST /device_authorization`.
   */
  deviceAuthorizationHandler(): Handler {
    return this.#endpoint((request) =>
      this.handleDeviceAuthorizationRequest(request),
    );
  }

  /**
   * Returns a Hono app with all standard OAuth2 endpoints mounted at
   * conventional paths, relative to whatever base path the caller mounts it
   * under.
   *
   * - `POST /token`
   * - `GET /authorize`, `POST /authorize`
   * - `POST /revoke`
   * - `POST /introspect`
   * - `POST /device_authorization`
   * - `GET /.well-known/oauth-authorization-server`
   * - `GET /.well-known/openid-configuration`
   * - `GET /jwks` and `GET`/`POST /userinfo` (live when OIDC issuance is
   *   configured via `signingKeys`)
   * - `GET`/`POST /end_session` (live when the server has an `endSession`
   *   callback)
   *
   * Mount with `app.route("/oauth2", server.routes({...}))`.
   * A request to one of these paths with a method its endpoint does not
   * serve answers `405` with an `Allow` header naming the methods it does.
   *
   * Every path and verb above comes from
   * {@link ENDPOINT_PATHS}/{@link ENDPOINT_METHODS}, the same paths the server
   * derives from an `issuer` alone. The advertised URLs match the mount only
   * when the issuer (or each explicit `*Endpoint` in the resolved context)
   * points at where you mounted it. Users who want custom paths or only a
   * subset of endpoints should mount the individual handler factories instead.
   */
  routes(options: HonoRoutesOptions<App>): Hono {
    const handlers: Record<keyof typeof ENDPOINT_PATHS, Handler> = {
      authorization: this.authorizeHandler(options),
      token: this.tokenHandler(),
      revocation: this.revocationHandler(),
      introspection: this.introspectionHandler(),
      deviceAuthorization: this.deviceAuthorizationHandler(),
      jwks: this.jwksHandler(),
      userinfo: this.userInfoHandler(),
      endSession: this.endSessionHandler(),
      metadata: this.metadataHandler(),
      oidcMetadata: this.oidcMetadataHandler(),
    };
    const app = new Hono();
    for (const [key, handler] of Object.entries(handlers)) {
      const endpoint = key as keyof typeof ENDPOINT_PATHS;
      const methods: readonly string[] = ENDPOINT_METHODS[endpoint];
      app.on([...methods], ENDPOINT_PATHS[endpoint], handler);
      const allow = (
        methods.includes("GET") ? [...methods, "HEAD"] : [...methods]
      ).join(", ");
      app.all(ENDPOINT_PATHS[endpoint], (c) =>
        c.body(null, 405, { Allow: allow }),
      );
    }
    return app;
  }
}
/**
 * The constructor of {@linkcode HonoAuthorizationServer}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface HonoAuthorizationServerConstructor {
  /**
   * Builds a {@linkcode HonoAuthorizationServer} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <
    App extends OAuth2Types<User> = never,
    Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
  >(
    options: AuthorizationServerOptions<App, Services>,
  ): HonoAuthorizationServer<App, Services>;
  /**
   * Builds a {@linkcode HonoAuthorizationServer}, inferring the client and user types from the
   * services in `options`. Leave the type parameters to inference; the
   * extra one only keeps this overload apart from the other.
   */
  new <
    C extends Client,
    U extends User,
    _Inferred,
    Services extends AuthorizationServerServices<{ client: C; user: U }> =
      UncheckedServices<{
        client: C;
        user: U;
      }>,
  >(
    options: AuthorizationServerOptions<{ client: C; user: U }, Services>,
  ): HonoAuthorizationServer<{ client: C; user: U }, Services>;
  /** The prototype every {@linkcode HonoAuthorizationServer} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: HonoAuthorizationServer<any, any>;
}

/**
 * Hono-specific wrapper around {@link AuthorizationServer}. Adds endpoint
 * handler factories and the resource-server-shaped helpers (`protect`,
 * `requireScope`, `require`, `authenticate`, `getContext`) against this same
 * instance.
 *
 * Resource-server behavior (realm, errorFormat, throwOnError, token lookup)
 * reads directly off the auth-server instance, so mutating those fields
 * after construction propagates without the need to rewire any companion
 * objects.
 *
 * Every endpoint handler and `protect` refuse a request whose URL names
 * another host than its `Host` header, as an absolute-form request target
 * does, with `400 invalid_request` before `resolve` runs (thrown instead
 * under `throwOnError`). `authenticate` throws it. Under `@hono/node-server`
 * they also refuse an absolute-form target that arrives with no `Host`
 * header, read from `c.env.incoming.url`; a request built in process, such
 * as `app.request("/path")`, has no `Host` header and is not refused. The
 * scheme is never compared: it is whatever the runtime or proxy
 * configuration put in the URL, so `resolve` takes the public origin from
 * trusted configuration. A middleware that rebuilds `c.req.raw` with a
 * public URL must set its `Host` header to the same host.
 */
export const HonoAuthorizationServer: HonoAuthorizationServerConstructor =
  HonoAuthorizationServerClass;
/** A {@linkcode HonoAuthorizationServer} instance, typed for the application's `{ client; user }` types. */
export type HonoAuthorizationServer<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
> = HonoAuthorizationServerClass<App, Services>;
