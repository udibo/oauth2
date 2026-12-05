/**
 * Hono adapter for the core {@link AuthorizationServer}.
 *
 * Provides Hono handler factories for each OAuth2 endpoint and a convenience
 * `routes()` aggregator that mounts all standard endpoints at conventional
 * paths. Also inherits resource-server-shaped helpers (`protect`,
 * `authenticate`, `getContext`) so the same instance can protect API routes.
 *
 * @example
 * ```ts
 * import { Hono } from "hono";
 * import { HonoAuthorizationServer } from "@udibo/oauth2/hono/authorization-server";
 *
 * const issuer = "https://auth.example.com";
 * const authServer = new HonoAuthorizationServer({
 *   grants: { ...grants },
 *   resolve: () => ({
 *     services: { clientService, tokenService, authorizationCodeService },
 *     issuer,
 *     authorizationEndpoint: `${issuer}/oauth2/authorize`,
 *     tokenEndpoint: `${issuer}/oauth2/token`,
 *     revocationEndpoint: `${issuer}/oauth2/revoke`,
 *     introspectionEndpoint: `${issuer}/oauth2/introspect`,
 *   }),
 * });
 *
 * const app = new Hono();
 * app.route("/oauth2", authServer.routes({ authenticateUser }));
 * app.use("/api/*", authServer.protect());
 * app.get("/api/me", (c) => c.json(authServer.getContext(c).user));
 * ```
 *
 * @module
 */

import { Hono } from "hono";
import type { Context, Handler, MiddlewareHandler } from "hono";

import type { RequireConditions } from "../../models/authorization.ts";
import type {
  AuthenticationContext,
  AuthenticationRequest,
} from "../../models/authentication.ts";
import type { ClientInterface } from "../../models/client.ts";
import type { UserInterface } from "../../models/user.ts";
import type { ScopeInterface, BasicScope } from "../../models/scope.ts";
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
export type HonoAuthenticateUserFn<
  User,
  Client extends ClientInterface = ClientInterface,
  S extends ScopeInterface = ScopeInterface,
> = (
  c: Context,
  authentication?: AuthorizeAuthenticationRequest<Client, S>,
) => Promise<
  | {
      user: User;
      authorizedScope?: ScopeInterface;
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
export type HonoHandleConsentFn<
  Client extends ClientInterface,
  S extends ScopeInterface,
> = (
  c: Context,
  client: Client,
  requestedScope: S | undefined,
  user: unknown,
  authentication?: AuthenticationRequest,
) => Promise<{ approved: boolean; scope?: S } | Response>;

/** Options for {@link HonoAuthorizationServer.routes}. */
export interface HonoRoutesOptions<
  Client extends ClientInterface,
  User,
  S extends ScopeInterface,
> {
  /** Authenticates the resource owner at the authorize endpoint. */
  authenticateUser: HonoAuthenticateUserFn<User, Client, S>;
  /** Collects consent for the requested scope. Omit to auto-consent. */
  handleConsent?: HonoHandleConsentFn<Client, S>;
}

/** Options for {@link HonoAuthorizationServer.authorizeHandler}. */
export type HonoAuthorizeHandlerOptions<
  Client extends ClientInterface,
  User,
  S extends ScopeInterface,
> = HonoRoutesOptions<Client, User, S>;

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
export class HonoAuthorizationServer<
  Client extends ClientInterface,
  User extends UserInterface,
  S extends ScopeInterface = BasicScope,
  Services extends AuthorizationServerServices<Client, User, S> =
    UncheckedServices<Client, User, S>,
> extends AuthorizationServer<Client, User, S, Services> {
  /** Forwards `options` to the core {@linkcode AuthorizationServer}. */
  constructor(options: AuthorizationServerOptions<Client, User, S, Services>) {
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
      requiredScope === undefined
        ? undefined
        : new this.resourceServer.Scope(requiredScope),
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
      new this.resourceServer.Scope(requiredScope),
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
    requiredScope?: S,
  ): Promise<AuthenticatedContext<Client, User, S>> {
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
  getContext(c: Context): AuthenticatedContext<Client, User, S> {
    return readContext<Client, User, S>(c, "HonoAuthorizationServer");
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
   * Mount at `GET /authorize`. Callbacks receive the Hono {@link Context}.
   */
  authorizeHandler(
    options: HonoAuthorizeHandlerOptions<Client, User, S>,
  ): Handler {
    const { authenticateUser, handleConsent } = options;
    return this.#endpoint((request, c) => {
      const auth: AuthenticateUserFn<User, Client, S> = (
        _request,
        authentication,
      ) => authenticateUser(c, authentication);
      const consent: HandleConsentFn<Client, S> | undefined = handleConsent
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
   * - `GET /authorize`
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
   *
   * Every path and verb above comes from
   * {@link ENDPOINT_PATHS}/{@link ENDPOINT_METHODS}, the same paths the server
   * derives from an `issuer` alone. The advertised URLs match the mount only
   * when the issuer (or each explicit `*Endpoint` in the resolved context)
   * points at where you mounted it. Users who want custom paths or only a
   * subset of endpoints should mount the individual handler factories instead.
   */
  routes(options: HonoRoutesOptions<Client, User, S>): Hono {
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
      app.on(
        [...ENDPOINT_METHODS[endpoint]],
        ENDPOINT_PATHS[endpoint],
        handler,
      );
    }
    return app;
  }
}
