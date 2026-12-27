/**
 * Issue OAuth 2.0 tokens and serve the authorization server's metadata.
 *
 * The server handles authorization and token requests (RFC 6749), revocation
 * (RFC 7009), introspection (RFC 7662), discovery (RFC 8414) and the device
 * flow (RFC 8628).
 *
 * For one issuer, pass `services`, `issuer` and any endpoint overrides
 * together. For per-request settings, supply `resolve(request)` instead.
 * Choose the issuer and public endpoint URLs from trusted configuration.
 * The incoming host can be supplied by a caller.
 *
 * Check [the discovery document](https://www.udibo.com/docs/oauth2/typescript/guides/host-an-authorization-server#discovery-metadata)
 * without opening a port. With Node.js 22.18 or later, run
 * `npm install @udibo/oauth2`, save this as `metadata.mts` and run
 * `node metadata.mts`. Expect `200 https://login.example/connect/token`.
 * The request uses a different origin to check the configured public URLs.
 * Use the in-memory services only for tests.
 *
 * @example
 * ```ts
 * import {
 *   AuthorizationServer,
 *   ClientCredentialsGrant,
 * } from "@udibo/oauth2/server/authorization";
 * import { createMemoryAuthorizationServer } from "@udibo/oauth2/testing";
 *
 * const { services } = await createMemoryAuthorizationServer();
 * const issuer = "https://login.example";
 * const tokenEndpoint = issuer + "/connect/token";
 * const server = new AuthorizationServer({
 *   issuer,
 *   tokenEndpoint,
 *   services,
 *   grants: { clientCredentials: new ClientCredentialsGrant() },
 * });
 *
 * const request = new Request("https://app.example/.well-known/oauth-authorization-server");
 * const metadata = await server.handleMetadataRequest(request);
 * const document = await metadata.json();
 * if (document.issuer !== issuer || document.token_endpoint !== tokenEndpoint) {
 *   throw new Error("Unexpected public URLs");
 * }
 * console.log(metadata.status, document.token_endpoint);
 * ```
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749
 * @module
 */

import { isSecretPlaceholder, Secret } from "../models/secret.ts";
import { rethrowCancellation } from "./_cancellation.ts";
import { isPast } from "../utils/_expiry.ts";
import type { OAuth2Types } from "../models/types.ts";
import { type Clock, epochSeconds, systemClock } from "../utils/clock.ts";
import type { AuthorizeParameters } from "../models/authorization-code.ts";
import type {
  AuthenticationContext,
  AuthenticationRequest,
} from "../models/authentication.ts";
import { snapshotAuthenticationContext } from "../utils/authentication-context.ts";
import type { Client } from "../models/client.ts";
import type { User } from "../models/user.ts";
import type {
  ActorClaim,
  IntrospectionResponse,
  RefreshToken,
  Token,
  TokenResponse,
} from "../models/token.ts";
import type {
  AuthorizationServerMetadata,
  DeviceAuthorizationResponse,
} from "../models/responses.ts";
import { Scope } from "../models/scope.ts";
import {
  AccessDeniedError,
  ConsentRequiredError,
  InvalidClientError,
  InvalidDpopProofError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  InvalidTokenError,
  isLocalOAuth2Error,
  LoginRequiredError,
  OAuth2Error,
  RequestNotSupportedError,
  RequestUriNotSupportedError,
  ServerError,
  toOAuth2Error,
  UnauthorizedClientError,
  UnsupportedGrantTypeError,
  UnsupportedResponseTypeError,
} from "../errors.ts";
import {
  type AuthenticatedClient,
  authenticateRequestClient,
} from "./client-authentication.ts";
import { resourceIndicatorOf } from "./_resource-indicator.ts";
import { copyActor } from "./_actor.ts";
import {
  assertSupportedValues,
  authenticationShortfall,
  DEFAULT_PROMPT_VALUES_SUPPORTED,
  parseAuthenticationRequest,
} from "./authentication-request.ts";
import type { IsPublicSuffix } from "./redirect-uri.ts";
import { isRedirectUriPattern, matchRedirectUri } from "./redirect-uri.ts";
import {
  type Grant,
  parseScope,
  type TokenRequestBinding,
} from "./grants/grant.ts";
import {
  DPOP_SIGNING_ALGORITHMS,
  type DpopOptions,
  verifyDpopProof,
} from "./dpop.ts";
import type {
  AuthorizationCodeGrant,
  AuthorizationCodeGrantServices,
} from "./grants/authorization-code.ts";
import type {
  DeviceAuthorizationGrant,
  DeviceAuthorizationGrantServices,
} from "./grants/device-authorization.ts";
import type { RefreshTokenGrant } from "./grants/refresh-token.ts";
import type { ClientCredentialsGrant } from "./grants/client-credentials.ts";
import type { PasswordGrant } from "./grants/password.ts";
import {
  TOKEN_EXCHANGE_GRANT_TYPE,
  type TokenExchangeGrant,
} from "./grants/token-exchange.ts";
import type { ClientService } from "./services/client.ts";
import type { TokenStore } from "./services/token.ts";
import {
  ResourceServer,
  type ResourceServerOptions,
  type ResourceServerServices,
} from "./resource-server.ts";
import {
  assertTokenBudget,
  assertTokenWithinBudget,
  isWithinTokenBudget,
} from "./_token-budget.ts";
import {
  clientSigningKey,
  DEFAULT_MAX_ID_TOKEN_BYTES,
  type SigningKey,
  type SigningKeyProvider,
  signingAlgorithmsOf,
  signJwt,
  assertNoSubjectOf,
  subjectOf,
  verifyJwt,
} from "./signing-keys.ts";
import { validateCodeChallenge } from "../utils/pkce.ts";
import { isIdTokenType, jwtHeader } from "./_jwt-header.ts";
import { oauth2ErrorResponse } from "./_error-response.ts";
import { fixedAnswer } from "./_fixed-answer.ts";
import { quoteRealm } from "./_challenge.ts";
import {
  assertMaxBodyBytes,
  DEFAULT_MAX_BODY_BYTES,
  readBoundedBody,
} from "../utils/_body.ts";
import { inboundGetRequest } from "../utils/_inbound-request.ts";

interface EndSessionParameters {
  clientId: string | null;
  subject: string | null;
  postLogoutRedirectUri: string | null;
  state: string | null;
  logoutHint: string | null;
}

/** What {@link AuthorizationServer.handleEndSessionRequest} tells the app. */
export interface EndSessionContext<C extends Client> {
  /** The logout request itself. */
  request: Request;
  /**
   * The relying party the logout names — from `client_id`, else from the first
   * audience of a verified `id_token_hint`. When the request sends
   * both, `client_id` must be one of the hint's audiences (OIDC RP-Initiated
   * Logout 1.0 §2); a mismatch is a 400 `invalid_request` and this callback
   * never runs. Null when the request named none, or named one this server
   * does not know.
   */
  client: C | null;
  /**
   * The `sub` of a verified `id_token_hint`: signed by one of the server's
   * published keys, issued by this request's issuer, and not an access token.
   * Null when the request sent no hint, or one that did not verify, which is
   * the ordinary case for a client that never requested `openid`. A hint can
   * be old or copied, so compare it with the session the request carries and
   * never use it to choose which sessions to end.
   */
  subject: string | null;
  /**
   * The RP's `logout_hint`, verbatim. **Unvalidated and unauthenticated** —
   * OIDC defines it as a hint about which user to log out and nothing checks
   * it, so treat it as a suggestion for a chooser UI, never as an identifier
   * to end a session by.
   */
  logoutHint: string | null;
}

/** What an app's {@link EndSessionFn} may ask the server to do afterwards. */
export interface EndSessionResult {
  /**
   * The app refused this logout (for example, the verified `id_token_hint`
   * names a different person than the current session). Ignore the caller's
   * redirect and all `headers`, including any `Set-Cookie`, so the response
   * neither sends the browser to the RP nor clears the current session.
   * Answer at `fallback` if supplied, otherwise 204. Omit or set `false` to
   * preserve the normal logout behavior.
   */
  refused?: boolean;
  /**
   * Headers to merge into the response — the session-clearing `Set-Cookie`,
   * typically. The server owns `Location`; anything else is yours. Ignored
   * when `refused` is true.
   */
  headers?: HeadersInit;
  /**
   * Where to send the browser when the request named no **authorized**
   * `post_logout_redirect_uri` — your own "you are signed out" page. Not
   * validated: it comes from your code, not from the request. Omit it and such
   * a logout answers 204.
   */
  fallback?: string;
}

/**
 * Ends the app's session for an RP-initiated logout. Called for every logout
 * request that reaches the endpoint, including ones whose parameters do not
 * check out — refusing to end a session because a *redirect* was unauthorized
 * would leave the person signed in, which is the opposite of what they asked
 * for. The one request that never reaches it is a self-contradictory one: a
 * `client_id` that is not an audience of the `id_token_hint` it came with.
 */
export type EndSessionFn<C extends Client> = (
  context: EndSessionContext<C>,
) => EndSessionResult | void | Promise<EndSessionResult | void>;

type GrantNeeds<G> =
  // oxlint-disable-next-line typescript/no-explicit-any
  G extends Grant<any, infer Needs> ? Needs : never;

type RequiredKeys<T> = {
  // oxlint-disable-next-line typescript/no-empty-object-type
  [K in keyof T]-?: {} extends Pick<T, K> ? never : K;
}[keyof T];

type UnmetServices<Needs, Services> = {
  [K in RequiredKeys<Needs>]: K extends keyof Services
    ? Services[K] extends Needs[K]
      ? never
      : K
    : K;
}[RequiredKeys<Needs>];

declare const servicesUnchecked: unique symbol;

/**
 * The services type an {@linkcode AuthorizationServer} assumes when its type
 * arguments are written out without a second: the server's own services,
 * marked so the grant slots skip the compile-time services check, which needs
 * the services `resolve` really returns. The check is also off when `resolve`
 * is annotated to return `AuthorizationServerContext<{ client: Client; user: User }>`, when
 * the options are built as `AuthorizationServerOptions<{ client: Client; user: User }>` and
 * passed in, and when the services are `any`; the per-request `server_error`
 * naming a missing service still applies. Let the arguments be inferred, or
 * pass `typeof services` as the second, to keep the check.
 */
export type UncheckedServices<App extends OAuth2Types> =
  AuthorizationServerServices<App> & {
    readonly [servicesUnchecked]?: true;
  };

/**
 * A grant slot's type: the grant itself when `resolve` always returns every
 * service it needs, typed for the server's client, user and scope, otherwise
 * an object naming the services that fall short, so the mistake fails to
 * compile. The needs are the slot's built-in grant's: a subclass that needs
 * more is checked only per request. With {@linkcode UncheckedServices} it is
 * the grant, unchecked.
 */
export type ServedBy<G, Services> =
  typeof servicesUnchecked extends keyof Services
    ? G
    : [UnmetServices<GrantNeeds<G>, Services>] extends [never]
      ? G
      : {
          readonly "the services do not always include these, with the client and user types and methods this grant needs": UnmetServices<
            GrantNeeds<G>,
            Services
          >;
        };

/**
 * The grants an authorization server serves, one typed slot per built-in
 * grant plus `extra` for any other {@linkcode Grant}. The token endpoint
 * dispatches on each grant's `grantType`; the authorization and device
 * authorization endpoints reach their grant through its slot.
 *
 * @example
 * ```ts
 * import {
 *   AuthorizationCodeGrant,
 *   type AuthorizationServerGrants,
 *   RefreshTokenGrant,
 * } from "@udibo/oauth2/server/authorization";
 * import type { Client } from "@udibo/oauth2/server";
 *
 * const grants: AuthorizationServerGrants<
 *   { client: Client; user: { id: string } }
 * > = {
 *   authorizationCode: new AuthorizationCodeGrant(),
 *   refreshToken: new RefreshTokenGrant(),
 * };
 * ```
 */
export interface AuthorizationServerGrants<
  App extends OAuth2Types<User>,
  Services = UncheckedServices<App>,
> {
  /** Serves `authorization_code` and the authorization endpoint. */
  authorizationCode?: ServedBy<AuthorizationCodeGrant<App>, Services>;
  /** Serves the device code grant and the device authorization endpoint. */
  deviceCode?: ServedBy<DeviceAuthorizationGrant<App>, Services>;
  /** Serves `refresh_token`. */
  refreshToken?: ServedBy<RefreshTokenGrant<App>, Services>;
  /** Serves `client_credentials`. */
  clientCredentials?: ServedBy<ClientCredentialsGrant<App>, Services>;
  /** Serves `password`. */
  password?: ServedBy<PasswordGrant<App>, Services>;
  /** Serves token exchange (RFC 8693). */
  tokenExchange?: ServedBy<TokenExchangeGrant<App>, Services>;
  /**
   * Any other grants. Each must use a grant type no slot names, built-in or
   * not, and no other grant registered. Each is checked against the services
   * `resolve` returns, like a slot; with {@linkcode UncheckedServices} it is
   * unchecked.
   */
  extra?: typeof servicesUnchecked extends keyof Services
    ? // oxlint-disable-next-line typescript/no-explicit-any
      readonly Grant<App, any>[]
    : readonly Grant<App, Services>[];
}

/**
 * Services the authorization server's own endpoints need: client lookup/auth
 * (token, revocation, introspection, device-authorization) and token storage
 * (plus the inherited bearer-token validation). The server's `resolve`
 * returns these plus every service its grants need, such as
 * `authorizationCodeService`, `userService` or `deviceAuthorizationService`,
 * and passes them to the grants: one resolution per request.
 */
export interface AuthorizationServerServices<
  App extends OAuth2Types,
> extends ResourceServerServices<App> {
  /** Looks up and authenticates clients for the AS endpoints. */
  clientService: ClientService<App>;
  /** The token store (read + write) the AS endpoints need. */
  tokenService: TokenStore<App>;
}

/**
 * Per-request context resolved by an {@link AuthorizationServer}.
 *
 * `services` is the server's own services for this request. The issuer and
 * endpoint fields drive the RFC 8414 metadata and the in-process
 * {@link localAuthServerFetch} routing; any endpoint omitted defaults to
 * `${issuer}${path}` (e.g. `${issuer}/token`), so a server whose endpoints sit
 * at the issuer root needs only `issuer`.
 */
export interface AuthorizationServerContext<
  App extends OAuth2Types,
  Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
> {
  /** The services for this request: the server's own and its grants'. */
  services: Services;
  /** The issuer identifier URL for this request. */
  issuer?: string;
  /**
   * Scopes advertised for this request in discovery metadata, and the
   * vocabulary its requested scopes are held to. Overrides the server-wide
   * default, including when set to an empty array.
   */
  scopesSupported?: string[];
  /**
   * Claim names advertised for this request as `claims_supported` in
   * discovery metadata. Overrides the server-wide default, including when set
   * to an empty array.
   */
  claimsSupported?: string[];
  /** URL of the authorization endpoint. Defaults to `${issuer}/authorize`. */
  authorizationEndpoint?: string;
  /** URL of the token endpoint. Defaults to `${issuer}/token`. */
  tokenEndpoint?: string;
  /** URL of the token revocation endpoint (RFC 7009). Defaults to `${issuer}/revoke`. */
  revocationEndpoint?: string;
  /** URL of the token introspection endpoint (RFC 7662). Defaults to `${issuer}/introspect`. */
  introspectionEndpoint?: string;
  /**
   * URL of the device authorization endpoint (RFC 8628). Defaults to
   * `${issuer}/device_authorization`. The metadata advertises the default only
   * when a device authorization grant is registered; a URL set here is
   * advertised either way.
   */
  deviceAuthorizationEndpoint?: string;
  /**
   * URL where users verify device codes (RFC 8628 Section 3.2). Unlike the
   * `*Endpoint` fields it has no issuer-derived default: the device
   * authorization endpoint answers 500 `server_error` until it is set.
   */
  verificationUri?: string;
  /** URL of the JWKS endpoint. Defaults to `${issuer}/jwks`. */
  jwksEndpoint?: string;
  /** URL of the OIDC UserInfo endpoint. Defaults to `${issuer}/userinfo`. */
  userinfoEndpoint?: string;
  /**
   * URL of the OIDC RP-Initiated Logout end-session endpoint. Defaults to
   * `${issuer}/end_session`.
   */
  endSessionEndpoint?: string;
}

type ResolvedContext<
  App extends OAuth2Types,
  Services extends AuthorizationServerServices<App>,
> = AuthorizationServerContext<App, Services> & {
  services: {
    clientService: ClientService<App>;
  };
};

/**
 * Options for configuring the authorization server.
 */
export interface AuthorizationServerOptions<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
>
  extends
    Omit<ResourceServerOptions<App>, "resolve" | "services" | "origin">,
    Omit<
      Partial<AuthorizationServerContext<App, Services>>,
      "services" | "scopesSupported" | "claimsSupported"
    > {
  /**
   * The services the server and its grants use for every request. Give
   * either `services`, with `issuer` and any endpoint URL overrides beside
   * it, or `resolve`, never both.
   *
   * Without type arguments, the server takes its client and user types from
   * `clientService`; see `resolve`.
   *
   * @example
   * ```ts
   * import {
   *   AuthorizationServer,
   *   ClientCredentialsGrant,
   *   type ClientService,
   *   defaultTokenPolicy,
   *   opaqueTokenGenerator,
   *   type TokenStore,
   * } from "@udibo/oauth2/server/authorization";
   * import type { Client, User } from "@udibo/oauth2/server";
   *
   * type App = { client: Client; user: User };
   * declare const clientService: ClientService<App>;
   * declare const tokenService: TokenStore<App>;
   *
   * const server = new AuthorizationServer({
   *   services: {
   *     clientService,
   *     tokenService,
   *     tokenPolicy: defaultTokenPolicy<App>(),
   *     tokenGenerator: opaqueTokenGenerator<App>(),
   *   },
   *   issuer: "https://auth.example.com",
   *   grants: { clientCredentials: new ClientCredentialsGrant() },
   * });
   * ```
   */
  services?: ResolvedContext<App, Services>["services"];
  /**
   * Resolves the configuration per request, the server's services plus the
   * issuer and endpoint URLs, in place of `services`. Give either `services`
   * or `resolve`, never both; with `resolve`, the issuer and endpoint URLs
   * come from its result, not from these options.
   *
   * `request.url` is whatever the host or adapter built. Its authority comes
   * from the `Host` header, or from the request target itself when a client
   * sends an absolute-form one, and either is chosen by the caller. Before
   * keying a tenant, an issuer or a set of services on it, check it against
   * trusted configuration such as an allowlist of hosts, and never echo it
   * into an issuer or endpoint URL unchecked. Its scheme is whatever the
   * adapter or proxy configuration says (the socket's, a trusted
   * `X-Forwarded-Proto`, or the one an absolute-form target names), so take
   * the public origin, scheme included, from trusted configuration. The Hono
   * and Express adapters refuse a request whose URL names another host than
   * its `Host` header, and one whose absolute-form target arrives with no
   * `Host` header; they compare the host and port, never the scheme.
   *
   * Without type arguments, the server takes its client and user types from
   * the returned `clientService`, so type every service for the same client
   * and user. A `tokenService` typed for another client or user fails to
   * compile, and so does any service a slotted grant uses, such as
   * `tokenPolicy` or `tokenGenerator`. The service interfaces declare their
   * members as function properties for this: TypeScript checks their
   * parameters strictly, so a store written for `AppUser` cannot stand in for
   * one taking any `User`. Classes with ordinary methods still implement them.
   */
  resolve?: (
    request: Request,
  ) => ResolvedContext<App, Services> | Promise<ResolvedContext<App, Services>>;
  /**
   * The grants the server serves. A grant in a slot needing a service
   * `resolve` does not return fails to compile; an `extra` grant is checked
   * only per request.
   */
  grants: NoInfer<AuthorizationServerGrants<App, Services>>;
  /**
   * The scopes the server knows, advertised in RFC 8414 metadata when the
   * request context does not supply `scopesSupported`. When set, it is also
   * the vocabulary requests are held to: a requested scope with a token
   * outside it is refused with `invalid_scope` at the authorization, device
   * authorization and token endpoints, before the token policy's
   * `acceptedScope` runs. Leave it unset to accept any scope the policy
   * accepts.
   */
  scopesSupported?: string[];
  /**
   * Default claim names advertised as `claims_supported` in the discovery
   * metadata when the request context does not supply claimsSupported. The
   * server does not derive the list: name every claim your ID tokens and
   * UserInfo responses can carry, such as `sub`, the ones `userClaims` adds
   * and `auth_time`, `acr` and `amr`. Omitted from the document when neither
   * is set.
   */
  claimsSupported?: string[];
  /**
   * `Cache-Control` sent with the two discovery documents, the RFC 8414
   * metadata and the OpenID configuration. Defaults to `no-store`, because
   * `resolve` can answer differently per request and the server cannot tell
   * whether the URL alone determines the document. Set a shared-cache policy
   * such as `public, max-age=300, must-revalidate` when it does. Error
   * responses from those endpoints do not carry it.
   *
   * @default "no-store"
   */
  discoveryCacheControl?: string;
  /**
   * OIDC issuance keys. Configuring this turns the OIDC provider surface on:
   * the token endpoint mints an `id_token` for user-bound grants with the
   * `openid` scope, and the JWKS/UserInfo endpoints and
   * `openid-configuration` metadata go live. In multi-instance deploys load
   * one persisted key on every instance (see `importSigningKeyJwk`).
   */
  signingKeys?: SigningKeyProvider;
  /**
   * Largest ID token, in bytes, the server issues. A token over it fails the
   * token request with `server_error`, naming its size and algorithm, instead
   * of being issued to a client that may keep it in a cookie the browser
   * drops. A refresh-token response leaves an oversized ID token out instead,
   * so the client still receives its rotated refresh token. Defaults to
   * `DEFAULT_MAX_ID_TOKEN_BYTES` (3,900). Raise it for
   * clients that keep ID tokens server-side, such as with ML-DSA-65; `Infinity`
   * turns the check off.
   */
  maxIdTokenBytes?: number;
  /**
   * Refuses to construct a server that would run with OIDC issuance off. Set
   * it on any deployment that issues `id_token`s: without `signingKeys` an
   * instance still boots and serves plain OAuth2 while answering 404 from the
   * OIDC surface, so a rollout that dropped the key presents as "some relying
   * parties broke" instead of a failed deploy.
   *
   * It asserts that a {@linkcode SigningKeyProvider} is wired, not that the
   * provider can produce a key. For a true fail-to-start, load the key before
   * constructing the server (`await importSigningKeyJwk(...)` into a
   * `StaticSigningKeyProvider`) so an unreadable key throws on the same boot
   * path.
   *
   * @default false
   */
  requireOidc?: boolean;
  /**
   * Ends the app's session for an OIDC RP-Initiated Logout. Configuring it is
   * what turns the end-session endpoint on: without it the endpoint answers
   * 404 **and** `end_session_endpoint` stays out of the discovery document, so
   * metadata never advertises a logout the server cannot perform.
   */
  endSession?: EndSessionFn<App["client"]>;
  /**
   * Extra OIDC claims for the id_token and UserInfo response (e.g. `name`,
   * `email` when the scope allows). Merged under the protocol claims — `sub`
   * (the user's `id`) and the id_token's `iss`/`aud`/`iat`/`exp` always win,
   * and `nonce` is the authorization request's own: present exactly when that
   * request carried one, whatever is returned here.
   * The third argument is this credential's recorded authentication event,
   * including on refresh and UserInfo. Return its fields to emit them; never
   * substitute a user's newer session event. It is absent for legacy records.
   * Keep it free of side effects: the token endpoint calls it before the
   * token is saved, so it can run for a request that is then refused, such
   * as a code another request redeemed first, and can run twice for one
   * response.
   */
  userClaims?: (
    user: App["user"],
    scope?: Scope | null,
    authenticationContext?: AuthenticationContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  /**
   * Extension fields for an **active** introspection response (RFC 7662
   * permits them), so a resource server validating by introspection sees the
   * same authorization claims a JWT access token carries — feed it the same
   * computation `userClaims` uses and the two validation strategies stay in
   * field-level parity. Called with the introspected token. Each RFC 7662
   * protocol field the server sets (`active`, `scope`, `client_id`,
   * `token_type`, `exp`, `iss`, `sub`, `username`, `act`, `cnf`) wins over anything
   * it returns, and an `act` it returns is always dropped. One the server leaves unset is not stripped — a `scope` for an
   * unscoped token reaches the response — except `sub` and `username`, which
   * are dropped for a token with no user so that their presence keeps meaning
   * "there is a resource owner" (RFC 9700 §4.15.1). For a refresh token the
   * token is the record `getRefreshToken` returned, whose `accessToken` may be
   * empty.
   */
  introspectionClaims?: (
    token: Token<App>,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  /**
   * Authorizes a client to introspect a resolved, unexpired token. A false
   * result returns only `{ active: false }`, without invoking
   * {@linkcode introspectionClaims}. An error fails the request closed.
   * `tokenType` is the resolved kind, regardless of the request's hint. A
   * resolved refresh token is the record `getRefreshToken` returned, whose
   * `accessToken` may be empty.
   *
   * Omitted by default for separately authorized resource servers: every
   * confidential client may introspect any token. Configure this policy when
   * ordinary client credentials can reach the endpoint. A public client is
   * refused with `invalid_client` before this policy runs, because a public
   * client ID alone does not authenticate its holder.
   *
   * @example
   * ```ts
   * const canIntrospectToken = (client: { id: string; confidential?: boolean },
   *   token: { client: { id: string } }): boolean =>
   *   client.confidential === true && client.id === token.client.id;
   * ```
   */
  canIntrospectToken?: (
    client: App["client"],
    token: Token<App>,
    tokenType: "access_token" | "refresh_token",
  ) => boolean | Promise<boolean>;
  /**
   * Decides whether the domain under a wildcard redirect URI is a public
   * suffix, which is what bounds a wildcard registration to one registrant's
   * namespace. Import `isPublicSuffix` from
   * `@udibo/oauth2/server/public-suffix` to use the bundled list.
   *
   * Leaving it unset makes every wildcard registration inert — the authorize
   * endpoint will not match one — which is the right setting for a server that
   * only ever registers literal redirect URIs, and keeps the list out of the
   * bundle.
   */
  isPublicSuffix?: IsPublicSuffix;
  /**
   * The largest request body, in bytes, the server reads at the token,
   * revocation, introspection, device authorization and end-session
   * endpoints. Each reads its form body before it has authenticated the
   * caller, so the cap bounds what an anonymous request can make the server
   * buffer. Bytes are counted as they arrive, so a chunked body or a
   * `Content-Length` that understates the body cannot get past it. A larger
   * body is refused with `413` and `invalid_request` before the request's
   * context is resolved or any client is authenticated.
   *
   * The default fits every body these endpoints legitimately receive: the
   * largest field is a JWT (`id_token_hint`, or a token presented for
   * introspection or revocation), a few KiB even with a large claim set.
   * Raise it only if your clients send larger ones.
   *
   * @default 65536
   * @throws {RangeError} From the constructor when it is not a positive
   *   integer.
   */
  maxBodyBytes?: number;
  /**
   * The `prompt` values the authorization endpoint accepts, advertised as
   * `prompt_values_supported`. A request carrying any other value is refused
   * with `invalid_request`.
   *
   * The server enforces `none`, `login` and `consent` itself. List another
   * value, such as `select_account` or `create`, only when your
   * `authenticateUser` honors it: the server passes it through in the
   * {@linkcode AuthenticationRequest} and cannot check the result.
   *
   * @default ["none", "login", "consent"]
   * @throws {TypeError} From the constructor when an entry is empty or
   *   contains a space or non-ASCII character.
   */
  promptValuesSupported?: readonly string[];
  /**
   * Authentication context class references your `authenticateUser` can
   * achieve, advertised as `acr_values_supported` in the OIDC discovery
   * document. It does not restrict `acr_values`: the request's preferences
   * reach `authenticateUser` either way, and the ID token's `acr` is what the
   * returned `authenticationContext` records.
   *
   * @throws {TypeError} From the constructor when an entry is empty or
   *   contains a space or non-ASCII character.
   */
  acrValuesSupported?: readonly string[];
  /**
   * Called when the revocation endpoint revokes the rotation family of a
   * refresh token that rotation already replaced, or replaced while the
   * request was in flight, so record it alongside your reuse events.
   * It fires once per such request, after `revokeFamily`, only for a token
   * issued to the authenticated client. It never fires `onTokenReuse`: a
   * sign-out racing the client's own refresh presents the same token, so this
   * is not by itself evidence of theft.
   *
   * Trigger point `rotated-out-revocation` (see `docs/extension-points.md`).
   * Fire-and-forget: it is awaited, but a throw is caught and logged, never
   * rethrown, so a failing hook cannot change the `200` the endpoint answers.
   */
  onRotatedOutRevocation?: (
    event: RotatedOutRevocationEvent<App>,
  ) => void | Promise<void>;
  /**
   * Accepts DPoP proofs at the token endpoint (RFC 9449). A token request
   * with a valid proof gets tokens bound to the proof key: `token_type` is
   * `DPoP`, the token's `confirmation` is the key's thumbprint, and a public
   * client's refresh token works only with a proof from the same key. A
   * client with `dpopBoundAccessTokens` is refused any request without a
   * proof. A code issued with `dpop_jkt` requires a proof from that key.
   * Code stores must preserve the thumbprint. The proof's `htu`
   * must name the context's token endpoint URL, never one built from the
   * request's `Host`. The UserInfo endpoint then accepts DPoP-bound tokens
   * as a resource server does, with proofs naming the context's UserInfo
   * URL. Without this option a `DPoP` header is ignored.
   */
  dpop?: DpopOptions;
}

/**
 * What the revocation endpoint observed when it revoked the rotation family of
 * a refresh token that rotation already replaced. Passed to
 * {@link AuthorizationServerOptions.onRotatedOutRevocation}.
 */
export interface RotatedOutRevocationEvent<App extends OAuth2Types> {
  /** The rotation family the presented token belonged to. */
  familyId: string;
  /** The client the presented token was issued to, which authenticated. */
  client: App["client"];
  /** The user the presented token was issued for, if any. */
  user?: App["user"];
  /** Whether {@linkcode TokenStore.revokeFamily} revoked anything. */
  familyRevoked: boolean;
}

/**
 * What `authenticateUser` is told about the authorization request: its OpenID
 * Connect authentication controls, plus the client, requested scope and
 * redirect URI the server has already validated. The server reads the query
 * with `URLSearchParams` and refuses a repeated single-valued parameter;
 * these fields are that reading, so a page built from them names the client
 * the code will be issued to, where a framework's own query parser may not. The scope is only the one requested: show the
 * scope being granted from `handleConsent`.
 */
export interface AuthorizeAuthenticationRequest<
  C extends Client = Client,
> extends AuthenticationRequest {
  /** The registered client the request named, allowed the code grant. */
  readonly client: C;
  /**
   * The scope the request asked for, parsed; absent when it named none. The
   * code may be issued for a different scope: the token service's
   * `acceptedScope` can return any scope in its place, including a default
   * for a request that named none, and the consent handler can return
   * another. Present the granted scope from `handleConsent`, not this one.
   */
  readonly requestedScope?: Scope;
  /**
   * The redirect URI the response will be sent to: the request's
   * `redirect_uri`, which matched a registration, or the client's only
   * registration when the request omitted it and that one is a literal.
   */
  readonly redirectUri: string;
}

/**
 * Function to authenticate the user during authorization.
 *
 * Return one of:
 *
 * - `{ user, authorizedScope?, authenticationContext? }` — user is authenticated; the authorize flow
 *   continues. `authorizedScope` declares scopes the user has already
 *   pre-authorized for this client; consent is needed unless it covers the
 *   whole accepted scope (the requested scope after the token service's
 *   `acceptedScope`). **Omitting `authorizedScope` means
 *   "nothing pre-authorized"** — so every request needs consent, including
 *   one that names no scope: the framework calls `handleConsent` when one is
 *   configured, and otherwise treats the request as consented and grants the
 *   accepted scope. An empty scope (`new Scope("")`) is a real grant
 *   that lets a scope-less request skip consent, so return `undefined`, not
 *   an empty scope, for a user with no grant on record. To pre-authorize
 *   everything, return the requested scope as `authorizedScope`.
 *   Supply only verified event claims in `authenticationContext`; the code,
 *   token and refresh descendants retain a snapshot. Omit unknown claims.
 *   Set `reauthenticated: true` only when the user actively authenticated in
 *   response to this authorization request. Set `actor` (RFC 8693) when
 *   someone else acts as the user, such as a support person: the code
 *   records it, the access token names it in `act`, and no refresh token is
 *   issued. Its `client_id` names the client the actor signed in through.
 * - `null` — explicit denial. The framework redirects the browser to
 *   `redirect_uri` with `error=access_denied`. Use this for "the user said
 *   no", not for "the user isn't signed in yet."
 * - A `Response` — short-circuits the rest of the authorize flow and is
 *   returned to the browser as-is. Use this to redirect to a login page,
 *   render an interstitial, etc. Under `prompt=none` the server answers
 *   `login_required` instead of returning it.
 *
 * The second argument carries the request's validated `prompt`, `max_age` and
 * `acr_values`, and the client, requested scope and redirect URI the server
 * validated ({@linkcode AuthorizeAuthenticationRequest}); the server always
 * passes it. Render a sign-in page that names the client or the scope from
 * those fields, never from your framework's own parse of the query string,
 * which can read a crafted query differently from the server. Before issuing a code the server
 * checks the returned user against it with
 * {@linkcode satisfiesAuthenticationRequest} and answers `login_required` when
 * the check fails, so send the user to sign in again (return a `Response`)
 * whenever the session cannot meet it. Report the `acr` the login achieved in
 * `authenticationContext`, never the requested one.
 */
export type AuthenticateUserFn<App extends OAuth2Types = OAuth2Types> = (
  request: Request,
  authentication?: AuthorizeAuthenticationRequest<App["client"]>,
) => Promise<
  | {
      user: App["user"];
      authorizedScope?: Scope;
      authenticationContext?: AuthenticationContext;
      reauthenticated?: boolean;
      actor?: ActorClaim;
    }
  | Response
  | null
>;

/**
 * Function to handle user consent during authorization.
 *
 * Called when the requested scope is not already covered by the user's
 * pre-authorized scope. Return one of:
 *
 * - `{ approved: true, scope? }` — consent granted. `scope`, when set,
 *   replaces the granted scope (RFC 6749 §3.3 allows partial grants). The
 *   server does not check it against the requested scope, so return a subset.
 * - `{ approved: false }` — consent denied. The framework redirects to
 *   `redirect_uri` with `error=access_denied`.
 * - A `Response` — short-circuits the rest of the authorize flow and is
 *   returned to the browser as-is. Use this to render a consent page that
 *   later resubmits to the authorize endpoint with the user's decision. Under
 *   `prompt=none` the server answers `consent_required` instead.
 *
 * With `prompt=consent` the server calls it even when the scope is already
 * authorized, and the fourth argument, always passed, says so: ask again
 * rather than reusing a stored grant.
 *
 * When the authorization code grant enables `resourceIndicators` and the
 * request names a `resource`, the fourth argument carries it as
 * `authentication.resource`, exactly as spelled. It is the syntactically
 * valid resource the client asked for, not yet accepted by
 * `acceptedResource`, which runs after consent; do not record consent for it
 * as granted until a code is actually issued. Show it to the person, and
 * key a remembered consent by resource where access differs between
 * resources: the handler is skipped when the `authorizedScope` that
 * `authenticateUser` returns already covers the scope, including under
 * `prompt=none`, and `authenticateUser` receives the same
 * `authentication.resource` so it can return a scope remembered for that
 * resource only.
 */
export type HandleConsentFn<C extends Client> = (
  client: C,
  requestedScope: Scope | undefined,
  user: unknown,
  authentication?: AuthenticationRequest,
) => Promise<{ approved: boolean; scope?: Scope } | Response>;

/** Resolved endpoint URLs for a request (issuer-derived unless overridden). */
export interface ResolvedEndpoints {
  /** Authorization endpoint URL, if resolved. */
  authorization?: string;
  /** Token endpoint URL, if resolved. */
  token?: string;
  /** Token revocation endpoint URL, if resolved. */
  revocation?: string;
  /** Token introspection endpoint URL, if resolved. */
  introspection?: string;
  /** Device authorization endpoint URL, if resolved. */
  deviceAuthorization?: string;
  /** JWKS endpoint URL, if resolved. */
  jwks?: string;
  /** OIDC UserInfo endpoint URL, if resolved. */
  userinfo?: string;
  /** OIDC RP-Initiated Logout end-session endpoint URL, if resolved. */
  endSession?: string;
}

type AdvertisedEndpointKey = keyof ResolvedEndpoints;

type EndpointOption = Extract<
  keyof AuthorizationServerContext<{ client: Client; user: unknown }>,
  `${string}Endpoint`
>;

type DiscoveryEndpointKey = "metadata" | "oidcMetadata";

interface EndpointDefinition {
  path: string;
  methods: readonly string[];
}

interface AdvertisedEndpointDefinition extends EndpointDefinition {
  option: EndpointOption;
  metadata: keyof AuthorizationServerMetadata;
  oidc: boolean;
}

const ENDPOINTS = {
  authorization: {
    option: "authorizationEndpoint",
    path: "/authorize",
    metadata: "authorization_endpoint",
    methods: ["GET", "POST"],
    oidc: false,
  },
  token: {
    option: "tokenEndpoint",
    path: "/token",
    metadata: "token_endpoint",
    methods: ["POST"],
    oidc: false,
  },
  revocation: {
    option: "revocationEndpoint",
    path: "/revoke",
    metadata: "revocation_endpoint",
    methods: ["POST"],
    oidc: false,
  },
  introspection: {
    option: "introspectionEndpoint",
    path: "/introspect",
    metadata: "introspection_endpoint",
    methods: ["POST"],
    oidc: false,
  },
  deviceAuthorization: {
    option: "deviceAuthorizationEndpoint",
    path: "/device_authorization",
    metadata: "device_authorization_endpoint",
    methods: ["POST"],
    oidc: false,
  },
  jwks: {
    option: "jwksEndpoint",
    path: "/jwks",
    metadata: "jwks_uri",
    methods: ["GET"],
    oidc: true,
  },
  userinfo: {
    option: "userinfoEndpoint",
    path: "/userinfo",
    metadata: "userinfo_endpoint",
    methods: ["GET", "POST"],
    oidc: true,
  },
  endSession: {
    option: "endSessionEndpoint",
    path: "/end_session",
    metadata: "end_session_endpoint",
    methods: ["GET", "POST"],
    oidc: true,
  },
  metadata: {
    path: "/.well-known/oauth-authorization-server",
    methods: ["GET"],
  },
  oidcMetadata: {
    path: "/.well-known/openid-configuration",
    methods: ["GET"],
  },
} satisfies Record<AdvertisedEndpointKey, AdvertisedEndpointDefinition> &
  Record<DiscoveryEndpointKey, EndpointDefinition>;

/**
 * Every endpoint the authorization server serves, by name — the eight it can
 * advertise in its metadata (the {@link ResolvedEndpoints} keys) plus
 * `metadata` and `oidcMetadata`, the two discovery documents that are served
 * but never advertised. Index {@link ENDPOINT_PATHS} and
 * {@link ENDPOINT_METHODS} with it to enumerate the whole surface.
 */
export type EndpointKey =
  | "authorization"
  | "token"
  | "revocation"
  | "introspection"
  | "deviceAuthorization"
  | "jwks"
  | "userinfo"
  | "endSession"
  | "metadata"
  | "oidcMetadata";

type EndpointKeysInSync = EndpointKey extends keyof typeof ENDPOINTS
  ? keyof typeof ENDPOINTS extends EndpointKey
    ? true
    : never
  : never;
const _endpointKeysInSync: EndpointKeysInSync = true;

type EndpointEntry = {
  [K in EndpointKey]: readonly [K, (typeof ENDPOINTS)[K]];
}[EndpointKey];

type AdvertisedEndpointEntry = {
  [K in AdvertisedEndpointKey]: readonly [K, (typeof ENDPOINTS)[K]];
}[AdvertisedEndpointKey];

const ENDPOINT_ENTRIES = Object.entries(ENDPOINTS) as EndpointEntry[];

const ADVERTISED_ENTRIES = ENDPOINT_ENTRIES.filter(
  (entry): entry is AdvertisedEndpointEntry => "metadata" in entry[1],
);

const DEVICE_AUTHORIZATION_GRANT_TYPE =
  "urn:ietf:params:oauth:grant-type:device_code";

const AUTHORIZATION_CODE_GRANT_TYPE = "authorization_code";

/**
 * The grant types the built-in slots serve, in the order
 * `grant_types_supported` lists them. A grant in `extra` may not use one.
 */
export const BUILT_IN_GRANT_TYPES: readonly string[] = [
  "authorization_code",
  DEVICE_AUTHORIZATION_GRANT_TYPE,
  "refresh_token",
  "client_credentials",
  "password",
  TOKEN_EXCHANGE_GRANT_TYPE,
];

/**
 * Whether `value` is a well-formed `grant_type`: a non-empty string of
 * visible ASCII (RFC 6749 appendix A.10). Grant types compare by exact
 * string, so a known name in another case (`Password`) is an extension grant
 * type, not the known one. The token endpoint answers a malformed value with
 * `unsupported_grant_type`, and an extra grant must use a well-formed one.
 *
 * @example
 * ```ts
 * import { isGrantType } from "@udibo/oauth2/server/authorization";
 *
 * isGrantType("urn:ietf:params:oauth:grant-type:jwt-bearer"); // true
 * isGrantType("client credentials"); // false
 * ```
 */
export function isGrantType(value: unknown): value is string {
  return typeof value === "string" && /^[\x21-\x7e]+$/.test(value);
}

const SLOT_GRANT_TYPES: Readonly<Record<string, string>> = {
  authorizationCode: "authorization_code",
  deviceCode: DEVICE_AUTHORIZATION_GRANT_TYPE,
  refreshToken: "refresh_token",
  clientCredentials: "client_credentials",
  password: "password",
  tokenExchange: TOKEN_EXCHANGE_GRANT_TYPE,
};

const FORM_CONTENT_TYPE = /^\s*application\/x-www-form-urlencoded\s*(;|$)/i;

const BODY_FRAMING_HEADERS = [
  "content-type",
  "content-length",
  "transfer-encoding",
  "content-encoding",
] as const;

function refuseRequestObject(params: URLSearchParams): void {
  if (params.has("request")) {
    throw new RequestNotSupportedError("request objects are not supported");
  }
  if (params.has("request_uri")) {
    throw new RequestUriNotSupportedError("request_uri is not supported");
  }
}

const SINGLE_VALUED_AUTHORIZE_PARAMETERS = [
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "scope",
  "code_challenge",
  "code_challenge_method",
  "nonce",
] as const;

/**
 * The path each endpoint is served from when the request context supplies only
 * an `issuer` (so the endpoint URL is `${issuer}${path}`). Mount handlers at
 * these paths — as the Hono adapter's `routes()` does — to match what the
 * server advertises in its RFC 8414 metadata.
 *
 * Covers the whole served surface: the eight endpoints the server can advertise,
 * plus the two discovery documents (`metadata` for RFC 8414,
 * `oidcMetadata` for OIDC Discovery) that are served but never advertised.
 * Pair it with {@link ENDPOINT_METHODS} to enumerate path *and* verbs.
 *
 * @example Mount every endpoint yourself
 * ```ts
 * for (const key of Object.keys(ENDPOINT_PATHS) as (keyof typeof ENDPOINT_PATHS)[]) {
 *   app.on([...ENDPOINT_METHODS[key]], ENDPOINT_PATHS[key], handlerFor(key));
 * }
 * ```
 */
export const ENDPOINT_PATHS: Readonly<Record<EndpointKey, string>> =
  Object.fromEntries(
    ENDPOINT_ENTRIES.map(([key, { path }]) => [key, path]),
  ) as Record<EndpointKey, string>;

/**
 * The HTTP methods each endpoint in {@link ENDPOINT_PATHS} answers — `POST` for
 * the token-style endpoints, `GET` for authorize/JWKS/discovery, both for
 * UserInfo and end-session. Read it instead of re-deriving verbs per endpoint, so a hand-rolled
 * mount answers exactly what the built-in `routes()` does.
 *
 * @example
 * ```ts
 * app.on([...ENDPOINT_METHODS.userinfo], ENDPOINT_PATHS.userinfo, handler);
 * ```
 */
export const ENDPOINT_METHODS: Readonly<
  Record<EndpointKey, readonly string[]>
> = Object.fromEntries(
  ENDPOINT_ENTRIES.map(([key, { methods }]) => [key, methods]),
) as Record<EndpointKey, string[]>;

// Every token field #signIdToken reads: a prepared ID token is answered only
// when the issued token agrees on all of them.
function idTokenBasis(token: Token<OAuth2Types>): string {
  return JSON.stringify([
    token.client.id,
    (token.user as { id?: string } | undefined)?.id ?? null,
    token.scope ? [...token.scope].sort() : null,
    token.nonce ?? null,
    token.authenticationContext ?? null,
    token.actor ?? null,
  ]);
}

function withActor(
  claims: Record<string, unknown>,
  actor: ActorClaim | undefined,
): void {
  const act = actor ? copyActor(actor) : null;
  if (act) claims.act = act;
  else delete claims.act;
}

interface AuthorizeRedirectTarget {
  url: URL | null;
  issuer?: string;
}

function authorizationResponseRedirect(target: {
  url: URL;
  issuer?: string;
}): Response {
  if (target.issuer) target.url.searchParams.set("iss", target.issuer);
  return new Response(null, {
    status: 302,
    headers: { Location: target.url.toString(), "Cache-Control": "no-store" },
  });
}

interface ResolvedToken<App extends OAuth2Types> {
  tokenType: "access_token" | "refresh_token";
  token: Token<App> | RefreshToken<App>;
}

const STATIC_CONTEXT_KEYS = [
  "issuer",
  "authorizationEndpoint",
  "tokenEndpoint",
  "revocationEndpoint",
  "introspectionEndpoint",
  "deviceAuthorizationEndpoint",
  "verificationUri",
  "jwksEndpoint",
  "userinfoEndpoint",
  "endSessionEndpoint",
] as const;

function authorizationResolverOf<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App>,
>(
  options: AuthorizationServerOptions<App, Services>,
): (
  request: Request,
) =>
  | AuthorizationServerContext<App, Services>
  | Promise<AuthorizationServerContext<App, Services>> {
  const { resolve, services } = options;
  if (resolve !== undefined && services !== undefined) {
    throw new TypeError("give either services or resolve, not both");
  }
  const given = STATIC_CONTEXT_KEYS.filter((key) => options[key] !== undefined);
  if (resolve !== undefined) {
    if (typeof resolve !== "function") {
      throw new TypeError("resolve must be a function");
    }
    if (given.length > 0) {
      throw new TypeError(
        `with resolve, return ${given.join(", ")} from resolve`,
      );
    }
    return resolve;
  }
  if (typeof services !== "object" || services === null) {
    throw new TypeError("give services or resolve");
  }
  const context = { services } as AuthorizationServerContext<App, Services>;
  for (const key of given) context[key] = options[key];
  Object.freeze(context);
  return () => context;
}

function grantsByType<App extends OAuth2Types<User>, Services>(
  grants: AuthorizationServerGrants<App, Services>,
): Map<string, Grant<App, Services>> {
  const { extra = [], ...slots } = grants;
  const byType = new Map<string, Grant<App, Services>>();
  const register = (grant: Grant<App, Services>): void => {
    if (byType.has(grant.grantType)) {
      throw new Error(
        `two grants use the grant type "${grant.grantType}"; register one`,
      );
    }
    byType.set(grant.grantType, grant);
  };
  for (const [slot, grant] of Object.entries(slots) as [
    string,
    Grant<App, unknown> | undefined,
  ][]) {
    if (!grant) continue;
    const expected = SLOT_GRANT_TYPES[slot];
    if (expected === undefined) {
      throw new Error(
        `grants has no ${slot} slot; register a grant of another type in ` +
          "grants.extra",
      );
    }
    if (grant.grantType !== expected) {
      throw new Error(
        `the ${slot} slot serves "${expected}" but its grant uses ` +
          `"${grant.grantType}"`,
      );
    }
    register(grant as Grant<App, Services>);
  }
  for (const grant of extra) {
    if (!isGrantType(grant.grantType)) {
      throw new Error(
        `the extra grant's grant type ${JSON.stringify(grant.grantType)} ` +
          "is not a non-empty string of visible ASCII",
      );
    }
    if (BUILT_IN_GRANT_TYPES.includes(grant.grantType)) {
      throw new Error(
        `the extra grant "${grant.grantType}" uses a built-in grant type; ` +
          "register it in its own slot",
      );
    }
    register(grant);
  }
  return new Map(
    [...byType].toSorted(([a], [b]) => grantTypeOrder(a) - grantTypeOrder(b)),
  );
}

function grantTypeOrder(grantType: string): number {
  const index = BUILT_IN_GRANT_TYPES.indexOf(grantType);
  return index === -1 ? BUILT_IN_GRANT_TYPES.length : index;
}

/** The implementation behind {@linkcode AuthorizationServer}. */
class AuthorizationServerClass<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
> {
  /**
   * Validates bearer tokens with this server's options: `authenticate`,
   * `assertScope` and the error helpers live here.
   */
  readonly resourceServer: ResourceServer<App>;
  /** When true, handler boundaries rethrow {@linkcode OAuth2Error} instead of returning a response. */
  get throwOnError(): boolean {
    return this.resourceServer.throwOnError;
  }
  set throwOnError(value: boolean) {
    this.resourceServer.throwOnError = value;
    this.#userInfoResourceServer.throwOnError = value;
  }
  readonly #userInfoResourceServer: ResourceServer<App>;
  readonly #clock: Clock;
  /** The grants the server serves, frozen at construction. */
  readonly grants: AuthorizationServerGrants<App, never>;
  readonly #grantsByType: ReadonlyMap<string, Grant<App, unknown>>;
  /** Scopes advertised in RFC 8414 metadata, if configured. */
  scopesSupported?: string[];
  /** Claim names advertised as `claims_supported`, if configured. */
  claimsSupported?: string[];
  /** `Cache-Control` sent with the discovery documents. */
  discoveryCacheControl: string;
  /** OIDC signing keys; the OIDC surface is active when set. */
  signingKeys?: SigningKeyProvider;
  #maxIdTokenBytes: number;
  #endSession?: EndSessionFn<App["client"]>;
  #isPublicSuffix?: IsPublicSuffix;
  #maxBodyBytes: number;
  #promptValuesSupported: readonly string[];
  #acrValuesSupported?: readonly string[];
  #userClaims?: (
    user: App["user"],
    scope?: Scope | null,
    authenticationContext?: AuthenticationContext,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  #introspectionClaims?: (
    token: Token<App>,
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
  #dpop?: DpopOptions;
  #onRotatedOutRevocation?: AuthorizationServerOptions<App>["onRotatedOutRevocation"];
  #canIntrospectToken?: AuthorizationServerOptions<App>["canIntrospectToken"];
  #resolve: (
    request: Request,
  ) =>
    | AuthorizationServerContext<App, Services>
    | Promise<AuthorizationServerContext<App, Services>>;

  /**
   * Creates an authorization server from the given
   * {@linkcode AuthorizationServerOptions}.
   *
   * Each request's `resolve` must return every service method the grants
   * declare in {@linkcode Grant.requiredServices}; a request whose services
   * lack one fails with a {@linkcode ServerError} naming the grant and the
   * first missing service or method.
   *
   * @throws {Error} If `grants` names a slot that does not exist, two grants
   *   use one grant type, a slot holds a grant of another grant type, or an
   *   `extra` grant uses a built-in grant type.
   * @throws {Error} If `requireOidc` is set without `signingKeys`.
   * @throws {RangeError} If `maxBodyBytes` or `maxTokenBodyBytes` is not a
   *   positive integer.
   * @throws {TypeError} If `realm` contains a character outside printable
   *   ASCII, or a `promptValuesSupported` or `acrValuesSupported` entry is
   *   empty or contains a space or non-ASCII character.
   */
  constructor(options: AuthorizationServerOptions<App, Services>) {
    assertNoSubjectOf(options, "AuthorizationServer");
    const resolve = authorizationResolverOf(options);
    const resourceServerOptions = {
      resolve,
      realm: options.realm,
      clockSkewSeconds: options.clockSkewSeconds,
      maxTokenBodyBytes: options.maxTokenBodyBytes,
      errorFormat: options.errorFormat,
      throwOnError: options.throwOnError,
      dpop: options.dpop,
      clock: options.clock,
    };
    this.resourceServer = new ResourceServer<App>({
      ...resourceServerOptions,
      scopeSatisfies: options.scopeSatisfies,
      dpopUrl: (request, context) => {
        const { issuer } = context as AuthorizationServerContext<App>;
        const origin =
          context.origin ?? (issuer ? new URL(issuer).origin : undefined);
        return origin && `${origin}${new URL(request.url).pathname}`;
      },
    });
    this.#userInfoResourceServer = new ResourceServer<App>({
      ...resourceServerOptions,
      dpopUrl: (_request, context) =>
        this.#resolvedEndpoints(context as AuthorizationServerContext<App>)
          .userinfo,
    });
    this.#clock = options.clock ?? systemClock;
    this.#resolve = resolve;
    const grants = Object.freeze({
      ...options.grants,
      ...(options.grants.extra
        ? { extra: Object.freeze([...options.grants.extra]) }
        : {}),
    });
    this.grants = grants as AuthorizationServerGrants<App, never>;
    this.#grantsByType = grantsByType<App, unknown>(
      grants as AuthorizationServerGrants<App, unknown>,
    );
    if (options.services !== undefined) {
      const missing = this.#missingGrantService(options.services);
      if (missing !== undefined) throw new TypeError(missing);
    }
    this.scopesSupported = options.scopesSupported;
    this.claimsSupported = options.claimsSupported;
    this.discoveryCacheControl = options.discoveryCacheControl ?? "no-store";
    this.signingKeys = options.signingKeys;
    this.#maxIdTokenBytes =
      options.maxIdTokenBytes ?? DEFAULT_MAX_ID_TOKEN_BYTES;
    assertTokenBudget(this.#maxIdTokenBytes, "maxIdTokenBytes");
    this.#endSession = options.endSession;
    if (options.requireOidc && !this.signingKeys) {
      throw new Error(
        "requireOidc is set but no signingKeys provider was configured, so " +
          "OIDC issuance is off: this instance would mint no id_token and " +
          "answer 404 from /.well-known/openid-configuration, /jwks, and " +
          "/userinfo. Load the signing key (importSigningKeyJwk) and pass it " +
          "as the signingKeys option, or unset requireOidc if this server is " +
          "plain OAuth2.",
      );
    }
    this.#isPublicSuffix = options.isPublicSuffix;
    this.#maxBodyBytes = options.maxBodyBytes ?? DEFAULT_MAX_BODY_BYTES;
    assertMaxBodyBytes(this.#maxBodyBytes, "maxBodyBytes");
    this.#promptValuesSupported = assertSupportedValues(
      "promptValuesSupported",
      options.promptValuesSupported ?? DEFAULT_PROMPT_VALUES_SUPPORTED,
    );
    if (options.acrValuesSupported) {
      this.#acrValuesSupported = assertSupportedValues(
        "acrValuesSupported",
        options.acrValuesSupported,
      );
    }
    this.#userClaims = options.userClaims;
    this.#introspectionClaims = options.introspectionClaims;
    this.#canIntrospectToken = options.canIntrospectToken;
    this.#onRotatedOutRevocation = options.onRotatedOutRevocation;
    this.#dpop = options.dpop;
  }

  #handleEndpointError(
    error: unknown,
    prepare?: (error: OAuth2Error) => void,
  ): Response {
    rethrowCancellation(error);
    const oauth2Error = toOAuth2Error(error);
    prepare?.(oauth2Error);
    if (this.throwOnError) throw oauth2Error;
    return oauth2ErrorResponse(oauth2Error);
  }

  /**
   * Whether this instance will actually serve the OIDC surface: `true` once
   * `signingKeys` is set, which is what gates `id_token` issuance and the
   * `/jwks`, `/userinfo`, and `openid-configuration` endpoints (they answer
   * 404 while it is `false`).
   *
   * Read it in a readiness probe to keep an instance that booted without its
   * signing key out of the load balancer instead of letting it 404 relying
   * parties. It reports the provider this server configured — not that the
   * provider can produce a key, which surfaces on first use — and it tracks
   * the `signingKeys` field, so it is meaningful from construction onward and
   * follows any later reassignment.
   */
  get oidcEnabled(): boolean {
    return this.signingKeys !== undefined;
  }

  /**
   * Resolves the per-request {@link AuthorizationServerContext}, with every
   * service the server and its grants use. Call it to reach the services
   * outside a server handler, such as from a device verification page.
   */
  async authorizationContext(
    request: Request,
  ): Promise<AuthorizationServerContext<App, Services>> {
    const context = await this.#resolve(request);
    this.#assertGrantServices(context.services);
    return context;
  }

  #assertGrantServices(services: Services): void {
    const missing = this.#missingGrantService(services);
    if (missing !== undefined) throw new ServerError(missing);
  }

  #missingGrantService(services: Services): string | undefined {
    const resolved = services as Record<string, unknown>;
    for (const grant of this.#grantsByType.values()) {
      for (const [name, methods] of Object.entries(
        grant.requiredServices ?? {},
      )) {
        const service = resolved[name] as Record<string, unknown> | null;
        const missing =
          service === undefined || service === null
            ? name
            : methods
                .filter((method) => typeof service[method] !== "function")
                .map((method) => `${name}.${method}`)[0];
        if (missing !== undefined) {
          return (
            `the ${grant.grantType} grant needs ${missing}, ` +
            "which the services do not provide"
          );
        }
      }
    }
    return undefined;
  }

  #resolvedEndpoints(
    context: AuthorizationServerContext<App>,
  ): ResolvedEndpoints {
    const { issuer } = context;
    const endpoints: ResolvedEndpoints = {};
    for (const [key, { option, path }] of ADVERTISED_ENTRIES) {
      endpoints[key] =
        context[option] ?? (issuer ? `${issuer}${path}` : undefined);
    }
    return endpoints;
  }

  /** The resolved endpoint URLs for a request. Used by {@link localAuthServerFetch}. */
  async resolveEndpoints(request: Request): Promise<ResolvedEndpoints> {
    return this.#resolvedEndpoints(await this.authorizationContext(request));
  }

  /**
   * Converts a token to a bearer token response body. `expires_in` is the
   * time left until the token's stored expiry, and is left out for a token
   * that has none.
   */
  bearerToken(token: Token<App>): TokenResponse {
    const bearerToken: TokenResponse = {
      token_type: token.confirmation ? "DPoP" : "Bearer",
      access_token: token.accessToken.expose(),
    };

    if (token.accessTokenExpiresAt) {
      bearerToken.expires_in = Math.round(
        (token.accessTokenExpiresAt.getTime() - this.#clock.now()) / 1000,
      );
    }

    const refreshToken =
      "refreshToken" in token
        ? (token as RefreshToken<App>).refreshToken
        : undefined;
    if (refreshToken !== undefined && !Secret.from(refreshToken).isEmpty) {
      bearerToken.refresh_token = Secret.from(refreshToken).expose();
    }

    if (token.scope) {
      bearerToken.scope = token.scope.toString();
    }

    return bearerToken;
  }

  /**
   * Creates a token response. When the issuing `grant` is passed, an id_token
   * is only minted for grants that represent an end-user authentication
   * (`grant.issuesIdToken !== false`). For the refresh token grant, an
   * id_token over `maxIdTokenBytes` is left out and logged instead of failing
   * the response.
   */
  async createTokenResponse(
    token: Token<App>,
    context: AuthorizationServerContext<App>,
    grant?: Pick<
      Grant<App, Services>,
      "grantType" | "issuesIdToken" | "issuedTokenType"
    >,
  ): Promise<Response> {
    return this.#tokenResponse(
      token,
      grant,
      await this.#responseIdToken(token, context, grant),
    );
  }

  async #responseIdToken(
    token: Token<App>,
    context: AuthorizationServerContext<App>,
    grant?: Pick<Grant<App, Services>, "grantType" | "issuesIdToken">,
  ): Promise<string | undefined> {
    if (grant?.issuesIdToken === false) return undefined;
    return grant?.grantType === "refresh_token"
      ? await this.#refreshedIdToken(token, context)
      : await this.mintIdToken(token, context);
  }

  #tokenResponse(
    token: Token<App>,
    grant: Pick<Grant<App, Services>, "issuedTokenType"> | undefined,
    idToken: string | undefined,
  ): Response {
    const body = this.bearerToken(token);
    if (grant?.issuedTokenType) body.issued_token_type = grant.issuedTokenType;
    if (idToken) body.id_token = idToken;
    return new Response(JSON.stringify(body), {
      status: 200,
      headers: {
        "Content-Type": "application/json;charset=UTF-8",
        "Cache-Control": "no-store",
        Pragma: "no-cache",
      },
    });
  }

  #assertScopeSupported(
    scope: Scope | undefined,
    context: { scopesSupported?: string[] },
  ): void {
    const supported = context.scopesSupported ?? this.scopesSupported;
    if (!scope || !supported) return;
    const vocabulary = new Set(supported);
    for (const token of scope) {
      if (!vocabulary.has(token)) {
        throw new InvalidScopeError(`unsupported scope: ${token}`);
      }
    }
  }

  /** Sets the RFC 6749 §5.2 `no-store` cache headers on an error. */
  private addCacheHeaders(error: OAuth2Error): void {
    error.headers.set("Cache-Control", "no-store");
    error.headers.set("Pragma", "no-cache");
  }

  /**
   * Error-prepare callback for client-authenticated endpoints: cache headers,
   * plus the RFC 6749 §5.2 `WWW-Authenticate: Basic` challenge on a 401 when
   * the request sent an `Authorization` header.
   */
  private prepareClientAuthError(
    request: Request,
  ): (error: OAuth2Error) => void {
    return (error) => {
      this.addCacheHeaders(error);
      if (error.status === 401 && request.headers.get("authorization")) {
        error.headers.set(
          "WWW-Authenticate",
          `Basic realm=${quoteRealm(this.resourceServer.realm)}`,
        );
      }
    };
  }

  #assertGrantAuthorized(client: App["client"], grantType: string): void {
    if (!client.grants?.includes(grantType)) {
      throw new UnauthorizedClientError(
        `client is not authorized to use the ${grantType} grant type`,
      );
    }
  }

  #grantFromBody(body: FormData): Grant<App, unknown> {
    const grantType = body.get("grant_type");
    if (typeof grantType !== "string") {
      throw new InvalidRequestError("grant_type parameter required");
    }
    const grant = isGrantType(grantType)
      ? this.#grantsByType.get(grantType)
      : undefined;
    if (!grant) {
      throw new UnsupportedGrantTypeError("invalid grant_type");
    }
    return grant;
  }

  #assertSingletonParameters(
    body: FormData,
    parameters: readonly string[],
  ): void {
    for (const parameter of parameters) {
      if (body.getAll(parameter).length > 1) {
        throw new InvalidRequestError(
          `${parameter} parameter must not be repeated`,
        );
      }
    }
  }

  #assertTokenSingletonParameters(body: FormData): void {
    this.#assertSingletonParameters(body, ["grant_type"]);
    const grantType = body.get("grant_type");
    const grant =
      typeof grantType === "string"
        ? this.#grantsByType.get(grantType)
        : undefined;
    this.#assertSingletonParameters(body, grant?.singletonParameters ?? []);
  }

  async #readBody(
    request: Request,
    options: { keepReadable?: boolean } = {},
  ): Promise<Uint8Array<ArrayBuffer>> {
    const bytes = await readBoundedBody(
      request,
      this.#maxBodyBytes,
      options,
    ).catch((cause) => {
      throw new InvalidRequestError("request body could not be read", {
        cause,
      });
    });
    if (!bytes) {
      throw new InvalidRequestError(
        `request body exceeds ${this.#maxBodyBytes} bytes`,
        { status: 413 },
      );
    }
    return bytes;
  }

  async #beginClientAuthenticatedRequest<
    G extends Grant<App, unknown> | undefined = undefined,
  >(
    request: Request,
    options: {
      grantFromBody?: (body: FormData) => G;
      requiredGrantType?: string;
      validateBody?: (body: FormData) => void;
    } = {},
  ): Promise<{
    context: AuthorizationServerContext<App, Services>;
    body: FormData;
    client: AuthenticatedClient<App["client"]>;
    grant: G;
  }> {
    if (request.method !== "POST") {
      throw new InvalidRequestError("method must be POST");
    }

    const contentType = request.headers.get("content-type");
    if (!contentType?.includes("application/x-www-form-urlencoded")) {
      throw new InvalidRequestError(
        "content-type header must be application/x-www-form-urlencoded",
      );
    }

    const bytes = await this.#readBody(request, { keepReadable: true });
    const body = await new Response(bytes, {
      headers: { "content-type": contentType },
    })
      .formData()
      .catch(() => {
        throw new InvalidRequestError(
          "body must be application/x-www-form-urlencoded",
        );
      });

    this.#assertSingletonParameters(body, ["client_id", "client_secret"]);
    options.validateBody?.(body);

    const context = await this.authorizationContext(request);

    const grant = options.grantFromBody?.(body) as G;
    const client = grant
      ? await grant.authenticateClient({ request, body }, context.services)
      : await this.authenticateClient(request, body, context.services);
    if (typeof client?.method !== "string" || client.method === "") {
      throw new ServerError(
        `the ${grant?.grantType ?? "server"} client authentication returned ` +
          "no method",
      );
    }

    const grantType = grant?.grantType ?? options.requiredGrantType;
    if (grantType) this.#assertGrantAuthorized(client.client, grantType);

    return { context, body, client, grant };
  }

  /**
   * Handles a token request (POST /token).
   * Supports multiple grant types based on the configured grants.
   *
   * A malformed request — wrong method, a content-type other than
   * `application/x-www-form-urlencoded`, no `grant_type`, or a repeated
   * recognized singleton form parameter — is a 400
   * `invalid_request`. A `grant_type` with no registered grant is
   * `unsupported_grant_type`, checked before client authentication; a client
   * not registered for the grant is `unauthorized_client`. A body over
   * {@linkcode AuthorizationServerOptions.maxBodyBytes} is a 413
   * `invalid_request`, refused before the request context is resolved.
   */
  async handleTokenRequest(request: Request): Promise<Response> {
    try {
      const { context, body, client, grant } =
        await this.#beginClientAuthenticatedRequest(request, {
          grantFromBody: (body) => this.#grantFromBody(body),
          validateBody: (body) => this.#assertTokenSingletonParameters(body),
        });
      const scopeText = body.get("scope");
      this.#assertScopeSupported(
        typeof scopeText === "string" ? parseScope(scopeText) : undefined,
        context,
      );

      const binding = await this.#tokenRequestBinding(
        request,
        client.client,
        context,
      );
      let prepared: { basis: string; idToken: string | undefined } | undefined;
      const responseIdToken = async (issued: Token<App>) => {
        const idToken = await this.#responseIdToken(issued, context, grant);
        if (
          grant.grantType === AUTHORIZATION_CODE_GRANT_TYPE &&
          !body.has("code_verifier") &&
          !idToken
        ) {
          throw new InvalidGrantError("invalid code");
        }
        return idToken;
      };
      const prepareResponse = async (issued: Token<OAuth2Types>) => {
        prepared = undefined;
        prepared = {
          basis: idTokenBasis(issued),
          idToken: await responseIdToken(issued as Token<App>),
        };
      };
      const token = await grant.token(
        { request, body, prepareResponse },
        context.services,
        client,
        binding,
      );
      await this.#assertBound(
        token,
        client.client,
        binding,
        context,
        grant.grantType,
      );

      return this.#tokenResponse(
        token,
        grant,
        prepared?.basis === idTokenBasis(token)
          ? prepared.idToken
          : await responseIdToken(token),
      );
    } catch (error) {
      return this.#handleEndpointError(
        error,
        this.prepareClientAuthError(request),
      );
    }
  }

  async #tokenRequestBinding(
    request: Request,
    client: App["client"],
    context: AuthorizationServerContext<App>,
  ): Promise<TokenRequestBinding | undefined> {
    const dpop = this.#dpop;
    if (!dpop) {
      if (client.dpopBoundAccessTokens) {
        throw new ServerError(
          "client requires DPoP but the server has no dpop option",
        );
      }
      return undefined;
    }
    const url = this.#resolvedEndpoints(context).token;
    if (!url) {
      throw new ServerError("DPoP needs a resolved token endpoint URL");
    }
    const nonceRequired = dpop.nonce
      ? ((await dpop.nonce.required?.(client)) ?? true)
      : false;
    const proof = await verifyDpopProof(
      request.headers,
      { method: "POST", url, nonceRequired },
      { clock: this.#clock, ...dpop },
    );
    if (proof) return { confirmation: { jkt: proof.jkt } };
    if (client.dpopBoundAccessTokens) {
      throw new InvalidDpopProofError("DPoP proof required");
    }
    return undefined;
  }

  async #assertBound(
    token: Token<App>,
    client: App["client"],
    binding: TokenRequestBinding | undefined,
    context: AuthorizationServerContext<App>,
    grantType: string,
  ): Promise<void> {
    const jkt = binding?.confirmation?.jkt;
    if (token.confirmation === undefined) {
      if (jkt === undefined || !client.dpopBoundAccessTokens) return;
      await this.#revokeUnbound(token, context);
      throw new ServerError("grant did not bind the token to the DPoP key");
    }
    const { tokenService } = context.services;
    const stored = await tokenService.getToken(token.accessToken.expose());
    const refreshToken = (token as Partial<RefreshToken<App>>).refreshToken;
    const storedRefresh = refreshToken
      ? await tokenService.getRefreshToken(refreshToken.expose())
      : undefined;
    const missing = !stored || (refreshToken !== undefined && !storedRefresh);
    const changed =
      token.confirmation.jkt !== jkt ||
      (stored && stored.confirmation?.jkt !== jkt) ||
      (storedRefresh && storedRefresh.confirmation?.jkt !== jkt);
    if (missing || changed) {
      await this.#revokeUnbound(token, context);
      if (
        !changed &&
        (grantType === "authorization_code" ||
          grantType === "refresh_token" ||
          grantType === TOKEN_EXCHANGE_GRANT_TYPE)
      ) {
        console.warn(
          "[@udibo/oauth2] a new DPoP-bound token was gone when read back: it was revoked, as a replay does, or the token store lost it",
        );
        throw new InvalidGrantError("grant was revoked");
      }
      throw new ServerError("token storage did not preserve the DPoP binding");
    }
  }

  async #revokeUnbound(
    token: Token<App>,
    context: AuthorizationServerContext<App>,
  ): Promise<void> {
    try {
      await context.services.tokenService.revoke(
        token.accessToken.expose(),
        "access_token",
      );
    } catch (error) {
      console.error(
        "[@udibo/oauth2] could not revoke a token refused for its DPoP binding:",
        error instanceof Error ? error.message : error,
      );
    }
  }

  /**
   * Mint an OIDC id_token for a user-bound token whose scope includes
   * `openid`, or `undefined` when the OIDC surface is off (no signing keys),
   * the token has no user, the scope lacks `openid`, or no issuer resolved.
   * The id_token's `aud` is the client id and it expires one hour after
   * issue. Its `auth_time` and `acr` are the token's recorded
   * `authenticationContext`, present exactly when the context has them,
   * whatever `userClaims` returns. Throws a `ServerError` when the signed
   * token is longer than `maxIdTokenBytes`.
   */
  async mintIdToken(
    token: Token<App>,
    context: AuthorizationServerContext<App>,
  ): Promise<string | undefined> {
    const signed = await this.#signIdToken(token, context);
    if (!signed) return undefined;
    assertTokenWithinBudget(signed.idToken, this.#maxIdTokenBytes, {
      kind: "ID token",
      alg: signed.alg,
      clientId: token.client.id,
      option: "maxIdTokenBytes",
      advice:
        "raise maxIdTokenBytes for clients that keep ID tokens out of cookies",
    });
    return signed.idToken;
  }

  async #refreshedIdToken(
    token: Token<App>,
    context: AuthorizationServerContext<App>,
  ): Promise<string | undefined> {
    const signed = await this.#signIdToken(token, context);
    if (!signed) return undefined;
    if (isWithinTokenBudget(signed.idToken, this.#maxIdTokenBytes)) {
      return signed.idToken;
    }
    console.error(
      `[@udibo/oauth2] left the ${signed.alg} ID token for client ${token.client.id} out of a refresh response: it is ${signed.idToken.length} bytes, over the ${this.#maxIdTokenBytes}-byte maxIdTokenBytes budget`,
    );
    return undefined;
  }

  async #signIdToken(
    token: Token<App>,
    context: AuthorizationServerContext<App>,
  ): Promise<{ idToken: string; alg: string } | undefined> {
    if (!this.signingKeys || !token.user || !context.issuer) return undefined;
    if (!token.scope?.has("openid")) return undefined;

    const key = await this.#idTokenSigningKey(token.client);
    const now = epochSeconds(this.#clock);
    const claims: Record<string, unknown> = {
      ...(await this.#oidcClaims(
        token.user,
        token.scope,
        token.authenticationContext,
      )),
      iss: context.issuer,
      aud: token.client.id,
      iat: now,
      exp: now + 3600,
    };
    if (token.nonce) claims.nonce = token.nonce;
    else delete claims.nonce;
    const event = token.authenticationContext;
    if (event?.auth_time !== undefined) claims.auth_time = event.auth_time;
    else delete claims.auth_time;
    if (event?.acr !== undefined) claims.acr = event.acr;
    else delete claims.acr;
    withActor(claims, token.actor);
    return { idToken: await signJwt(key, claims), alg: key.alg };
  }

  async #idTokenSigningKey(client: App["client"]): Promise<SigningKey> {
    return await clientSigningKey(
      this.signingKeys!,
      client,
      client.idTokenSignedResponseAlg,
      "ID tokens",
    );
  }

  async #oidcClaims(
    user: App["user"],
    scope?: Scope | null,
    authenticationContext?: AuthenticationContext,
  ): Promise<Record<string, unknown>> {
    return {
      ...((await this.#userClaims?.(
        user,
        scope,
        snapshotAuthenticationContext(authenticationContext),
      )) ?? {}),
      sub: subjectOf(user),
    };
  }

  /**
   * Handles an OIDC discovery request (GET /.well-known/openid-configuration):
   * the RFC 8414 metadata document including the OIDC fields. 404 when OIDC
   * issuance is off (no signing keys), so relying parties fail fast instead of
   * reading a document missing its REQUIRED OIDC members.
   */
  async handleOidcMetadataRequest(request: Request): Promise<Response> {
    if (!this.signingKeys) {
      return this.#handleEndpointError(
        new OAuth2Error("OIDC issuance is not enabled", {
          status: 404,
          extensions: { error: "not_found" },
        }),
      );
    }
    return await this.handleMetadataRequest(request);
  }

  /**
   * Handles a JWKS request (GET /jwks): the public signing keys id_tokens and
   * JWT access tokens verify against. 404 when OIDC issuance is off.
   */
  async handleJwksRequest(_request: Request): Promise<Response> {
    if (!this.signingKeys) {
      return this.#handleEndpointError(
        new OAuth2Error("OIDC issuance is not enabled", {
          status: 404,
          extensions: { error: "not_found" },
        }),
      );
    }
    try {
      const jwks = await this.signingKeys.getPublicJwks();
      return new Response(JSON.stringify(jwks), {
        status: 200,
        headers: {
          "Content-Type": "application/json;charset=UTF-8",
          "Cache-Control": "public, max-age=300",
        },
      });
    } catch (error) {
      return this.#handleEndpointError(error);
    }
  }

  /**
   * Handles an OIDC UserInfo request (GET/POST /userinfo): validates the
   * bearer token (which must carry the `openid` scope and a user) and returns
   * `sub` plus any configured `userClaims`.
   *
   * Failures follow RFC 6750 Section 3.1, which OIDC Core Section 5.3.3 defers
   * to: a missing, malformed, or expired token is a 401 (`invalid_token`,
   * omitted from the challenge when no credentials were presented at all),
   * while a **valid** token that simply lacks the `openid` scope is a 403
   * `insufficient_scope` whose challenge names `scope="openid"`. The
   * distinction matters to relying parties — a 401 tells an RP its credential
   * is bad, so answering one for a scope problem sends it to refresh a token
   * that will fail again the same way.
   */
  async handleUserInfoRequest(request: Request): Promise<Response> {
    try {
      const { user, scope, token } =
        await this.#userInfoResourceServer.authenticate(request);
      this.#userInfoResourceServer.assertScope(scope, new Scope("openid"));
      if (!user) {
        throw new InvalidTokenError("access token has no resource owner");
      }
      const claims = await this.#oidcClaims(
        user,
        scope,
        token.authenticationContext,
      );
      withActor(claims, token.actor);
      return new Response(JSON.stringify(claims), {
        status: 200,
        headers: {
          "Content-Type": "application/json;charset=UTF-8",
          "Cache-Control": "no-store",
        },
      });
    } catch (error) {
      return this.#userInfoResourceServer.handleAuthError(error);
    }
  }

  /**
   * Handles an OIDC RP-Initiated Logout request (GET/POST /end_session).
   *
   * The server does not know what a session **is** — that is the app's — so
   * `endSession` does the ending and this method does the protocol around it:
   * identifying the relying party, authorizing the return trip, and shaping
   * the response. `endSession` is always called, even when nothing else about
   * the client, hint, or redirect checks out, because a logout that refuses to
   * log anyone out is the worst possible failure mode for this endpoint. The
   * sole exception is a `client_id` that is not among the audiences of a
   * verified `id_token_hint` sent with it: OIDC RP-Initiated Logout 1.0 §2
   * requires the two to agree, so that request is a 400 `invalid_request`
   * and ends no session.
   *
   * **Authorizing `post_logout_redirect_uri` is the whole security surface.**
   * It is matched by **exact string** against the resolved client's
   * {@link Client.postLogoutRedirectUris} — no patterns, no prefixes,
   * unlike the authorization endpoint's redirect matching. A logout redirect
   * carries no code to steal, but an unvalidated one is an open redirect on the
   * IDP's own domain, which is a phishing primitive: the victim really did just
   * come from your login page. When no client resolves, or the URI is not
   * registered, the browser is **not** sent there — it goes to `fallback` if
   * the app supplied one, or gets a bare 204.
   *
   * `id_token_hint` is verified against the server's published keys, chosen
   * by the header's `kid` (the current signing key when it has none), so a
   * hint signed by a key kept for verification after a rotation still
   * verifies. Its `iss` must be the request's resolved issuer and its `typ`,
   * when present, must be `JWT`, so neither another issuer's token signed with
   * the same key nor an RFC 9068 access token is read as a hint. Its expiry is
   * ignored: by the time anyone logs out the id_token naming their session has
   * usually expired, and it is a hint, not authority. `client_id`,
   * when sent, names the client ahead of the hint's audience, and when both
   * are sent `client_id` must be one of the hint's audiences — a mismatch is
   * a 400 `invalid_request` (OIDC RP-Initiated Logout 1.0 §2). `state` rides
   * along only to a URI that passed authorization. A POST body over
   * {@linkcode AuthorizationServerOptions.maxBodyBytes} is a 413
   * `invalid_request`, refused before `endSession` runs. The redirect and the
   * 204 carry `Cache-Control: no-store`, replacing any `Cache-Control` among
   * the headers `endSession` returned.
   *
   * Wire the app's session teardown through the `endSession` **constructor
   * option**; this method answers 404 without it, and the discovery document
   * omits `end_session_endpoint` to match.
   *
   * @example
   * ```ts
   * const server = new AuthorizationServer({
   *   resolve,
   *   grants,
   *   signingKeys,
   *   endSession: async ({ request, subject }) => {
   *     const session = await sessions.fromRequest(request);
   *     if (subject && session && session.userId !== subject) {
   *       return { refused: true, fallback: "/" };
   *     }
   *     if (session) await sessions.delete(session.id);
   *     return { headers: { "Set-Cookie": clearSessionCookie() }, fallback: "/" };
   *   },
   * });
   * app.all("/end_session", (c) => server.handleEndSessionRequest(c.req.raw));
   * ```
   */
  async handleEndSessionRequest(request: Request): Promise<Response> {
    const endSession = this.#endSession;
    if (!endSession) return new Response(null, { status: 404 });
    try {
      let context: Promise<AuthorizationServerContext<App>> | undefined;
      const resolveContext = () =>
        (context ??= this.authorizationContext(request));
      const params = await this.#endSessionParameters(request, resolveContext);
      const client = await this.#resolveEndSessionClient(
        params,
        resolveContext,
      );
      const result =
        (await endSession({
          request,
          client,
          subject: params.subject,
          logoutHint: params.logoutHint,
        })) ?? {};

      const headers = new Headers(result.refused ? undefined : result.headers);
      headers.set("Cache-Control", "no-store");
      const authorized = result.refused
        ? undefined
        : this.#postLogoutRedirect(client, params);
      const target = authorized ?? result.fallback;
      if (!target) return new Response(null, { status: 204, headers });
      headers.set("Location", target);
      return new Response(null, { status: 302, headers });
    } catch (error) {
      return this.#handleEndpointError(error);
    }
  }

  // RP-Initiated Logout §2: parameters come from the GET query or POST body.
  async #endSessionParameters(
    request: Request,
    resolveContext: () => Promise<AuthorizationServerContext<App>>,
  ): Promise<EndSessionParameters> {
    const url = new URL(request.url);
    const params =
      request.method === "POST"
        ? new URLSearchParams(
            new TextDecoder().decode(await this.#readBody(request)),
          )
        : url.searchParams;
    const idTokenHint = params.get("id_token_hint");
    const hint = idTokenHint
      ? await this.#readIdTokenHint(idTokenHint, resolveContext)
      : null;
    const clientId = params.get("client_id");
    if (
      clientId &&
      hint &&
      hint.audiences.length > 0 &&
      !hint.audiences.includes(clientId)
    ) {
      throw new InvalidRequestError(
        "client_id does not match the audience of id_token_hint",
      );
    }
    return {
      clientId: clientId ?? hint?.audiences[0] ?? null,
      subject: hint?.subject ?? null,
      postLogoutRedirectUri: params.get("post_logout_redirect_uri") ?? null,
      state: params.get("state") ?? null,
      logoutHint: params.get("logout_hint") ?? null,
    };
  }

  async #readIdTokenHint(
    idTokenHint: string,
    resolveContext: () => Promise<AuthorizationServerContext<App>>,
  ): Promise<{ subject: string | null; audiences: string[] } | null> {
    const header = jwtHeader(idTokenHint);
    if (!header || !isIdTokenType(header.typ)) return null;
    const publicJwk = await this.#hintVerificationKey(header.kid);
    if (!publicJwk) return null;
    const payload = await verifyJwt(idTokenHint, publicJwk, {
      ignoreExpiration: true,
    });
    if (!payload) return null;
    const issuer = await resolveContext().then(
      (context) => context.issuer,
      () => undefined,
    );
    if (!issuer || payload.iss !== issuer) return null;
    const aud = payload.aud;
    const audiences =
      typeof aud === "string"
        ? [aud]
        : Array.isArray(aud)
          ? aud.filter((value): value is string => typeof value === "string")
          : [];
    return {
      subject: typeof payload.sub === "string" ? payload.sub : null,
      audiences,
    };
  }

  async #hintVerificationKey(kid: unknown): Promise<JsonWebKey | undefined> {
    if (!this.signingKeys) return undefined;
    if (typeof kid !== "string") {
      return (await this.signingKeys.getSigningKey()).publicJwk;
    }
    const { keys } = await this.signingKeys.getPublicJwks();
    return keys.find((key) => (key as { kid?: unknown }).kid === kid);
  }

  async #resolveEndSessionClient(
    params: EndSessionParameters,
    resolveContext: () => Promise<AuthorizationServerContext<App>>,
  ): Promise<App["client"] | null> {
    if (!params.clientId) return null;
    const { services } = await resolveContext();
    try {
      return (await services.clientService.get(params.clientId)) ?? null;
    } catch {
      return null;
    }
  }

  #postLogoutRedirect(
    client: App["client"] | null,
    params: EndSessionParameters,
  ): string | undefined {
    const requested = params.postLogoutRedirectUri;
    if (!requested || !client) return undefined;
    const registered = client.postLogoutRedirectUris ?? [];
    if (!registered.includes(requested)) return undefined;
    if (!params.state) return requested;
    const url = new URL(requested);
    url.searchParams.set("state", params.state);
    return url.toString();
  }

  /**
   * Returns an authorization request in its GET form. A `POST` whose URL
   * names no `client_id` is an authorization request sent as an
   * `application/x-www-form-urlencoded` body (OpenID Connect Core §3.1.2.1):
   * it becomes a `GET` to the same URL whose query carries the body's
   * parameters after any the URL already had, with the original headers and
   * signal. The body is read from a clone, so the original stays readable.
   * Any other request is returned as it is, including a `POST` whose URL
   * carries `client_id`, such as a consent form submitted back to the
   * authorization request's own URL, which is served from its query.
   *
   * {@linkcode AuthorizationServer.handleAuthorizeRequest} does this itself
   * and passes the GET form to `authenticateUser`. Call it first when your
   * route reads authorization parameters from the request URL itself, such as
   * a sign-in return URL built in a consent handler, so a POSTed request
   * returns the user to a URL that still carries its parameters.
   *
   * @throws {InvalidRequestError} If a `POST` body is not form-encoded or
   *   cannot be read (400), or exceeds
   *   {@linkcode AuthorizationServerOptions.maxBodyBytes} (413).
   */
  async authorizeRequestAsGet(request: Request): Promise<Request> {
    const url = new URL(request.url);
    if (request.method !== "POST" || url.searchParams.has("client_id")) {
      return request;
    }
    if (!FORM_CONTENT_TYPE.test(request.headers.get("content-type") ?? "")) {
      throw new InvalidRequestError(
        "content-type header must be application/x-www-form-urlencoded",
      );
    }
    const body = new URLSearchParams(
      new TextDecoder().decode(
        await this.#readBody(request, { keepReadable: true }),
      ),
    );
    for (const [name, value] of body) url.searchParams.append(name, value);
    const headers = new Headers(request.headers);
    for (const name of BODY_FRAMING_HEADERS) headers.delete(name);
    return inboundGetRequest(request, url, headers);
  }

  /**
   * Parses authorization request parameters from the query string.
   *
   * Reads only `url.searchParams`. Pass a `POST` authorization request
   * through {@linkcode AuthorizationServer.authorizeRequestAsGet} first;
   * {@linkcode AuthorizationServer.handleAuthorizeRequest} does.
   *
   * @throws {InvalidRequestError} If `response_type`, `client_id`,
   *   `redirect_uri`, `state`, `scope`, `code_challenge`,
   *   `code_challenge_method` or `nonce` appears more than once (RFC 6749
   *   Section 3.1), so no parser reads a different value than the one the code
   *   is issued for.
   */
  parseAuthorizeParameters(request: Request): AuthorizeParameters {
    const url = new URL(request.url);
    const params = url.searchParams;
    for (const parameter of SINGLE_VALUED_AUTHORIZE_PARAMETERS) {
      if (params.getAll(parameter).length > 1) {
        throw new InvalidRequestError(
          `${parameter} parameter must not be repeated`,
        );
      }
    }

    return {
      responseType: params.get("response_type") ?? undefined,
      clientId: params.get("client_id") ?? undefined,
      redirectUri: params.get("redirect_uri") ?? undefined,
      state: params.get("state") ?? undefined,
      scope: params.get("scope") ?? undefined,
      challenge: params.get("code_challenge") ?? undefined,
      challengeMethod: params.get("code_challenge_method") ?? undefined,
      nonce: params.get("nonce") ?? undefined,
      acrValues: params.get("acr_values") ?? undefined,
      maxAge: params.get("max_age") ?? undefined,
      prompt: params.get("prompt") ?? undefined,
    };
  }

  /**
   * Handles an authorization request (GET or POST /authorize).
   * Used for the authorization code flow.
   *
   * A `POST` whose URL names no `client_id` carries its parameters as an
   * `application/x-www-form-urlencoded` body (OpenID Connect Core §3.1.2.1)
   * and is handled as its GET form from
   * {@linkcode AuthorizationServer.authorizeRequestAsGet}, which
   * `authenticateUser` and `generateAuthorizationCode` receive as their
   * request. A body that is not form-encoded is a 400 `invalid_request`, and
   * one past `maxBodyBytes` a 413.
   *
   * Request objects are not supported: a request carrying `request` fails
   * with `request_not_supported`, and one carrying `request_uri` with
   * `request_uri_not_supported` (OpenID Connect Core §6, RFC 9101 §6.3),
   * reported like the other failures below rather than processed without
   * them.
   *
   * Once a redirect target is verified — the requested `redirect_uri` matched
   * a registration, or the request omitted it and the client registers exactly
   * one redirect URI, a literal, which is used — failures are reported to it as
   * an RFC 6749 Section 4.1.2.1 error redirect; before that they are error
   * responses from this endpoint, since there is no verified place to send the
   * user back to.
   *
   * Every redirect to the client, the code and the error alike, carries `iss`
   * set to the request's resolved issuer (RFC 9207), replacing any `iss` the
   * registered `redirect_uri` itself carries. A request that resolves no
   * `issuer` sends none. Each of those redirects is sent with
   * `Cache-Control: no-store`.
   *
   * When the authorization code grant enables `resourceIndicators`, the
   * request may carry one `resource` (RFC 8707). A malformed or repeated value,
   * or one the code grant's `ResourcePolicy` does not accept for
   * the signed-in user and the consented scope, is `invalid_target`, reported
   * like the other failures above. The policy is consulted even when no
   * resource was named, and the accepted value is stored with the code. The
   * policy's fifth argument is `{ grantType: "authorization_code" }`, and
   * `authenticateUser` and `handleConsent` receive the named resource as
   * `authentication.resource`. `authenticateUser` also receives the validated
   * client, requested scope and redirect URI
   * ({@linkcode AuthorizeAuthenticationRequest}).
   * A code returned without the accepted resource, such as from a
   * `generateAuthorizationCode` override that drops it, is never sent: the
   * request fails with `server_error`.
   *
   * Requires a grant extending {@linkcode AuthorizationCodeGrant} registered
   * under `authorization_code`; without one the endpoint answers 500
   * `server_error` (or rethrows, with `throwOnError`).
   *
   * @param request The incoming request
   * @param authenticateUser Function to authenticate the user
   * @param handleConsent Optional function to handle user consent
   * @returns A Response (redirect to client or error page)
   */
  async handleAuthorizeRequest(
    request: Request,
    authenticateUser: AuthenticateUserFn<App>,
    handleConsent?: HandleConsentFn<App["client"]>,
  ): Promise<Response> {
    const target: AuthorizeRedirectTarget = { url: null };
    try {
      return await this.#authorize(
        await this.authorizeRequestAsGet(request),
        target,
        authenticateUser,
        handleConsent,
      );
    } catch (error) {
      return this.#authorizeErrorResponse(error, target);
    }
  }

  async #authorize(
    request: Request,
    target: AuthorizeRedirectTarget,
    authenticateUser: AuthenticateUserFn<App>,
    handleConsent?: HandleConsentFn<App["client"]>,
  ): Promise<Response> {
    const params = this.parseAuthorizeParameters(request);
    const grant = this.#authorizationCodeGrant();
    const { services, issuer, scopesSupported } =
      await this.authorizationContext(request);
    const client = await this.#resolveAuthorizeClient(
      grant,
      params.clientId,
      services,
    );

    const redirectUri = this.#resolveRedirectUri(client, params.redirectUri);
    const redirectUrl = new URL(redirectUri);
    target.url = redirectUrl;
    target.issuer = issuer;

    if (params.state) redirectUrl.searchParams.set("state", params.state);
    refuseRequestObject(new URL(request.url).searchParams);
    if (!params.state) {
      throw new InvalidRequestError("state required");
    }

    this.#validateResponseType(params.responseType);
    const requestedScope = parseScope(params.scope);
    this.#assertScopeSupported(requestedScope, { scopesSupported });
    this.#validateChallenge(grant, params);
    if (!params.challenge) {
      if (
        !params.nonce ||
        !requestedScope?.has("openid") ||
        !issuer ||
        !this.signingKeys
      ) {
        throw new InvalidRequestError(
          "code_challenge required without an OpenID Connect nonce",
        );
      }
      // The client-service contract resolves public clients without a secret.
      const probe = await fixedAnswer(() =>
        services.clientService.getAuthenticated(client.id),
      );
      if (!probe || probe.value) {
        throw new InvalidRequestError(
          "code_challenge required for public clients",
        );
      }
    }
    const thumbprints = this.#dpop
      ? new URL(request.url).searchParams.getAll("dpop_jkt")
      : [];
    const dpopJkt = thumbprints[0];
    // A SHA-256 thumbprint ends with four data bits and two zero pad bits.
    if (
      thumbprints.length > 1 ||
      (dpopJkt !== undefined &&
        !/^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/.test(dpopJkt))
    ) {
      throw new InvalidRequestError("invalid dpop_jkt");
    }
    const resourcePolicy = grant.resourcePolicy;
    const resource = resourcePolicy
      ? resourceIndicatorOf(new URL(request.url).searchParams)
      : undefined;
    const requested = parseAuthenticationRequest(
      new URL(request.url).searchParams,
      this.#promptValuesSupported,
    );
    const authentication: AuthorizeAuthenticationRequest<App["client"]> = {
      ...requested,
      ...(resource === undefined ? {} : { resource }),
      client,
      ...(requestedScope ? { requestedScope } : {}),
      redirectUri,
    };
    const silent = authentication.prompt.includes("none");

    const authResult = await authenticateUser(request, authentication);
    if (authResult instanceof Response) {
      if (!silent) return authResult;
      await authResult.body?.cancel();
      throw new LoginRequiredError("the user must sign in");
    }
    if (!authResult) {
      throw new AccessDeniedError("authentication required");
    }
    const shortfall = authenticationShortfall(
      authentication,
      authResult,
      this.#clock.now(),
    );
    if (shortfall) throw new LoginRequiredError(shortfall);
    const { user, authorizedScope } = authResult;
    const actor =
      authResult.actor == null ? undefined : copyActor(authResult.actor);
    if (actor === null) {
      throw new ServerError("authorization code actor is malformed");
    }
    const authenticationContext = snapshotAuthenticationContext(
      authResult.authenticationContext,
    );

    const consented = await this.#resolveScopeAndConsent({
      grant,
      services,
      client,
      user,
      requestedScope,
      authorizedScope,
      handleConsent,
      authentication: actor ? { ...authentication, actor } : authentication,
    });
    if (consented instanceof Response) return consented;
    if (!params.challenge && !consented.scope?.has("openid")) {
      throw new InvalidRequestError("code_challenge required without openid");
    }
    if (
      resourcePolicy &&
      (await resourcePolicy.acceptedResource(
        client,
        user,
        resource,
        consented.scope,
        { grantType: AUTHORIZATION_CODE_GRANT_TYPE },
      )) !== true
    ) {
      throw new InvalidTargetError("invalid resource");
    }

    const authorizationCode = await grant.generateAuthorizationCode(
      {
        client,
        user,
        scope: consented.scope,
        redirectUri: params.redirectUri ?? null,
        challenge: params.challenge ?? null,
        challengeMethod: params.challengeMethod ?? null,
        nonce: params.nonce ?? null,
        resource: resource ?? null,
        ...(dpopJkt !== undefined ? { dpopJkt } : {}),
        authenticationContext,
        actor: actor ?? null,
      },
      services as unknown as AuthorizationCodeGrantServices<App>,
    );

    if (dpopJkt !== undefined && authorizationCode.dpopJkt !== dpopJkt) {
      throw new ServerError("authorization code did not keep its DPoP binding");
    }
    if (
      resourcePolicy &&
      (authorizationCode.resource ?? undefined) !== resource
    ) {
      throw new ServerError("authorization code did not keep its resource");
    }
    redirectUrl.searchParams.set("code", authorizationCode.code.expose());
    return authorizationResponseRedirect({ url: redirectUrl, issuer });
  }

  #authorizeErrorResponse(
    error: unknown,
    target: AuthorizeRedirectTarget,
  ): Response {
    const redirectUrl = target.url;
    if (
      !redirectUrl ||
      !(error instanceof Error) ||
      !isLocalOAuth2Error(error)
    ) {
      return this.#handleEndpointError(error);
    }

    const { searchParams } = redirectUrl;
    searchParams.set("error", error.extensions.error ?? "server_error");
    // Use detail, never raw error.message, so 5xx server_error detail isn't leaked into the redirect.
    const description = error.extensions.error_description ?? error.detail;
    if (description) {
      searchParams.set("error_description", description);
    }
    const errorUri = error.extensions.error_uri ?? error.type;
    if (errorUri) {
      searchParams.set("error_uri", errorUri);
    }
    return authorizationResponseRedirect({
      url: redirectUrl,
      issuer: target.issuer,
    });
  }

  #authorizationCodeGrant(): AuthorizationCodeGrant<App> {
    const grant = this.grants.authorizationCode;
    if (!grant) {
      throw new ServerError("missing authorization code grant");
    }
    return grant;
  }

  #deviceAuthorizationGrant(): DeviceAuthorizationGrant<App> {
    const grant = this.grants.deviceCode;
    if (!grant) {
      throw new ServerError("device authorization grant not configured");
    }
    return grant;
  }

  async #resolveAuthorizeClient(
    grant: AuthorizationCodeGrant<App>,
    clientId: string | undefined,
    services: AuthorizationServerServices<App>,
  ): Promise<App["client"]> {
    if (!clientId) {
      throw new InvalidRequestError("client_id parameter required");
    }
    const client = await grant.getClient(clientId, services.clientService);
    this.#assertGrantAuthorized(client, AUTHORIZATION_CODE_GRANT_TYPE);
    return client;
  }

  #resolveRedirectUri(client: App["client"], redirectUri?: string): string {
    if (!client.redirectUris?.length) {
      throw new UnauthorizedClientError("no authorized redirect_uri");
    }
    if (
      redirectUri &&
      !matchRedirectUri(client.redirectUris, redirectUri, this.#isPublicSuffix)
    ) {
      throw new UnauthorizedClientError("redirect_uri not authorized");
    }

    if (redirectUri) return redirectUri;
    if (client.redirectUris.length > 1) {
      throw new InvalidRequestError(
        "redirect_uri required when more than one redirect_uri is registered",
      );
    }
    const [onlyRedirectUri] = client.redirectUris;
    if (isRedirectUriPattern(onlyRedirectUri)) {
      throw new InvalidRequestError(
        "redirect_uri required when every registered redirect_uri is a pattern",
      );
    }
    return onlyRedirectUri;
  }

  #validateResponseType(responseType?: string): void {
    if (!responseType) {
      throw new InvalidRequestError("response_type required");
    }
    // RFC 6749 §4.1.2.1: unsupported response_type is unsupported_response_type, not invalid_request.
    if (responseType !== "code") {
      throw new UnsupportedResponseTypeError("response_type not supported");
    }
  }

  #validateChallenge(
    grant: AuthorizationCodeGrant<App>,
    params: AuthorizeParameters,
  ): void {
    const { challenge, challengeMethod } = params;
    if (grant.requirePKCE && !challenge) {
      throw new InvalidRequestError(
        "code_challenge required (PKCE is required for this grant)",
      );
    }
    if (challengeMethod && !challenge) {
      throw new InvalidRequestError(
        "code_challenge required when code_challenge_method is set",
      );
    }
    if (challenge && !grant.validateChallengeMethod(challengeMethod)) {
      throw new InvalidRequestError("unsupported code_challenge_method");
    }
    if (challenge && !validateCodeChallenge(challenge, challengeMethod)) {
      throw new InvalidRequestError(
        "code_challenge must be 43-128 characters using [A-Z] / [a-z] / [0-9] / - / . / _ / ~",
      );
    }
  }

  async #resolveScopeAndConsent(options: {
    grant: AuthorizationCodeGrant<App>;
    services: AuthorizationServerServices<App>;
    client: App["client"];
    user: App["user"];
    requestedScope: Scope | undefined;
    authorizedScope: Scope | undefined;
    handleConsent?: HandleConsentFn<App["client"]>;
    authentication: AuthenticationRequest;
  }): Promise<{ scope: Scope | undefined } | Response> {
    const {
      grant,
      services,
      client,
      user,
      requestedScope,
      authorizedScope,
      handleConsent,
      authentication,
    } = options;

    let scope = await grant.acceptScope(
      client,
      user,
      requestedScope,
      services as unknown as AuthorizationCodeGrantServices<App>,
    );

    const forceConsent = authentication.prompt.includes("consent");
    if (forceConsent && !handleConsent) {
      throw new ConsentRequiredError(
        "prompt=consent requires a consent handler",
      );
    }
    const needsConsent =
      forceConsent ||
      authorizedScope === undefined ||
      (scope !== undefined && !authorizedScope.isSupersetOf(scope));
    if (needsConsent && handleConsent) {
      const consent = await handleConsent(client, scope, user, authentication);
      if (consent instanceof Response) {
        if (!authentication.prompt.includes("none")) return consent;
        await consent.body?.cancel();
        throw new ConsentRequiredError("the user must consent");
      }
      if (!consent.approved) {
        throw new AccessDeniedError("user denied consent");
      }
      if (consent.scope) scope = consent.scope;
    }

    return { scope };
  }

  /**
   * Authenticates a client from the credentials the request presents: Basic
   * authentication (RFC 6749 Section 2.3.1) or the `client_id`/`client_secret`
   * of `body`, the form body the endpoint already parsed. The grants
   * authenticate through the same implementation, so a request that fails here
   * fails identically at the token endpoint.
   *
   * @throws {InvalidRequestError} If the request uses more than one client
   *   authentication method (RFC 6749 Section 2.3)
   * @throws {InvalidClientError} If client authentication fails
   */
  async authenticateClient(
    request: Request,
    body: FormData,
    services: AuthorizationServerServices<App>,
  ): Promise<AuthenticatedClient<App["client"]>> {
    return await authenticateRequestClient(
      request,
      body,
      services.clientService,
    );
  }

  /**
   * Handles a token revocation request (POST /revoke).
   *
   * Per RFC 7009, requires client authentication and accepts:
   * - token: The token to revoke (required)
   * - token_type_hint: Hint about token type (optional)
   *
   * **A client can only revoke its own tokens.** RFC 7009 Section 2.1 requires
   * the server to verify that the presented token was issued to the
   * authenticated client; without that check any client that has observed a
   * token value — a resource server it called, a shared browser, a log — could
   * end another application's live sessions at will. A token belonging to a
   * different client is left alone.
   *
   * **A refresh token that rotation already replaced revokes its family.** When
   * the token is no longer live but the token service's
   * `getRevokedRefreshToken` returns it with {@linkcode RefreshToken.rotatedAt}
   * and a `familyId`, and it was issued to the authenticated client, the
   * server calls `revokeFamily`, so the successor rotation issued dies with
   * it (RFC 7009 §2.1 allows revoking related tokens). The same check runs
   * when a refresh token was live at lookup but `revoke` answers `false`
   * because a concurrent rotation claimed it first. A sign-out that races
   * the client's own refresh therefore still ends the session. A token
   * revoked other than by rotation and a token with no family revoke nothing
   * more.
   * The refresh grant's `replayGraceSeconds` does not apply here, and
   * `onTokenReuse` does not fire; the server reports the revocation to
   * {@linkcode AuthorizationServerOptions.onRotatedOutRevocation} instead.
   *
   * Always returns 200 OK, even if the token was invalid, already revoked, or
   * issued to another client: RFC 7009 Section 2.2 requires that answer so the
   * endpoint cannot be used as an oracle for whether a token value is live or
   * whose it is. That covers the token only: a malformed request — wrong
   * method, a content-type other than `application/x-www-form-urlencoded`, or
   * no `token` parameter, or repeated `token`, `token_type_hint`, `client_id` or
   * `client_secret` — is a 400 `invalid_request`, as on the token
   * endpoint.
   *
   * `token_type_hint` orders the lookup rather than restricting it, so a client
   * that mislabels its token still gets it revoked.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc7009
   */
  async handleRevocationRequest(request: Request): Promise<Response> {
    try {
      const {
        context,
        body,
        client: { client },
      } = await this.#beginClientAuthenticatedRequest(request, {
        validateBody: (body) =>
          this.#assertSingletonParameters(body, ["token", "token_type_hint"]),
      });

      const token = body.get("token");
      if (typeof token !== "string") {
        throw new InvalidRequestError("token parameter required");
      }

      const tokenTypeHint = body.get("token_type_hint");
      const hint = typeof tokenTypeHint === "string" ? tokenTypeHint : null;

      const { tokenService } = context.services;
      await fixedAnswer(async () => {
        const resolved = await this.#resolveToken(tokenService, token, hint);
        if (!resolved) {
          await this.#revokeRotatedOutFamily(tokenService, token, client);
        } else if (
          resolved.token.client.id.toString() === client.id.toString()
        ) {
          const revoked = await tokenService.revoke(token, resolved.tokenType);
          if (!revoked && resolved.tokenType === "refresh_token") {
            await this.#revokeRotatedOutFamily(tokenService, token, client);
          }
        }
      });

      return new Response(null, { status: 200 });
    } catch (error) {
      return this.#handleEndpointError(
        error,
        this.prepareClientAuthError(request),
      );
    }
  }

  async #revokeRotatedOutFamily(
    tokenService: TokenStore<App>,
    value: string,
    client: App["client"],
  ): Promise<void> {
    if (isSecretPlaceholder(value)) return;
    const rotatedOut = await tokenService.getRevokedRefreshToken(value);
    if (
      rotatedOut?.rotatedAt &&
      rotatedOut.familyId &&
      rotatedOut.client.id.toString() === client.id.toString()
    ) {
      const familyRevoked = await tokenService.revokeFamily(
        rotatedOut.familyId,
      );
      await this.#notifyRotatedOutRevocation({
        familyId: rotatedOut.familyId,
        client: rotatedOut.client,
        user: rotatedOut.user,
        familyRevoked,
      });
    }
  }

  async #notifyRotatedOutRevocation(
    event: RotatedOutRevocationEvent<App>,
  ): Promise<void> {
    if (!this.#onRotatedOutRevocation) return;
    try {
      await this.#onRotatedOutRevocation(event);
    } catch (error) {
      console.error(
        "[@udibo/oauth2] onRotatedOutRevocation hook failed:",
        error instanceof Error ? error.message : error,
      );
    }
  }

  async #resolveToken(
    tokenService: TokenStore<App>,
    value: string,
    hint: string | null,
  ): Promise<ResolvedToken<App> | undefined> {
    if (isSecretPlaceholder(value)) return undefined;
    const refreshFirst = hint === "refresh_token";

    if (refreshFirst) {
      const refreshToken = await tokenService.getRefreshToken(value);
      if (refreshToken) {
        return { tokenType: "refresh_token", token: refreshToken };
      }
    }

    const token = await tokenService.getToken(value);
    if (token) return { tokenType: "access_token", token };

    if (refreshFirst) return undefined;

    const refreshToken = await tokenService.getRefreshToken(value);
    return refreshToken
      ? { tokenType: "refresh_token", token: refreshToken }
      : undefined;
  }

  #introspectedExpiry(resolved: ResolvedToken<App>): Date | undefined {
    return resolved.tokenType === "refresh_token"
      ? (resolved.token as RefreshToken<App>).refreshTokenExpiresAt
      : resolved.token.accessTokenExpiresAt;
  }

  /**
   * Handles a token introspection request (POST /introspect).
   *
   * Per RFC 7662, requires client authentication and returns information
   * about the token including whether it is active.
   * {@linkcode AuthorizationServerOptions.canIntrospectToken} controls which
   * tokens an authenticated caller may inspect. A denial returns only
   * `{ active: false }`. A public client (one that presented no secret) is
   * refused with a 401 `invalid_client`, since its client ID alone proves
   * nothing; without a policy, every confidential client may inspect any
   * token, including separately authorized resource servers.
   *
   * Both access tokens and refresh tokens introspect. `token_type_hint` orders
   * the lookup rather than restricting it (RFC 7662 Section 2.1 requires the
   * other kind to be tried when the hinted lookup misses), so a mislabelled
   * token still resolves. An active access token carries
   * `token_type: "Bearer"`; a refresh token carries no `token_type`, since
   * that field describes how an access token is presented, and its `exp` is
   * the refresh token's own expiry.
   *
   * A token with a user carries `sub` from its user's `id` — the same value the
   * id_token and UserInfo carry — and `username` when the user has one. A
   * token with no user — the client acting as its own resource owner, as the
   * client credentials grant issues — carries neither, even when
   * {@linkcode AuthorizationServerOptions.introspectionClaims} returns them;
   * `client_id` identifies the machine. `sub` is optional in RFC 7662, and
   * leaving it absent keeps `sub` an unambiguous "there is a resource owner"
   * signal rather than overloading `client_id` into the subject namespace
   * (RFC 9700 §4.15.1).
   *
   * A wrong method, or a content type other than
   * `application/x-www-form-urlencoded`, is a 400 `invalid_request`, as on the
   * token endpoint.
   *
   * Repeated `token`, `token_type_hint`, `client_id` or `client_secret` form
   * parameters are refused before the context is resolved.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc7662
   */
  async handleIntrospectionRequest(request: Request): Promise<Response> {
    try {
      const {
        context,
        body,
        client: { client, method },
      } = await this.#beginClientAuthenticatedRequest(request, {
        validateBody: (body) =>
          this.#assertSingletonParameters(body, ["token", "token_type_hint"]),
      });

      if (method === "none") {
        throw new InvalidClientError(
          "a public client cannot introspect tokens",
        );
      }

      const tokenValue = body.get("token");
      if (typeof tokenValue !== "string") {
        throw new InvalidRequestError("token parameter required");
      }

      const tokenTypeHint = body.get("token_type_hint");
      const hint = typeof tokenTypeHint === "string" ? tokenTypeHint : null;

      const answered = await fixedAnswer(() =>
        this.#introspect(client, tokenValue, hint, context),
      );
      const response: IntrospectionResponse = answered?.value ?? {
        active: false,
      };

      return new Response(JSON.stringify(response), {
        status: 200,
        headers: {
          "Content-Type": "application/json;charset=UTF-8",
          "Cache-Control": "no-store",
          Pragma: "no-cache",
        },
      });
    } catch (error) {
      return this.#handleEndpointError(
        error,
        this.prepareClientAuthError(request),
      );
    }
  }

  async #introspect(
    client: App["client"],
    tokenValue: string,
    hint: string | null,
    context: AuthorizationServerContext<App>,
  ): Promise<IntrospectionResponse> {
    const { tokenService } = context.services;

    let response: IntrospectionResponse;

    const resolved = await this.#resolveToken(tokenService, tokenValue, hint);
    const expiresAt = resolved && this.#introspectedExpiry(resolved);

    if (
      !resolved ||
      (expiresAt && isPast(expiresAt, this.#clock.now())) ||
      (this.#canIntrospectToken &&
        (await this.#canIntrospectToken(
          client,
          resolved.token,
          resolved.tokenType,
        )) !== true)
    ) {
      response = { active: false };
    } else {
      const { token, tokenType } = resolved;

      response = {
        active: true,
        client_id: token.client.id,
      };

      if (tokenType === "access_token") {
        response.token_type = token.confirmation ? "DPoP" : "Bearer";
      }
      if (token.resource !== undefined) response.aud = token.resource;
      if (token.actor) response.act = token.actor;
      if (token.confirmation) {
        response.cnf = { jkt: token.confirmation.jkt };
      }

      if (token.scope) {
        response.scope = token.scope.toString();
      }

      if (expiresAt) {
        response.exp = Math.floor(expiresAt.getTime() / 1000);
      }

      if (context.issuer) {
        response.iss = context.issuer;
      }

      if (token.user) {
        response.sub = subjectOf(token.user);
        const username: unknown = token.user.username;
        if (typeof username === "string" && username) {
          response.username = username;
        }
      }

      if (this.#introspectionClaims) {
        const extensions = await this.#introspectionClaims(token);
        const {
          sub: _sub,
          username: _username,
          act: _act,
          cnf: _cnf,
          ...machineExtensions
        } = extensions;
        const { act: _userAct, cnf: _userCnf, ...userExtensions } = extensions;
        response = {
          ...(token.user ? userExtensions : machineExtensions),
          ...response,
        };
      }
    }
    return response;
  }

  /**
   * Gets OAuth2 server metadata (RFC 8414).
   *
   * Returns metadata about this authorization server including supported
   * grant types, endpoints, and capabilities.
   *
   * `code_challenge_methods_supported` is derived from the registered
   * authorization code grant's own `challengeMethods`, so a server that
   * registers an extra method (or drops `S256`) advertises what it will
   * actually accept. It is omitted entirely when no authorization code grant
   * is registered, since PKCE has nothing to apply to. The same condition
   * governs `authorization_response_iss_parameter_supported: true`
   * (RFC 9207 §3): the authorization endpoint's redirects carry `iss`. It
   * also governs `request_parameter_supported: false` and
   * `request_uri_parameter_supported: false` (OIDC Discovery §3), since the
   * endpoint refuses request objects.
   *
   * `device_authorization_endpoint` is listed only when a grant is registered
   * under `urn:ietf:params:oauth:grant-type:device_code`, or when the context
   * sets `deviceAuthorizationEndpoint` explicitly. The revocation and
   * introspection endpoints are always listed.
   *
   * `token_endpoint_auth_methods_supported` always includes `none`, the
   * RFC 7591 method for a client with no secret. The token endpoint accepts it
   * on every deployment and for every grant — a request carrying only
   * `client_id` reaches `ClientService.getAuthenticated` with no
   * secret, which that interface's contract requires to resolve a public
   * client (an authorization-code exchange carrying a `code_verifier` looks
   * the client up with `get` instead when `requireClientAuthentication` is
   * explicitly `false`) — and there is no option that turns it off, so it is not
   * conditional on anything a caller configures. Which clients may use it is
   * decided per client, by whether the client has a secret; discovery
   * describes the endpoint, not the client population.
   *
   * @throws {ServerError} If the resolved context has no `issuer` — RFC 8414
   * makes it REQUIRED and it is the field clients validate against.
   * @see https://datatracker.ietf.org/doc/html/rfc8414#section-2
   * @see https://datatracker.ietf.org/doc/html/rfc7591#section-2
   */
  getMetadata(
    context: AuthorizationServerContext<App>,
  ): AuthorizationServerMetadata {
    const grants = [...this.#grantsByType.keys()];
    const hasAuthCodeGrant = grants.includes(AUTHORIZATION_CODE_GRANT_TYPE);

    if (!context.issuer) {
      throw new ServerError(
        "issuer must be configured to serve authorization server metadata " +
          "(RFC 8414)",
      );
    }

    const endpoints = this.#resolvedEndpoints(context);
    if (
      !context.deviceAuthorizationEndpoint &&
      !grants.includes(DEVICE_AUTHORIZATION_GRANT_TYPE)
    ) {
      delete endpoints.deviceAuthorization;
    }

    const metadata: AuthorizationServerMetadata = {
      issuer: context.issuer,
    };

    this.#advertiseEndpoints(metadata, endpoints, false);

    metadata.grant_types_supported = grants;
    metadata.token_endpoint_auth_methods_supported = [
      "client_secret_basic",
      "client_secret_post",
      "none",
    ];
    const challengeMethods = this.#supportedChallengeMethods();
    if (challengeMethods.length) {
      metadata.code_challenge_methods_supported = challengeMethods;
    }
    metadata.response_types_supported = hasAuthCodeGrant ? ["code"] : [];
    if (hasAuthCodeGrant) {
      metadata.authorization_response_iss_parameter_supported = true;
      metadata.prompt_values_supported = [...this.#promptValuesSupported];
      metadata.request_parameter_supported = false;
      metadata.request_uri_parameter_supported = false;
    }

    const scopesSupported = context.scopesSupported ?? this.scopesSupported;
    if (scopesSupported) {
      metadata.scopes_supported = scopesSupported;
    }
    const claimsSupported = context.claimsSupported ?? this.claimsSupported;
    if (claimsSupported) {
      metadata.claims_supported = claimsSupported;
    }

    if (this.#dpop) {
      metadata.dpop_signing_alg_values_supported = [...DPOP_SIGNING_ALGORITHMS];
    }

    if (this.signingKeys) {
      this.#advertiseEndpoints(metadata, endpoints, true);
      metadata.id_token_signing_alg_values_supported = [
        ...signingAlgorithmsOf(this.signingKeys),
      ];
      metadata.subject_types_supported = ["public"];
      if (hasAuthCodeGrant && this.#acrValuesSupported?.length) {
        metadata.acr_values_supported = [...this.#acrValuesSupported];
      }
    }

    for (const [name, value] of Object.entries(metadata)) {
      if (
        name !== "response_types_supported" &&
        Array.isArray(value) &&
        value.length === 0
      ) {
        delete metadata[name as keyof AuthorizationServerMetadata];
      }
    }
    return metadata;
  }

  #supportedChallengeMethods(): string[] {
    const grant = this.grants.authorizationCode;
    if (!grant) return [];
    const { challengeMethods } = grant;
    return Object.keys(challengeMethods).filter(
      (method) => typeof challengeMethods[method] === "function",
    );
  }

  #advertiseEndpoints(
    metadata: AuthorizationServerMetadata,
    endpoints: ResolvedEndpoints,
    oidc: boolean,
  ): void {
    for (const [key, endpoint] of ADVERTISED_ENTRIES) {
      if (endpoint.oidc !== oidc) continue;
      if (key === "endSession" && !this.#endSession) continue;
      const url = endpoints[key];
      if (url) metadata[endpoint.metadata] = url;
    }
  }

  /**
   * Handles a metadata request (GET /.well-known/oauth-authorization-server).
   *
   * Returns the authorization server metadata as JSON per RFC 8414, with the
   * `Cache-Control` set by `discoveryCacheControl` (`no-store` by default).
   *
   * @see https://datatracker.ietf.org/doc/html/rfc8414
   */
  async handleMetadataRequest(request: Request): Promise<Response> {
    try {
      const context = await this.authorizationContext(request);
      const metadata = this.getMetadata(context);
      return new Response(JSON.stringify(metadata), {
        status: 200,
        headers: {
          "Content-Type": "application/json;charset=UTF-8",
          "Cache-Control": this.discoveryCacheControl,
        },
      });
    } catch (error) {
      return this.#handleEndpointError(error);
    }
  }

  /**
   * Handles a device authorization request (POST /device_authorization).
   *
   * Initiates the device authorization flow by generating a device_code
   * and user_code that the user can use to authorize the request on
   * a secondary device.
   *
   * Requires a grant extending {@linkcode DeviceAuthorizationGrant} registered
   * under `urn:ietf:params:oauth:grant-type:device_code`, and a
   * `verificationUri` on the resolved context; without either the endpoint
   * answers 500 `server_error`. A wrong method, or a content type other than
   * `application/x-www-form-urlencoded`, is a 400 `invalid_request`, as on the
   * token endpoint.
   *
   * Repeated `scope`, `client_id` or `client_secret` form parameters are
   * refused before the context is resolved.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.1
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.2
   */
  async handleDeviceAuthorizationRequest(request: Request): Promise<Response> {
    try {
      const {
        context,
        body,
        client: { client },
      } = await this.#beginClientAuthenticatedRequest(request, {
        requiredGrantType: DEVICE_AUTHORIZATION_GRANT_TYPE,
        validateBody: (body) =>
          this.#assertSingletonParameters(body, ["scope"]),
      });

      const grant = this.#deviceAuthorizationGrant();

      const scopeText = body.get("scope");
      const scope =
        typeof scopeText === "string" ? parseScope(scopeText) : undefined;
      this.#assertScopeSupported(scope, context);

      // RFC 8628 §3.2 requires a verification_uri the user can visit.
      if (!context.verificationUri) {
        throw new ServerError(
          "verificationUri must be configured for the device authorization " +
            "endpoint (RFC 8628)",
        );
      }

      const authorization = await grant.initiateDeviceAuthorization(
        client,
        context.services as unknown as DeviceAuthorizationGrantServices<App>,
        scope,
      );

      const response: DeviceAuthorizationResponse = {
        device_code: authorization.deviceCode.expose(),
        user_code: authorization.userCode.expose(),
        verification_uri: context.verificationUri,
        expires_in: Math.floor(
          (authorization.expiresAt.getTime() - this.#clock.now()) / 1000,
        ),
        interval: authorization.interval,
      };

      return new Response(JSON.stringify(response), {
        status: 200,
        headers: {
          "Content-Type": "application/json;charset=UTF-8",
          "Cache-Control": "no-store",
          Pragma: "no-cache",
        },
      });
    } catch (error) {
      return this.#handleEndpointError(
        error,
        this.prepareClientAuthError(request),
      );
    }
  }
}
/**
 * The constructor of {@linkcode AuthorizationServer}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface AuthorizationServerConstructor {
  /**
   * Builds a {@linkcode AuthorizationServer} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <
    App extends OAuth2Types<User> = never,
    Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
  >(
    options: AuthorizationServerOptions<App, Services>,
  ): AuthorizationServer<App, Services>;
  /**
   * Builds a {@linkcode AuthorizationServer}, inferring the client and user types from the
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
  ): AuthorizationServer<{ client: C; user: U }, Services>;
  /** The prototype every {@linkcode AuthorizationServer} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: AuthorizationServer<any, any>;
}

/**
 * Authorization Server for issuing OAuth2 tokens.
 *
 * Handles OAuth2 endpoints including:
 * - Token endpoint (POST /token)
 * - Authorization endpoint (GET or POST /authorize)
 * - Revocation endpoint (POST /revoke) - RFC 7009
 * - Introspection endpoint (POST /introspect) - RFC 7662
 * - Device authorization endpoint (POST /device_authorization) - RFC 8628
 * - Metadata endpoint (GET /.well-known/oauth-authorization-server) - RFC 8414
 * - OIDC discovery, JWKS, UserInfo, and end-session endpoints, when configured
 *
 * Framework-agnostic: each `handle*Request` method takes a web `Request` and
 * returns a `Response`, so an adapter routes its endpoints to them. It holds a
 * {@linkcode ResourceServer} built from the same options as `resourceServer`,
 * which validates bearer tokens on any route you protect with it. A DPoP
 * proof there must name the route: the context's `origin` (or the issuer's
 * origin) plus the request path. The UserInfo endpoint checks proofs against
 * its own URL. Its services, issuer and endpoint URLs come from the options
 * in {@linkcode AuthorizationServerOptions}, or per request from `resolve`.
 *
 * The handlers throw {@linkcode HttpError} subclasses on failure (e.g.
 * {@linkcode InvalidRequestError}, {@linkcode InvalidClientError},
 * {@linkcode UnsupportedGrantTypeError}) and convert them to RFC 6749 §5.2
 * error responses unless `throwOnError` is set.
 *
 * @template App The application's client and user types, `{ client; user }`.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749
 *
 * @example
 * ```ts
 * const server = new AuthorizationServer({
 *   services,
 *   issuer: "https://auth.example.com",
 *   grants: {
 *     authorizationCode: new AuthorizationCodeGrant(),
 *     refreshToken: new RefreshTokenGrant(),
 *   },
 * });
 *
 * app.post("/token", (c) => server.handleTokenRequest(c.req.raw));
 * ```
 */
export const AuthorizationServer: AuthorizationServerConstructor =
  AuthorizationServerClass;
/** A {@linkcode AuthorizationServer} instance, typed for the application's `{ client; user }` types. */
export type AuthorizationServer<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App> = UncheckedServices<App>,
> = AuthorizationServerClass<App, Services>;

/**
 * Returns a `fetch`-compatible function that dispatches requests directly
 * to the {@link AuthorizationServer}'s handlers in-process, bypassing the
 * network.
 *
 * Use this to point a `DirectClient` at a co-located authorization
 * server — the request flow becomes a plain method call, so token refresh
 * (and every other client → server interaction) stays in-process.
 *
 * Routing is by pathname against the endpoints the server resolves for the
 * request (so it follows per-request issuer/origin):
 * - `POST {tokenEndpoint}` → `handleTokenRequest`
 * - `POST {revocationEndpoint}` → `handleRevocationRequest`
 * - `POST {introspectionEndpoint}` → `handleIntrospectionRequest`
 * - `POST {deviceAuthorizationEndpoint}` → `handleDeviceAuthorizationRequest`
 * - `GET {jwksEndpoint}` → `handleJwksRequest`
 * - `GET`/`POST {userinfoEndpoint}` → `handleUserInfoRequest`
 * - `GET /.well-known/oauth-authorization-server` → `handleMetadataRequest`
 * - `GET /.well-known/openid-configuration` → `handleOidcMetadataRequest`
 *
 * The two discovery paths are matched literally, not against the issuer.
 * A request to an origin none of the resolved endpoints is on throws, so a
 * client that calls the wrong host fails instead of reaching the server.
 *
 * The authorization and end-session endpoints are deliberately **not**
 * routed: in real flows both are browser navigations, never calls through the
 * client's `fetch`, and `/authorize` needs an `authenticateUser` (and optional
 * `handleConsent`) callback this transport has no access to. A request to
 * either throws an error naming the handler to drive directly. Any other path also
 * throws — the helper intentionally does not proxy arbitrary paths; if a call
 * lands here unexpectedly, that's a wiring bug worth surfacing rather than
 * silently forwarding.
 */
export function localAuthServerFetch<
  App extends OAuth2Types<User>,
  Services extends AuthorizationServerServices<App>,
>(authServer: AuthorizationServer<App, Services>): typeof fetch {
  return async (input, init) => {
    const request =
      input instanceof Request
        ? init
          ? new Request(input, init)
          : input
        : new Request(String(input), init);
    const url = new URL(request.url);
    const path = url.pathname;
    const method = request.method.toUpperCase();

    const endpoints = await authServer.resolveEndpoints(request);
    const resolved = Object.values(endpoints).filter(
      (endpoint): endpoint is string => endpoint !== undefined,
    );
    const servedOrigins = new Set(
      resolved.map((endpoint) => new URL(endpoint).origin),
    );
    if (servedOrigins.size > 0 && !servedOrigins.has(url.origin)) {
      throw new Error(
        `localAuthServerFetch: ${url.origin} is not an origin this ` +
          `authorization server serves (${[...servedOrigins].join(", ")}). ` +
          `Point the client at the server's issuer.`,
      );
    }
    const pathOf = (endpoint?: string): string | undefined =>
      endpoint && new URL(endpoint).origin === url.origin
        ? new URL(endpoint).pathname
        : undefined;

    const handlers: Record<
      AdvertisedEndpointKey,
      ((request: Request) => Promise<Response>) | null
    > = {
      authorization: null,
      token: (request) => authServer.handleTokenRequest(request),
      revocation: (request) => authServer.handleRevocationRequest(request),
      introspection: (request) =>
        authServer.handleIntrospectionRequest(request),
      deviceAuthorization: (request) =>
        authServer.handleDeviceAuthorizationRequest(request),
      jwks: (request) => authServer.handleJwksRequest(request),
      userinfo: (request) => authServer.handleUserInfoRequest(request),
      endSession: null,
    };

    for (const [key, { methods }] of ADVERTISED_ENTRIES) {
      const handler = handlers[key];
      if (!handler || !methods.includes(method)) continue;
      if (path === pathOf(endpoints[key])) return await handler(request);
    }

    if (method === "GET" && path === ENDPOINT_PATHS.metadata) {
      return await authServer.handleMetadataRequest(request);
    }
    if (method === "GET" && path === ENDPOINT_PATHS.oidcMetadata) {
      return await authServer.handleOidcMetadataRequest(request);
    }

    const endSessionPath = pathOf(endpoints.endSession);
    if (endSessionPath && path === endSessionPath) {
      throw new Error(
        `localAuthServerFetch cannot dispatch the end-session endpoint ` +
          `(${method} ${path}). RP-initiated logout requires an endSession ` +
          `callback this transport has no access to — only the app knows how ` +
          `to end its own session — and in real flows it is a browser ` +
          `navigation, not a client fetch. Drive it directly via ` +
          `server.handleEndSessionRequest(request, endSession).`,
      );
    }

    const authorizePath = pathOf(endpoints.authorization);
    if (authorizePath && path === authorizePath) {
      throw new Error(
        `localAuthServerFetch cannot dispatch the authorization endpoint ` +
          `(${method} ${path}). /authorize requires an authenticateUser ` +
          `(and optional handleConsent) callback this transport has no ` +
          `access to, and in real flows it is a browser navigation, not a ` +
          `client fetch. Drive it directly via ` +
          `server.handleAuthorizeRequest(request, authenticateUser) or the ` +
          `createMemoryAuthorizationServer() harness's authorize() helper.`,
      );
    }

    throw new Error(
      `localAuthServerFetch: no handler for ${method} ${path}. ` +
        `Configure the authorization server with explicit endpoint URLs ` +
        `and point your client at the matching paths.`,
    );
  };
}

export {
  type AuthenticatedClient,
  authenticateRequestClient,
  type ClientAuthenticationMethod,
} from "./client-authentication.ts";
export {
  acceptScope,
  bindingExtensions,
  capAtFamilyExpiry,
  generateToken,
  type GenerateTokenRequest,
  type Grant,
  type GrantOptions,
  type GrantServiceRequirements,
  grantServiceRequirements,
  type GrantServices,
  type GrantSettings,
  grantSettings,
  parseScope,
  saveIssuedToken,
  type TokenRequest,
  type TokenRequestBinding,
} from "./grants/grant.ts";
export { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
export type {
  AuthorizationCodeGrantOptions,
  AuthorizationCodeGrantServices,
  CodeReuseEvent,
  GenerateAuthorizationCodeOptions,
} from "./grants/authorization-code.ts";
export { ClientCredentialsGrant } from "./grants/client-credentials.ts";
export type {
  ClientCredentialsGrantOptions,
  ClientCredentialsGrantServices,
} from "./grants/client-credentials.ts";
export {
  checkClientTokenSizes,
  type CheckClientTokenSizesOptions,
  type ClientTokenSizes,
  jwtTokenGenerator,
  type JwtTokenGeneratorOptions,
  DEFAULT_MAX_ACCESS_TOKEN_BYTES,
  DEFAULT_MAX_ID_TOKEN_BYTES,
  exportSigningKeyJwk,
  type GenerateSigningKeyOptions,
  generateSigningKey,
  importSigningKeyJwk,
  RotatingSigningKeyProvider,
  type RotatingSigningKeyProviderOptions,
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
  type SigningKey,
  type SigningKeyProvider,
  signJwt,
  StaticSigningKeyProvider,
  type JwtAccessTokenClient,
  type TokenSize,
  verifyJwt,
  type VerifyJwtOptions,
} from "./signing-keys.ts";
export { RefreshTokenGrant } from "./grants/refresh-token.ts";
export type {
  RefreshTokenGrantOptions,
  RefreshTokenGrantServices,
  TokenReuseEvent,
} from "./grants/refresh-token.ts";
export { PasswordGrant } from "./grants/password.ts";
export type {
  PasswordGrantOptions,
  PasswordGrantServices,
} from "./grants/password.ts";
export { DeviceAuthorizationGrant } from "./grants/device-authorization.ts";
export type {
  DeviceAuthorizationGrantOptions,
  DeviceAuthorizationGrantServices,
} from "./grants/device-authorization.ts";

export { TokenExchangeGrant } from "./grants/token-exchange.ts";
export type {
  TokenExchangeContext,
  TokenExchangeEvent,
  TokenExchangeGrantOptions,
  TokenExchangeGrantServices,
} from "./grants/token-exchange.ts";

export {
  type AccessTokenExtensions,
  type AccessTokenRequest,
  type AuthorizationCodeTokenStore,
  type CodeExchange,
  defaultTokenPolicy,
  type DefaultTokenPolicyOptions,
  type DeviceCodeTokenStore,
  opaqueTokenGenerator,
  type RefreshTokenRequest,
  type RefreshTokenStore,
  type ResourcePolicy,
  type ResourcePolicyContext,
  type ScopeDecision,
  type TokenGenerator,
  type TokenPolicy,
  type TokenStore,
  type TokenTypeHint,
} from "./services/token.ts";
export type { ClientService } from "./services/client.ts";
export {
  type AuthorizationCodeServiceDefaults,
  authorizationCodeServiceDefaults,
  type AuthorizationCodeServiceDefaultsOptions,
  type AuthorizationCodeService,
} from "./services/authorization-code.ts";
export {
  type DeviceAuthorizationKey,
  type DeviceAuthorizationService,
  deviceAuthorizationKey,
} from "./services/device-authorization.ts";
export type { UserService } from "./services/user.ts";

export type {
  AuthorizationCode,
  AuthorizeParameters,
} from "../models/authorization-code.ts";
export type { AuthenticationRequest } from "../models/authentication.ts";
export {
  type AuthenticationOutcome,
  satisfiesAuthenticationRequest,
} from "./authentication-request.ts";
export type { DeviceAuthorization } from "../models/device-authorization.ts";
export type {
  AuthorizationServerMetadata,
  DeviceAuthorizationResponse,
  ErrorResponse,
  OAuth2ErrorCode,
} from "../models/responses.ts";

export {
  challengeMethods,
  CODE_VERIFIER_MAX_LENGTH,
  CODE_VERIFIER_MIN_LENGTH,
  CODE_VERIFIER_PATTERN,
  generateCodeChallenge,
  generateCodeVerifier,
  generateState,
  getChallengeMethod,
  validateCodeChallenge,
  validateCodeVerifier,
  verifyCodeChallenge,
} from "../utils/pkce.ts";
export type { ChallengeMethod, ChallengeMethods } from "../utils/pkce.ts";

export {
  encodeBasicAuth,
  parseBasicAuth,
  tryParseBasicAuth,
} from "../utils/basic-auth.ts";
export type { BasicAuth } from "../utils/basic-auth.ts";

export {
  checkRedirectUriPattern,
  isRedirectUriPattern,
  matchRedirectUri,
} from "./redirect-uri.ts";
export type {
  IsPublicSuffix,
  RedirectUriPatternRule,
  RedirectUriPatternViolation,
} from "./redirect-uri.ts";
