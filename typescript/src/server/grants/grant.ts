/**
 * Base grant type implementation for OAuth2.
 *
 * Provides the {@link Grant} contract the authorization server dispatches
 * through, and the functions every grant shares, for implementing OAuth2 grant
 * types per RFC 6749.
 *
 * **Service resolution.** A grant holds no storage. It is constructed with a
 * `resolve(request) => services` function that returns the full set of services
 * that grant needs, and resolves them per request. The grant infers its
 * `Client`/`User`/`Scope` types from that `resolve` return, so a grant can be
 * built standalone (e.g. for tests) and the {@link AuthorizationServer} infers
 * its own generics from the grants. The shared functions ({@link acceptScope},
 * {@link generateToken}) take the resolved services as arguments.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4
 * @module
 */

import { type Clock, systemClock } from "../../utils/clock.ts";
import type { ClientInterface } from "../../models/client.ts";
import type {
  RefreshToken,
  Token,
  TokenConfirmation,
} from "../../models/token.ts";
import type { AuthenticationContext } from "../../models/authentication.ts";
import { snapshotAuthenticationContext } from "../../utils/authentication-context.ts";
import type { AbstractScope, ScopeConstructor } from "../../models/scope.ts";
import { BasicScope } from "../../models/scope.ts";
import { InvalidScopeError } from "../../errors.ts";
import {
  authenticateClientCredentials,
  extractClientCredentials,
} from "../client-authentication.ts";
import type { ClientServiceInterface } from "../services/client.ts";
import type {
  AccessTokenExtensions,
  TokenGenerator,
  TokenPolicy,
  TokenStore,
} from "../services/token.ts";

/**
 * The core services every grant needs: client lookup/authentication, token
 * storage, the policy that decides scope and expiry, and the generator that
 * mints token strings. Each grant defines its own services interface by
 * extending this with the grant-specific services it resolves (e.g.
 * `authorizationCodeService`).
 */
export interface GrantServices<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
> {
  /** Looks up and authenticates clients presenting a token request. */
  clientService: ClientServiceInterface<Client, User>;
  /** Persists access and refresh tokens. */
  tokenService: TokenStore<Client, User, Scope>;
  /** Decides the scope and expiries of issued tokens. */
  tokenPolicy: TokenPolicy<Client, User, Scope>;
  /** Mints access and refresh token strings. */
  tokenGenerator: TokenGenerator<Client, User, Scope>;
}

/**
 * The grant contract that {@link AuthorizationServer} dispatches through.
 * Implement it to add a grant type. It carries no grant-specific service
 * types, so any grant — including a third-party grant with its own services —
 * is assignable to it and lives in the server's grant map without `any`.
 * Grants resolve their own services from the request, so these methods take
 * no services argument; build the token with {@link generateToken}.
 */
export interface Grant<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
> {
  /** The OAuth2 `grant_type` value this grant handles (e.g. `authorization_code`). */
  readonly grantType: string;
  /**
   * Whether this grant's tokens represent an end-user authentication, making
   * them eligible for an id_token. Treated as `true` when absent; grants with
   * no authentication event (client_credentials) set `false`.
   */
  readonly issuesIdToken?: boolean;
  /**
   * The `issued_token_type` the token response states (RFC 8693 §2.2.1).
   * Absent for grants whose responses carry none.
   */
  readonly issuedTokenType?: string;
  /**
   * Authenticates the client presenting this grant's token request. `body` is
   * the request's form body, parsed once by the token endpoint — a grant reads
   * its parameters from it instead of consuming the request.
   */
  getAuthenticatedClient(request: Request, body: FormData): Promise<Client>;
  /**
   * Exchanges the request for a token. `body` is the request's form body,
   * parsed once by the token endpoint. `binding` carries the request's
   * verified DPoP key, when it had one.
   */
  token(
    request: Request,
    client: Client,
    body: FormData,
    binding?: TokenRequestBinding,
  ): Promise<Token<Client, User, Scope>>;
}

/**
 * What the token endpoint verified about a token request beyond its form
 * body, passed as a grant's fourth `token` argument.
 *
 * @example
 * ```ts
 * import type { TokenRequestBinding } from "@udibo/oauth2/server/authorization";
 *
 * const binding: TokenRequestBinding = { confirmation: { jkt: "thumbprint" } };
 * ```
 */
export interface TokenRequestBinding {
  /**
   * The key of the request's valid DPoP proof (RFC 9449). A grant that
   * receives it binds the tokens it issues to that key by passing it to
   * {@linkcode generateToken} in `extensions`. The token
   * endpoint refuses a token that a client with `dpopBoundAccessTokens`
   * receives unbound.
   */
  readonly confirmation?: TokenConfirmation;
}

/**
 * Configuration shared by all grants: how to reach the services the grant
 * needs, plus the scope and refresh-token settings. Each grant's own options
 * type extends this with its grant-specific settings.
 */
export interface GrantOptions<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
  Services extends GrantServices<Client, User, Scope> = GrantServices<
    Client,
    User,
    Scope
  >,
> {
  /** Resolves the services this grant needs for a request. */
  resolve: (request: Request) => Services | Promise<Services>;
  /** Scope constructor used to parse scope strings. Defaults to {@linkcode BasicScope}. */
  Scope?: ScopeConstructor<Scope>;
  /**
   * Whether to issue a refresh token with tokens that have a user. Defaults
   * to `false`; tokens without a user never get one.
   */
  allowRefreshToken?: boolean;
  /** Time source for expiry checks. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * The settings a grant resolves from its {@link GrantOptions}: how it parses
 * scope, whether it issues refresh tokens, and its clock.
 */
export interface GrantSettings<Scope extends AbstractScope = BasicScope> {
  /** Constructor used to parse scope strings into scope objects. */
  readonly Scope: ScopeConstructor<Scope>;
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks and family anchors. */
  readonly clock: Clock;
}

/**
 * Resolves a grant's {@link GrantSettings} from its options, applying the
 * defaults: {@linkcode BasicScope}, `allowRefreshToken` from
 * `defaultAllowRefreshToken`, and {@linkcode systemClock}.
 *
 * @example
 * ```ts
 * import { grantSettings } from "@udibo/oauth2/server/authorization";
 *
 * const settings = grantSettings({}, true);
 * settings.allowRefreshToken; // true
 * ```
 */
export function grantSettings<Scope extends AbstractScope = BasicScope>(
  options: {
    Scope?: ScopeConstructor<Scope>;
    allowRefreshToken?: boolean;
    clock?: Clock;
  },
  defaultAllowRefreshToken = false,
): GrantSettings<Scope> {
  return {
    Scope: options.Scope ?? (BasicScope as unknown as ScopeConstructor<Scope>),
    allowRefreshToken: options.allowRefreshToken ?? defaultAllowRefreshToken,
    clock: options.clock ?? systemClock,
  };
}

/**
 * Parses a request's scope string with `Scope`, or `undefined` when the
 * request sent none.
 *
 * @example
 * ```ts
 * import { BasicScope } from "@udibo/oauth2/server";
 * import { parseScope } from "@udibo/oauth2/server/authorization";
 *
 * parseScope(BasicScope, "read write")?.toJSON(); // "read write"
 * ```
 */
export function parseScope<Scope extends AbstractScope>(
  Scope: ScopeConstructor<Scope>,
  scopeText?: string | null,
): Scope | undefined {
  return scopeText ? new Scope(scopeText) : undefined;
}

/**
 * Returns the scope to grant the client and user, per the
 * `TokenPolicy.acceptedScope` decision: the requested scope on `accept`, the
 * decision's scope on `grant`.
 *
 * `user` is `undefined` when the client is acting as its own resource owner
 * (client credentials, RFC 6749 §4.4), so the policy decides scope from the
 * client alone.
 *
 * @throws {InvalidScopeError} If the policy rejects the scope.
 */
export async function acceptScope<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  client: Client,
  user: User | undefined,
  scope: Scope | undefined,
  tokenPolicy: TokenPolicy<Client, User, Scope>,
): Promise<Scope | undefined> {
  const decision = await tokenPolicy.acceptedScope(client, user, scope);
  switch (decision.kind) {
    case "accept":
      return scope;
    case "grant":
      return decision.scope;
    case "reject":
      throw new InvalidScopeError(scope ? "invalid scope" : "scope required");
  }
}

/**
 * Clamps a token's expiries to the absolute expiry of its rotation family,
 * so nothing derived from a family outlives it — an access token issued a
 * moment before the ceiling included. Mutates `token`; a token with no
 * expiry of its own takes the family's.
 */
export function capAtFamilyExpiry<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  familyExpiresAt: Date,
): void {
  if (
    !token.accessTokenExpiresAt ||
    familyExpiresAt < token.accessTokenExpiresAt
  ) {
    token.accessTokenExpiresAt = familyExpiresAt;
  }
  if ("refreshToken" in token) {
    const refreshToken = token as RefreshToken<Client, User, Scope>;
    if (
      !refreshToken.refreshTokenExpiresAt ||
      familyExpiresAt < refreshToken.refreshTokenExpiresAt
    ) {
      refreshToken.refreshTokenExpiresAt = familyExpiresAt;
    }
  }
}

/**
 * What a grant asks {@linkcode generateToken} to issue.
 *
 * @example
 * ```ts
 * import type { GenerateTokenRequest } from "@udibo/oauth2/server/authorization";
 * import type { ClientInterface } from "@udibo/oauth2/server";
 *
 * const request: GenerateTokenRequest<ClientInterface, { id: string }> = {
 *   client: { id: "client-1" },
 *   user: { id: "user-1" },
 * };
 * ```
 */
export interface GenerateTokenRequest<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
> {
  /** The client the token is issued to. */
  readonly client: Client;
  /**
   * The resource owner. Omit it for a token the client holds as its own
   * resource owner (client credentials, RFC 6749 §4.4); such a token is never
   * issued a refresh token, whatever `allowRefreshToken` says.
   */
  readonly user?: User;
  /** The granted scope. */
  readonly scope?: Scope;
  /**
   * Verified authentication event evidence, snapshotted before generation
   * and carried to storage. Omit it when unknown; it is discarded for tokens
   * with no user.
   */
  readonly authenticationContext?: AuthenticationContext;
  /**
   * The ceiling of an existing rotation family the token joins (the refresh
   * grant passes it). The expiries are clamped to it before the access token
   * string is generated, so a signed token's `exp` matches the stored expiry.
   */
  readonly familyExpiresAt?: Date;
  /**
   * The exact URI accepted by the resource policy, retained in the token and
   * passed to the generator.
   */
  readonly resource?: string;
  /**
   * Claims the token states, such as token exchange's `actor` or a DPoP key's
   * `confirmation`; retained in the token and passed to the generator.
   */
  readonly extensions?: AccessTokenExtensions;
}

/**
 * Builds a token for `request`: expiries from the resolved `tokenPolicy`,
 * strings from the resolved `tokenGenerator`. Includes a refresh token if
 * `settings.allowRefreshToken` and the token has a user, which starts a new
 * rotation family: `familyId` plus the `familyCreatedAt` anchor the refresh
 * grant caps rotations against. When the policy caps families
 * ({@linkcode TokenPolicy.refreshTokenFamilyExpiresAt}), both expiries are
 * clamped to the new family's ceiling. The token is returned unsaved.
 */
export async function generateToken<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  settings: Pick<GrantSettings<Scope>, "allowRefreshToken" | "clock">,
  services: {
    tokenPolicy: TokenPolicy<Client, User, Scope>;
    tokenGenerator: TokenGenerator<Client, User, Scope>;
  },
  request: GenerateTokenRequest<Client, User, Scope>,
): Promise<Token<Client, User, Scope>> {
  const { tokenPolicy, tokenGenerator } = services;
  const { client, user, scope, resource, extensions } = request;
  const event =
    user === undefined
      ? undefined
      : snapshotAuthenticationContext(request.authenticationContext);
  const token: Token<Client, User, Scope> = { accessToken: "", client };
  if (resource !== undefined) token.resource = resource;
  if (extensions?.actor) token.actor = extensions.actor;
  if (extensions?.confirmation) {
    token.confirmation = { jkt: extensions.confirmation.jkt };
  }

  if (event) token.authenticationContext = event;

  if (user !== undefined) token.user = user;
  if (scope) token.scope = scope;

  const accessTokenExpiresAt = await tokenPolicy.accessTokenExpiresAt(
    client,
    user,
    scope,
  );
  if (accessTokenExpiresAt) token.accessTokenExpiresAt = accessTokenExpiresAt;

  let result: Token<Client, User, Scope> | RefreshToken<Client, User, Scope> =
    token;
  let ceiling = request.familyExpiresAt;

  if (settings.allowRefreshToken && user !== undefined) {
    const familyCreatedAt = new Date(settings.clock.now());
    const withRefresh: RefreshToken<Client, User, Scope> = {
      ...token,
      refreshToken: await tokenGenerator.generateRefreshToken({
        client,
        user,
        scope,
      }),
      familyId: crypto.randomUUID(),
      familyCreatedAt,
    };
    const refreshTokenExpiresAt = await tokenPolicy.refreshTokenExpiresAt(
      client,
      user,
      scope,
    );
    if (refreshTokenExpiresAt) {
      withRefresh.refreshTokenExpiresAt = refreshTokenExpiresAt;
    }
    const newFamilyExpiresAt = await tokenPolicy.refreshTokenFamilyExpiresAt(
      client,
      user,
      familyCreatedAt,
      scope,
    );
    if (newFamilyExpiresAt) {
      ceiling =
        ceiling && ceiling < newFamilyExpiresAt ? ceiling : newFamilyExpiresAt;
    }
    result = withRefresh;
  }

  if (ceiling) capAtFamilyExpiry(result, ceiling);

  result.accessToken = await tokenGenerator.generateAccessToken({
    client,
    user,
    scope,
    authenticationContext: event,
    expiresAt: result.accessTokenExpiresAt,
    resource,
    extensions,
  });

  return result;
}

/**
 * Saves a token from {@linkcode generateToken} with the store method for its
 * kind: {@linkcode TokenStore.saveRefreshToken} when it carries a refresh
 * token, {@linkcode TokenStore.save} otherwise. Use it in a custom grant so a
 * refresh token is never saved as an access-only token.
 *
 * @example
 * ```ts
 * import type { ClientInterface, Token } from "@udibo/oauth2/server";
 * import { saveIssuedToken, type TokenStore } from "@udibo/oauth2/server/authorization";
 *
 * declare const tokenService: TokenStore<ClientInterface, { id: string }>;
 * declare const token: Token<ClientInterface, { id: string }>;
 *
 * const saved = await saveIssuedToken(tokenService, token);
 * ```
 */
export function saveIssuedToken<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  tokenService: Pick<
    TokenStore<Client, User, Scope>,
    "save" | "saveRefreshToken"
  >,
  token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
): Promise<Token<Client, User, Scope>> {
  return isRefreshToken(token)
    ? tokenService.saveRefreshToken(token)
    : tokenService.save(token);
}

function isRefreshToken<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope,
>(
  token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
): token is RefreshToken<Client, User, Scope> {
  return "refreshToken" in token && typeof token.refreshToken === "string";
}

/**
 * Authenticates the client presenting a token request against
 * `clientService`, from the credentials the request presents by one method:
 * HTTP Basic, or the `client_id`/`client_secret` of the parsed `body`.
 *
 * @throws {InvalidRequestError} If the request uses more than one client
 *   authentication method.
 * @throws {InvalidClientError} If the request presents no usable credentials
 *   or authentication fails.
 */
export async function authenticateGrantClient<
  Client extends ClientInterface,
  User,
>(
  request: Request,
  body: FormData,
  clientService: ClientServiceInterface<Client, User>,
): Promise<Client> {
  return await authenticateClientCredentials(
    extractClientCredentials(request, body),
    clientService,
  );
}

/**
 * The `extensions` that bind a token to the request's DPoP key, or
 * `undefined` when the request carried no proof.
 */
export function bindingExtensions(
  binding: TokenRequestBinding | undefined,
): AccessTokenExtensions | undefined {
  return binding?.confirmation
    ? { confirmation: binding.confirmation }
    : undefined;
}
