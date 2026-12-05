/**
 * Base grant type implementation for OAuth2.
 *
 * Provides the {@link Grant} contract the authorization server dispatches
 * through, and the functions every grant shares, for implementing OAuth2 grant
 * types per RFC 6749.
 *
 * **Services.** A grant holds no storage. The authorization server resolves
 * the services once per request and passes them to the grant's methods, as
 * the shared functions ({@link acceptScope}, {@link generateToken}) take
 * them.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4
 * @module
 */

import { type Clock, systemClock } from "../../utils/clock.ts";
import type { ClientInterface } from "../../models/client.ts";
import type { UserInterface } from "../../models/user.ts";
import { subjectOf } from "../signing-keys.ts";
import type {
  RefreshToken,
  Token,
  TokenConfirmation,
} from "../../models/token.ts";
import type { AuthenticationContext } from "../../models/authentication.ts";
import { snapshotAuthenticationContext } from "../../utils/authentication-context.ts";
import type { ScopeInterface, ScopeConstructor } from "../../models/scope.ts";
import { BasicScope } from "../../models/scope.ts";
import {
  InvalidScopeError,
  isOAuth2Error,
  type OAuth2Error,
  ServerError,
} from "../../errors.ts";
import type { AuthenticatedClient } from "../client-authentication.ts";
import type { ClientServiceInterface } from "../services/client.ts";
import type {
  AccessTokenExtensions,
  CodeExchange,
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
  Scope extends ScopeInterface = BasicScope,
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
 * A token request as the token endpoint hands it to a grant: the request and
 * its form body, parsed once. A grant reads its parameters from `body`
 * instead of consuming the request.
 *
 * @example
 * ```ts
 * import type { TokenRequest } from "@udibo/oauth2/server/authorization";
 *
 * const body = new FormData();
 * body.set("grant_type", "client_credentials");
 * const tokenRequest: TokenRequest = {
 *   request: new Request("https://auth.example.com/token", { method: "POST" }),
 *   body,
 * };
 * ```
 */
export interface TokenRequest {
  /** The HTTP request, for headers such as `Authorization`. */
  readonly request: Request;
  /** The request's form body. */
  readonly body: FormData;
}

/**
 * The grant contract that {@link AuthorizationServer} dispatches through.
 * Implement it to add a grant type and register it in the server's
 * `grants.extra`. A grant holds no storage: the server resolves the services
 * once per request and passes them to each call, so `Services` names what the
 * grant needs and the server's `resolve` must return at least that. Build the
 * token with {@link generateToken}.
 */
export interface Grant<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
  Services = GrantServices<Client, User, Scope>,
> {
  /** The OAuth2 `grant_type` value this grant handles (e.g. `authorization_code`). */
  readonly grantType: string;
  /**
   * Whether this grant's tokens represent an end-user authentication, making
   * them eligible for an id_token. Grants with no authentication event, such
   * as client_credentials, set `false`.
   */
  readonly issuesIdToken: boolean;
  /**
   * The `issued_token_type` the token response states (RFC 8693 §2.2.1).
   * Absent for grants whose responses carry none.
   */
  readonly issuedTokenType?: string;
  /**
   * Form parameters this grant reads once. The token endpoint refuses a
   * request repeating one with `invalid_request`, before authenticating the
   * client.
   */
  readonly singletonParameters?: readonly string[];
  /**
   * The methods this grant calls on each service, by service name. The
   * server checks them on every request after `resolve`, and answers
   * `server_error` naming the first missing one instead of calling it. Build
   * it with {@linkcode grantServiceRequirements}.
   */
  readonly requiredServices?: GrantServiceRequirements;
  /**
   * Authenticates the client presenting this grant's token request and says
   * which check ran.
   */
  authenticateClient(
    tokenRequest: TokenRequest,
    services: Services,
  ): Promise<AuthenticatedClient<Client>>;
  /**
   * Exchanges the request for a token. `client` is what
   * {@linkcode authenticateClient} returned; `binding` carries the request's
   * verified DPoP key, when it had one.
   */
  token(
    tokenRequest: TokenRequest,
    services: Services,
    client: AuthenticatedClient<Client>,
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
 * The methods a grant calls on each service, by service name, as
 * {@linkcode Grant.requiredServices} declares them.
 */
export type GrantServiceRequirements = Readonly<
  Record<string, readonly string[]>
>;

/**
 * The service methods {@linkcode generateToken} and client authentication
 * call, plus the refresh-token ones when `allowRefreshToken` is set, merged
 * with a grant's own `extra` requirements.
 *
 * @example
 * ```ts
 * import { grantServiceRequirements } from "@udibo/oauth2/server/authorization";
 *
 * const required = grantServiceRequirements(false, {
 *   tokenService: ["getToken"],
 * });
 * required.tokenService; // ["save", "getToken"]
 * ```
 */
export function grantServiceRequirements(
  allowRefreshToken: boolean,
  extra: GrantServiceRequirements = {},
): GrantServiceRequirements {
  const required: Record<string, string[]> = {
    clientService: ["getAuthenticated"],
    tokenService: ["save"],
    tokenPolicy: ["acceptedScope", "accessTokenExpiresAt"],
    tokenGenerator: ["generateAccessToken"],
  };
  if (allowRefreshToken) {
    required.tokenService!.push("saveRefreshToken");
    required.tokenPolicy!.push(
      "refreshTokenExpiresAt",
      "refreshTokenFamilyExpiresAt",
    );
    required.tokenGenerator!.push("generateRefreshToken");
  }
  for (const [service, methods] of Object.entries(extra)) {
    required[service] = [
      ...new Set([...(required[service] ?? []), ...methods]),
    ];
  }
  return required;
}

/**
 * Configuration shared by all grants: the scope and refresh-token settings
 * and the clock. Each grant's own options type extends this with its
 * grant-specific settings.
 */
export interface GrantOptions<Scope extends ScopeInterface = BasicScope> {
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
export interface GrantSettings<Scope extends ScopeInterface = BasicScope> {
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
export function grantSettings<Scope extends ScopeInterface = BasicScope>(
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
export function parseScope<Scope extends ScopeInterface>(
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
  Scope extends ScopeInterface,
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
  Scope extends ScopeInterface,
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
  Scope extends ScopeInterface = BasicScope,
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
  Scope extends ScopeInterface,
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

  if (user !== undefined) {
    subjectOf(user as UserInterface);
    token.user = user;
  }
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
  Scope extends ScopeInterface,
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
  Scope extends ScopeInterface,
>(
  token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
): token is RefreshToken<Client, User, Scope> {
  return "refreshToken" in token && typeof token.refreshToken === "string";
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

/**
 * Runs a store's code or device-code exchange and settles its result by the
 * one rule in `spec/exchange.yaml`: an OAuth2 error with a status below 500,
 * thrown or returned as `refused`, refuses the exchange and spends the code;
 * any other thrown value, or a `refused` error of 500 or more, is a store
 * failure that is thrown and leaves the code claimable.
 * @throws {ServerError} When the store resolves something other than a
 * {@linkcode CodeExchange}.
 */
export async function settleCodeExchange<T>(
  exchange: () => Promise<CodeExchange<T>>,
): Promise<CodeExchange<T>> {
  let result: CodeExchange<T>;
  try {
    result = await exchange();
  } catch (error) {
    if (refusesExchange(error)) return { kind: "refused", error };
    throw error;
  }
  const settled: Partial<{ kind: unknown; token: unknown; error: unknown }> =
    typeof result === "object" && result !== null ? result : {};
  if (settled.kind === "claimed") return result;
  if (settled.kind === "exchanged" && settled.token != null) return result;
  if (settled.kind === "refused") {
    if (refusesExchange(settled.error)) return result;
    if (isOAuth2Error(settled.error)) throw settled.error;
  }
  throw new ServerError(
    "the token store's code exchange did not resolve a CodeExchange",
  );
}

function refusesExchange(error: unknown): error is OAuth2Error {
  return isOAuth2Error(error) && error.status < 500;
}
