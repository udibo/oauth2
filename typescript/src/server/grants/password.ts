/**
 * Resource Owner Password Credentials grant type implementation.
 * RFC 6749 Section 4.3.
 *
 * @deprecated The password grant is **NOT RECOMMENDED** for use and is
 * removed in OAuth 2.1. It exposes user credentials directly to clients
 * and cannot support modern security features like MFA.
 *
 * Consider using the authorization code grant with PKCE instead.
 *
 * This grant performs **no second-factor check**: a token request is
 * non-interactive, so there is nowhere to challenge the user. Wiring it means
 * enforcing your own MFA policy inside `getAuthenticated`, or accepting that a
 * password alone mints tokens for every user — including ones enrolled in MFA.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.3
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-2.4
 * @module
 */

import type { ClientInterface } from "../../models/client.ts";
import type { Token } from "../../models/token.ts";
import type { ScopeInterface, ScopeConstructor } from "../../models/scope.ts";
import { InvalidGrantError, InvalidRequestError } from "../../errors.ts";
import type { UserServiceInterface } from "../services/user.ts";
import type { Clock } from "../../utils/clock.ts";
import {
  type AuthenticatedClient,
  authenticateRequestClient,
} from "../client-authentication.ts";
import {
  acceptScope,
  bindingExtensions,
  generateToken,
  type GrantServiceRequirements,
  grantServiceRequirements,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  parseScope,
  saveIssuedToken,
  type TokenRequest,
  type TokenRequestBinding,
} from "./grant.ts";

/** Services required by the password grant. */
export interface PasswordGrantServices<
  Client extends ClientInterface,
  User,
  S extends ScopeInterface,
> extends GrantServices<Client, User, S> {
  /** Authenticates the resource owner by username and password. */
  userService: UserServiceInterface<User>;
}

/** Options for configuring the password grant. */
export interface PasswordGrantOptions<
  S extends ScopeInterface,
> extends GrantOptions<S> {
  /** Whether to issue a refresh token with the access token. Defaults to `true`. */
  allowRefreshToken?: boolean;
}

/**
 * The resource owner password credentials grant type.
 *
 * Allows exchanging a user's username and password directly for tokens.
 * This grant type should only be used when there is a high degree of trust
 * between the resource owner and the client.
 *
 * @deprecated This grant is **NOT RECOMMENDED** and is removed in OAuth 2.1.
 * Use the authorization code grant with PKCE instead. Only use this for:
 * - Legacy system migration
 * - First-party trusted applications where no alternative exists
 *
 * Security concerns:
 * - Exposes user credentials directly to the client application
 * - Cannot support MFA or other modern authentication flows
 * - No user consent UI for scope approval
 *
 * **MFA is not enforced here and cannot be.** The grant treats a truthy
 * {@linkcode UserServiceInterface.getAuthenticated} result as sufficient to
 * issue tokens; it never asks whether the user has a second factor, and a
 * token request has no interactive step in which to challenge one. If any of
 * your users can enroll in MFA, either reject them from `getAuthenticated`
 * (fail closed) or accept that their password alone yields full tokens.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc6749#section-4.3
 * @see https://datatracker.ietf.org/doc/html/draft-ietf-oauth-security-topics#section-2.4
 */
export class PasswordGrant<
  // oxlint-disable-next-line typescript/no-explicit-any
  Client extends ClientInterface = any,
  // oxlint-disable-next-line typescript/no-explicit-any
  User = any,
  // oxlint-disable-next-line typescript/no-explicit-any
  S extends ScopeInterface = any,
> implements Grant<Client, User, S, PasswordGrantServices<Client, User, S>> {
  /** Constructor used to parse scope strings into scope objects. */
  readonly Scope: ScopeConstructor<S>;
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  /** The OAuth2 grant type: `password`. */
  readonly grantType = "password";
  /** The password authenticates the user, so an id_token may follow. */
  readonly issuesIdToken = true;
  /** The service methods this grant calls; see {@linkcode Grant.requiredServices}. */
  readonly requiredServices: GrantServiceRequirements;
  /** The parameters this grant reads once. */
  readonly singletonParameters: readonly string[] = [
    "username",
    "password",
    "scope",
  ];

  /** Creates the grant from its {@linkcode PasswordGrantOptions}. */
  constructor(options: PasswordGrantOptions<S> = {}) {
    const settings = grantSettings(options, true);
    this.Scope = settings.Scope;
    this.allowRefreshToken = settings.allowRefreshToken;
    this.requiredServices = grantServiceRequirements(this.allowRefreshToken, {
      userService: ["getAuthenticated"],
    });
    this.clock = settings.clock;
  }

  /**
   * Handles a token request for the password grant.
   * Validates the username/password and issues tokens.
   *
   * The password is the only factor checked. Any second-factor policy must be
   * applied by {@linkcode UserServiceInterface.getAuthenticated}, whose errors
   * propagate to the token response unchanged.
   *
   * @throws {InvalidRequestError} If `username` or `password` is missing.
   * @throws {InvalidGrantError} If user authentication fails.
   * @throws {InvalidScopeError} If the requested scope is rejected.
   */
  async token(
    { body }: TokenRequest,
    services: PasswordGrantServices<Client, User, S>,
    { client }: AuthenticatedClient<Client>,
    binding?: TokenRequestBinding,
  ): Promise<Token<Client, User, S>> {
    const { tokenService, userService } = services;

    const scopeText = body.get("scope");
    const requested = parseScope(
      this.Scope,
      typeof scopeText === "string" ? scopeText : undefined,
    );

    const username = body.get("username");
    if (!username || typeof username !== "string") {
      throw new InvalidRequestError("username parameter required");
    }

    const password = body.get("password");
    if (!password || typeof password !== "string") {
      throw new InvalidRequestError("password parameter required");
    }

    const user = await userService.getAuthenticated(username, password);
    if (!user) {
      throw new InvalidGrantError("user authentication failed");
    }

    const scope = await acceptScope(
      client,
      user,
      requested,
      services.tokenPolicy,
    );

    const token = await generateToken(this, services, {
      client,
      user,
      scope,
      extensions: bindingExtensions(binding),
    });
    return await saveIssuedToken(tokenService, token);
  }

  /**
   * Authenticates the client presenting this grant's token request against
   * the grant's `clientService`, from the credentials the request presents.
   *
   * @throws {InvalidClientError} If authentication fails.
   */
  async authenticateClient(
    { request, body }: TokenRequest,
    services: PasswordGrantServices<Client, User, S>,
  ): Promise<AuthenticatedClient<Client>> {
    return await authenticateRequestClient(
      request,
      body,
      services.clientService,
    );
  }
}
