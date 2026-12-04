/**
 * Client Credentials grant type implementation.
 * RFC 6749 Section 4.4.
 * @module
 */

import type { ClientInterface } from "../../models/client.ts";
import type { Token } from "../../models/token.ts";
import type {
  AbstractScope,
  BasicScope,
  ScopeConstructor,
} from "../../models/scope.ts";
import {
  InvalidClientError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import {
  resourceIndicatorOf,
  resourcePolicyFor,
} from "../_resource-indicator.ts";
import {
  authenticateClientCredentials,
  extractClientCredentials,
} from "../client-authentication.ts";
import type { Clock } from "../../utils/clock.ts";
import {
  acceptScope,
  bindingExtensions,
  generateToken,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  parseScope,
  type TokenRequestBinding,
} from "./grant.ts";

/** Services required by the client credentials grant. */
export type ClientCredentialsGrantServices<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> = GrantServices<Client, User, S>;

/**
 * Options for configuring the client credentials grant. This grant never issues
 * a refresh token (RFC 6749 §4.4.3), so `allowRefreshToken` is not offered.
 */
export interface ClientCredentialsGrantOptions<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> extends Omit<
  GrantOptions<
    Client,
    User,
    S,
    ClientCredentialsGrantServices<Client, User, S>
  >,
  "allowRefreshToken"
> {
  /**
   * Opts issuance into single-resource indicators (RFC 8707), decided by the
   * token service's `acceptedResource`, which must then be implemented.
   * Defaults to `false`, which ignores `resource` on the request.
   *
   * @default false
   */
  resourceIndicators?: boolean;
}

/**
 * The client credentials grant type.
 * https://datatracker.ietf.org/doc/html/rfc6749.html#section-4.4
 *
 * Used for machine-to-machine authentication where the client itself
 * is the resource owner. Does not support refresh tokens.
 *
 * **Only confidential clients may use it.** RFC 6749 §4.4 restricts this grant
 * to confidential clients, so a request that presents no client secret — a
 * public client, or a confidential client leaving its secret out — is refused
 * with 401 `invalid_client`. Register a machine client with a secret and send
 * that secret with HTTP Basic or as `client_secret` in the body. The grant
 * relies on `ClientServiceInterface.getAuthenticated` refusing a public client
 * that presents a secret, which `runClientServiceContractTests` pins. A client
 * service written before 0.9.2 must pass `runClientServiceContractTests`, or
 * `client_credentials` is not limited to confidential clients.
 *
 * **The token need not carry a user.** RFC 6749 §4.4 has no resource owner, so
 * a `ClientServiceInterface.getUser` that resolves nothing is the conformant
 * case, not an error: the grant issues a token whose {@linkcode Token.user} is
 * unset, and `createJwtAccessTokenGenerator` names the client as its subject
 * (RFC 9068 §2.2). Resolving a human owner instead makes the machine
 * indistinguishable from that person — the _Client Impersonating Resource
 * Owner_ attack of RFC 9700 §4.15 — so map a client to a user only when that
 * user is a principal of its own, such as a per-application service account.
 */
export class ClientCredentialsGrant<
  Client extends ClientInterface,
  User,
  S extends AbstractScope = BasicScope,
> implements Grant<Client, User, S> {
  /** Constructor used to parse scope strings into scope objects. */
  readonly Scope: ScopeConstructor<S>;
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  readonly #resolve: (
    request: Request,
  ) =>
    | ClientCredentialsGrantServices<Client, User, S>
    | Promise<ClientCredentialsGrantServices<Client, User, S>>;
  /** The OAuth2 grant type: `client_credentials`. */
  readonly grantType = "client_credentials";
  /** Machine flow — no end-user authentication event, so no id_token. */
  readonly issuesIdToken = false;

  /** Whether issuance binds one RFC 8707 resource per token. */
  readonly resourceIndicators: boolean;

  /** Creates the grant from its {@linkcode ClientCredentialsGrantOptions}. */
  constructor(options: ClientCredentialsGrantOptions<Client, User, S>) {
    const settings = grantSettings({ ...options, allowRefreshToken: false });
    this.Scope = settings.Scope;
    this.allowRefreshToken = settings.allowRefreshToken;
    this.clock = settings.clock;
    this.#resolve = options.resolve;
    this.resourceIndicators = options.resourceIndicators ?? false;
  }

  /** The services this grant needs for `request`, from its `resolve` option. */
  protected resolveServices(
    request: Request,
  ): Promise<ClientCredentialsGrantServices<Client, User, S>> {
    return Promise.resolve(this.#resolve(request));
  }

  /**
   * Authenticates the client from a request that must carry its client
   * secret, by HTTP Basic or in the body, and checks them against the grant's
   * `clientService.getAuthenticated`.
   *
   * A subclass that authenticates clients by other means, such as a signed
   * client assertion, overrides this method and must itself admit only
   * confidential clients.
   *
   * @throws {InvalidClientError} If the request presents no non-empty client
   * secret, or authentication fails.
   */
  async getAuthenticatedClient(
    request: Request,
    body: FormData,
  ): Promise<Client> {
    const credentials = extractClientCredentials(request, body);
    if (!credentials.clientSecret) {
      throw new InvalidClientError("client authentication failed");
    }
    const { clientService } = await this.resolveServices(request);
    return await authenticateClientCredentials(credentials, clientService);
  }

  /**
   * Handles a token request for the client credentials grant. Issues an access
   * token (never a refresh token) to the client acting as its own resource
   * owner.
   *
   * The token's {@linkcode Token.user} is whatever
   * `ClientServiceInterface.getUser` resolves for the client, and is left
   * unset when it resolves nothing — a user-less machine token, not a failure.
   *
   * With `resourceIndicators` enabled, the grant validates one absolute
   * resource URI and requires `tokenService.acceptedResource` to accept it;
   * the policy receives `{ grantType: "client_credentials" }` as its fifth
   * argument. Without it, `resource` is an ignored extension.
   *
   * @throws {InvalidScopeError} If the requested scope is rejected.
   * @throws {InvalidTargetError} If opted-in resource validation or policy refuses.
   * @throws {ServerError} If storage drops or changes an accepted target.
   */
  async token(
    request: Request,
    client: Client,
    body: FormData,
    binding?: TokenRequestBinding,
  ): Promise<Token<Client, User, S>> {
    const { tokenService, clientService } = await this.resolveServices(request);

    const scopeText = body.get("scope");
    let scope = parseScope(
      this.Scope,
      typeof scopeText === "string" ? scopeText : undefined,
    );

    const user = await clientService.getUser(client);

    const acceptedScope = await acceptScope(client, user, scope, tokenService);
    scope = acceptedScope ?? undefined;

    let resource: string | undefined;
    const resourcePolicy = resourcePolicyFor(
      this.resourceIndicators,
      tokenService,
    );
    if (resourcePolicy !== undefined) {
      resource = resourceIndicatorOf(body);
      if (
        (await resourcePolicy.call(
          tokenService,
          client,
          user,
          resource,
          scope,
          { grantType: this.grantType },
        )) !== true
      ) {
        throw new InvalidTargetError("invalid resource");
      }
    }

    const token = await generateToken(
      this,
      client,
      user,
      scope,
      tokenService,
      undefined,
      undefined,
      resource,
      bindingExtensions(binding),
    );
    const saved = await tokenService.save(token);
    if (resourcePolicy !== undefined && saved.resource !== resource) {
      throw new ServerError("token storage did not preserve resource");
    }
    return saved;
  }
}
