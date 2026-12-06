/**
 * Client Credentials grant type implementation.
 * RFC 6749 Section 4.4.
 * @module
 */

import type { AnyOAuth2Types, OAuth2Types } from "../../models/types.ts";
import type { Token } from "../../models/token.ts";
import {
  InvalidClientError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import { resourceIndicatorOf } from "../_resource-indicator.ts";
import {
  type AuthenticatedClient,
  authenticateClientCredentials,
  extractClientCredentials,
} from "../client-authentication.ts";
import type { Clock } from "../../utils/clock.ts";
import type { ResourcePolicy } from "../services/token.ts";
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

/** Services required by the client credentials grant. */
export type ClientCredentialsGrantServices<App extends OAuth2Types> =
  GrantServices<App>;

/**
 * Options for configuring the client credentials grant. This grant never issues
 * a refresh token (RFC 6749 §4.4.3), so `allowRefreshToken` is not offered.
 */
export interface ClientCredentialsGrantOptions<
  App extends OAuth2Types,
> extends Omit<GrantOptions, "allowRefreshToken"> {
  /**
   * Opts issuance into single-resource indicators (RFC 8707), each decided by
   * this policy. Omit it to ignore `resource` on the request.
   */
  resourceIndicators?: ResourcePolicy<App>;
}

/** The implementation behind {@linkcode ClientCredentialsGrant}. */
class ClientCredentialsGrantClass<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
  // oxlint-disable-next-line typescript/no-explicit-any
> implements Grant<App, ClientCredentialsGrantServices<App>> {
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  /** The OAuth2 grant type: `client_credentials`. */
  readonly grantType = "client_credentials";
  /** Machine flow — no end-user authentication event, so no id_token. */
  readonly issuesIdToken = false;
  /** The service methods this grant calls; see {@linkcode Grant.requiredServices}. */
  readonly requiredServices: GrantServiceRequirements;
  /** The parameters this grant reads once. */
  readonly singletonParameters: readonly string[] = ["scope"];

  /**
   * The policy deciding the RFC 8707 resource bound to each token, or
   * `undefined` when resource indicators are off.
   */
  readonly resourcePolicy: ResourcePolicy<App> | undefined;

  /** Creates the grant from its {@linkcode ClientCredentialsGrantOptions}. */
  constructor(options: ClientCredentialsGrantOptions<App> = {}) {
    const settings = grantSettings({ ...options, allowRefreshToken: false });
    this.allowRefreshToken = settings.allowRefreshToken;
    this.requiredServices = grantServiceRequirements(this.allowRefreshToken, {
      clientService: ["getUser"],
    });
    this.clock = settings.clock;
    this.resourcePolicy = options.resourceIndicators;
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
  async authenticateClient(
    { request, body }: TokenRequest,
    services: ClientCredentialsGrantServices<App>,
  ): Promise<AuthenticatedClient<App["client"]>> {
    const credentials = extractClientCredentials(request, body);
    if (!credentials.clientSecret || credentials.clientSecret.isEmpty) {
      throw new InvalidClientError("client authentication failed");
    }
    return await authenticateClientCredentials(
      credentials,
      services.clientService,
    );
  }

  /**
   * Handles a token request for the client credentials grant. Issues an access
   * token (never a refresh token) to the client acting as its own resource
   * owner.
   *
   * The token's {@linkcode Token.user} is whatever
   * `ClientService.getUser` resolves for the client, and is left
   * unset when it resolves nothing — a user-less machine token, not a failure.
   *
   * With `resourceIndicators` enabled, the grant validates one absolute
   * resource URI and requires the policy to accept it; the policy receives `{ grantType: "client_credentials" }` as its fifth
   * argument. Without it, `resource` is an ignored extension.
   *
   * @throws {InvalidScopeError} If the requested scope is rejected.
   * @throws {InvalidTargetError} If opted-in resource validation or policy refuses.
   * @throws {ServerError} If storage drops or changes an accepted target.
   */
  async token(
    { body, prepareResponse }: TokenRequest,
    services: ClientCredentialsGrantServices<App>,
    { client }: AuthenticatedClient<App["client"]>,
    binding?: TokenRequestBinding,
  ): Promise<Token<App>> {
    const { tokenService, clientService } = services;

    const scopeText = body.get("scope");
    const requested = parseScope(
      typeof scopeText === "string" ? scopeText : undefined,
    );

    const user = await clientService.getUser(client);

    const scope = await acceptScope(
      client,
      user,
      requested,
      services.tokenPolicy,
    );

    let resource: string | undefined;
    const resourcePolicy = this.resourcePolicy;
    if (resourcePolicy !== undefined) {
      resource = resourceIndicatorOf(body);
      if (
        (await resourcePolicy.acceptedResource(client, user, resource, scope, {
          grantType: this.grantType,
        })) !== true
      ) {
        throw new InvalidTargetError("invalid resource");
      }
    }

    const token = await generateToken(this, services, {
      client,
      user,
      scope,
      resource,
      extensions: bindingExtensions(binding),
    });
    await prepareResponse?.(token);
    const saved = await saveIssuedToken(tokenService, token);
    if (resourcePolicy !== undefined && saved.resource !== resource) {
      throw new ServerError("token storage did not preserve resource");
    }
    return saved;
  }
}
/**
 * The constructor of {@linkcode ClientCredentialsGrant}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface ClientCredentialsGrantConstructor {
  /**
   * Builds a {@linkcode ClientCredentialsGrant} whose client and user types come from the
   * authorization server slot it is put in.
   */
  new (
    options?: ClientCredentialsGrantOptions<AnyOAuth2Types>,
  ): ClientCredentialsGrant<AnyOAuth2Types>;
  /**
   * Builds a {@linkcode ClientCredentialsGrant} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <
    // oxlint-disable-next-line typescript/no-explicit-any
    App extends OAuth2Types = any,
  >(
    options?: ClientCredentialsGrantOptions<App>,
  ): ClientCredentialsGrant<App>;
  /** The prototype every {@linkcode ClientCredentialsGrant} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: ClientCredentialsGrant<any>;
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
 * relies on `ClientService.getAuthenticated` refusing a public client
 * that presents a secret, which `runClientServiceContractTests` pins. A client
 * service written before 0.9.2 must pass `runClientServiceContractTests`, or
 * `client_credentials` is not limited to confidential clients.
 *
 * **The token need not carry a user.** RFC 6749 §4.4 has no resource owner, so
 * a `ClientService.getUser` that resolves nothing is the conformant
 * case, not an error: the grant issues a token whose {@linkcode Token.user} is
 * unset, and `jwtTokenGenerator` names the client as its subject
 * (RFC 9068 §2.2). Resolving a human owner instead makes the machine
 * indistinguishable from that person — the _Client Impersonating Resource
 * Owner_ attack of RFC 9700 §4.15 — so map a client to a user only when that
 * user is a principal of its own, such as a per-application service account.
 */
export const ClientCredentialsGrant: ClientCredentialsGrantConstructor =
  ClientCredentialsGrantClass;
/** A {@linkcode ClientCredentialsGrant} instance, typed for the application's `{ client; user }` types. */
export type ClientCredentialsGrant<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
> = ClientCredentialsGrantClass<App>;
