/**
 * Device Authorization Grant implementation (RFC 8628).
 *
 * This grant type allows devices with limited input capabilities
 * to obtain user authorization by having the user authorize
 * the request on a secondary device.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628
 * @module
 */

import type { DeviceCodeTokenService } from "../services/token.ts";
import type { ClientInterface } from "../../models/client.ts";
import type { Token } from "../../models/token.ts";
import type {
  AbstractScope,
  BasicScope,
  ScopeConstructor,
} from "../../models/scope.ts";
import {
  AccessDeniedError,
  AuthorizationPendingError,
  ExpiredTokenError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  SlowDownError,
} from "../../errors.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type { DeviceAuthorizationServiceInterface } from "../services/device-authorization.ts";
import type { TokenServiceInterface } from "../services/token.ts";
import type { Clock } from "../../utils/clock.ts";
import {
  acceptScope,
  authenticateGrantClient,
  bindingExtensions,
  generateToken,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  type TokenRequestBinding,
} from "./grant.ts";

/**
 * Services required by the device authorization grant.
 */
export interface DeviceAuthorizationGrantServices<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> extends GrantServices<Client, User, S> {
  /** Issues tokens and redeems an approved device code in one atomic step. */
  tokenService: DeviceCodeTokenService<Client, User, S>;
  /** Generates, stores, and polls device/user codes for the device flow. */
  deviceAuthorizationService: DeviceAuthorizationServiceInterface<
    Client,
    User,
    S
  >;
}

/**
 * Options for configuring the device authorization grant.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628
 */
export interface DeviceAuthorizationGrantOptions<
  Client extends ClientInterface,
  User,
  S extends AbstractScope,
> extends GrantOptions<
  Client,
  User,
  S,
  DeviceAuthorizationGrantServices<Client, User, S>
> {
  /** Whether to issue a refresh token with the access token. Defaults to `true`. */
  allowRefreshToken?: boolean;
}

/**
 * The Device Authorization Grant type (RFC 8628).
 *
 * This grant is used for devices that lack a browser or have limited
 * input capabilities (TVs, game consoles, CLI tools, etc.).
 *
 * Flow:
 * 1. Device requests authorization, receives device_code and user_code
 * 2. User visits verification_uri on another device and enters user_code
 * 3. User authorizes or denies the request
 * 4. Device polls token endpoint with device_code until authorized/denied/expired
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628
 */
export class DeviceAuthorizationGrant<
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
    | DeviceAuthorizationGrantServices<Client, User, S>
    | Promise<DeviceAuthorizationGrantServices<Client, User, S>>;
  /**
   * The grant type identifier.
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.4
   */
  readonly grantType = "urn:ietf:params:oauth:grant-type:device_code";

  /** Creates the grant from its {@linkcode DeviceAuthorizationGrantOptions}. */
  constructor(options: DeviceAuthorizationGrantOptions<Client, User, S>) {
    const settings = grantSettings(options, true);
    this.Scope = settings.Scope;
    this.allowRefreshToken = settings.allowRefreshToken;
    this.clock = settings.clock;
    this.#resolve = options.resolve;
  }

  /**
   * Initiates a device authorization request.
   *
   * Called by the device authorization endpoint to create a new
   * pending authorization that the user can approve. Resolves its own
   * `deviceAuthorizationService` from the request.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.1
   */
  async initiateDeviceAuthorization(
    client: Client,
    request: Request,
    scope?: S | null,
  ): Promise<DeviceAuthorization<Client, User, S>> {
    const { deviceAuthorizationService } = await this.resolveServices(request);

    const deviceAuthorization: DeviceAuthorization<Client, User, S> = {
      deviceCode: await deviceAuthorizationService.generateDeviceCode(
        client,
        scope,
      ),
      userCode: await deviceAuthorizationService.generateUserCode(
        client,
        scope,
      ),
      expiresAt: await deviceAuthorizationService.expiresAt(client, scope),
      client,
      scope,
      interval: deviceAuthorizationService.interval,
    };

    return await deviceAuthorizationService.save(deviceAuthorization);
  }

  /** The services this grant needs for `request`, from its `resolve` option. */
  protected resolveServices(
    request: Request,
  ): Promise<DeviceAuthorizationGrantServices<Client, User, S>> {
    return Promise.resolve(this.#resolve(request));
  }

  /**
   * Authenticates the client presenting this grant's token request against
   * the grant's `clientService`, from the credentials the request presents.
   *
   * @throws {InvalidClientError} If authentication fails.
   */
  async getAuthenticatedClient(
    request: Request,
    body: FormData,
  ): Promise<Client> {
    const { clientService } = await this.resolveServices(request);
    return await authenticateGrantClient(request, body, clientService);
  }

  /**
   * Handles a token request for the device authorization grant.
   *
   * The client polls this endpoint with the device_code until:
   * - The user authorizes the request (returns tokens)
   * - The user denies the request (returns access_denied)
   * - The device_code expires (returns expired_token)
   * - The client polls too frequently (returns slow_down)
   *
   * Ownership is authenticated before the authorization is acted on: a client
   * polling a device code issued to a different client is refused
   * `invalid_grant` whether that code is live or expired, and the record is
   * left untouched, so a poll the caller is not entitled to make can neither
   * destroy the authorization nor distinguish its state.
   *
   * The device code is claimed by revoking it once the user has approved, so
   * concurrent polls of one approved device code cannot both receive a token.
   * The claim and the token's save are one call to
   * {@linkcode DeviceCodeTokenService.exchangeDeviceCode}, so a save that
   * fails leaves the approval for the next poll. A token that cannot be
   * generated spends it.
   * Before issuing, the stored scope goes through
   * {@linkcode TokenServiceInterface.acceptedScope} for the approving user, as
   * on every other grant: a refusal spends the approval and answers
   * `invalid_scope`, a returned scope within the approved one replaces it, a
   * returned scope the user did not approve (any scope at all when the
   * approval named none) spends the approval and answers `invalid_scope`, and
   * an error the policy throws leaves the approval for the next poll, which
   * must still wait out the polling interval.
   * Recording the poll time is bookkeeping for `slow_down` only: it is skipped
   * on every outcome that revokes the authorization. When the store **raises**
   * for the vanished record — as it must, if a lost race is to be
   * distinguishable — the poll is refused with `invalid_grant` rather than
   * surfacing the store's own error. A store whose poll write instead resolves
   * for a record that is gone leaves that poll answering
   * `authorization_pending`, and the next one gets `invalid_grant` from the
   * existence check; the code is still single-use either way, because only the
   * caller whose `revoke` resolved `true` is issued a token.
   *
   * @throws {InvalidRequestError} If `device_code` is missing.
   * @throws {InvalidGrantError} If the device code is unknown, was issued to another client, or was already claimed by another poll.
   * @throws {ExpiredTokenError} If the device code has expired.
   * @throws {SlowDownError} If the client polls faster than the interval allows.
   * @throws {InvalidScopeError} If `acceptedScope` refuses the scope for the approving user, or returns a scope beyond the one the user approved.
   * @throws {AccessDeniedError} With status `400` (RFC 8628 §3.5), if the user denied the request.
   * @throws {AuthorizationPendingError} If the user has not yet approved the request.
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.4
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.5
   */
  async token(
    request: Request,
    client: Client,
    body: FormData,
    binding?: TokenRequestBinding,
  ): Promise<Token<Client, User, S>> {
    const { deviceAuthorizationService, tokenService } =
      await this.resolveServices(request);

    const deviceCode = body.get("device_code");
    if (typeof deviceCode !== "string") {
      throw new InvalidRequestError("device_code parameter required");
    }

    const authorization =
      await deviceAuthorizationService.getByDeviceCode(deviceCode);
    if (!authorization) {
      throw new InvalidGrantError("invalid device_code");
    }

    if (authorization.client.id !== client.id) {
      throw new InvalidGrantError("device_code was issued to another client");
    }

    if (authorization.expiresAt.getTime() < this.clock.now()) {
      await deviceAuthorizationService.revoke({
        kind: "deviceCode",
        deviceCode,
      });
      throw new ExpiredTokenError("device_code has expired");
    }

    if (authorization.lastPolled) {
      const elapsed = this.clock.now() - authorization.lastPolled.getTime();
      const minInterval = authorization.interval * 1000;
      if (elapsed < minInterval) {
        authorization.interval += 5;
        await this.#recordPoll(
          deviceAuthorizationService,
          authorization,
          deviceCode,
        );
        throw new SlowDownError("polling too frequently");
      }
    }

    if (authorization.denied) {
      await deviceAuthorizationService.revoke({
        kind: "deviceCode",
        deviceCode,
      });
      throw new AccessDeniedError("authorization request was denied", {
        status: 400,
      });
    }

    if (!authorization.authorized || !authorization.user) {
      await this.#recordPoll(
        deviceAuthorizationService,
        authorization,
        deviceCode,
      );
      throw new AuthorizationPendingError(
        "authorization request is pending user approval",
      );
    }

    const { user } = authorization;
    const scope = await this.#acceptedScopeOrSpend(
      deviceAuthorizationService,
      authorization,
      client,
      tokenService,
      deviceCode,
    );
    let token: Token<Client, User, S>;
    try {
      token = await this.#issue(client, user, scope, tokenService, binding);
    } catch (error) {
      await deviceAuthorizationService.revoke({
        kind: "deviceCode",
        deviceCode,
      });
      throw error;
    }
    const saved = await tokenService.exchangeDeviceCode(authorization, token);
    if (!saved) throw new InvalidGrantError("device_code already used");
    return saved;
  }

  async #acceptedScopeOrSpend(
    deviceAuthorizationService: DeviceAuthorizationServiceInterface<
      Client,
      User,
      S
    >,
    authorization: DeviceAuthorization<Client, User, S>,
    client: Client,
    tokenService: TokenServiceInterface<Client, User, S>,
    deviceCode: string,
  ): Promise<S | undefined> {
    let accepted: S | undefined;
    try {
      accepted =
        (await acceptScope(
          client,
          authorization.user,
          authorization.scope,
          tokenService,
        )) ?? undefined;
    } catch (error) {
      if (error instanceof InvalidScopeError) {
        await deviceAuthorizationService.revoke({
          kind: "deviceCode",
          deviceCode,
        });
      } else {
        await this.#recordPoll(
          deviceAuthorizationService,
          authorization,
          deviceCode,
        ).catch(() => {});
      }
      throw error;
    }
    if (!isWithinApprovedScope(accepted, authorization.scope)) {
      await deviceAuthorizationService.revoke({
        kind: "deviceCode",
        deviceCode,
      });
      throw new InvalidScopeError("accepted scope exceeds the approved scope");
    }
    return accepted;
  }

  async #issue(
    client: Client,
    user: User,
    scope: S | null | undefined,
    tokenService: TokenServiceInterface<Client, User, S>,
    binding: TokenRequestBinding | undefined,
  ): Promise<Token<Client, User, S>> {
    return await generateToken(
      this,
      client,
      user,
      scope,
      tokenService,
      undefined,
      undefined,
      undefined,
      bindingExtensions(binding),
    );
  }

  async #recordPoll(
    deviceAuthorizationService: DeviceAuthorizationServiceInterface<
      Client,
      User,
      S
    >,
    authorization: DeviceAuthorization<Client, User, S>,
    deviceCode: string,
  ): Promise<void> {
    try {
      await deviceAuthorizationService.updateLastPolled(
        { kind: "deviceCode", deviceCode },
        authorization.interval,
      );
    } catch (error) {
      let stillStored;
      try {
        stillStored =
          await deviceAuthorizationService.getByDeviceCode(deviceCode);
      } catch {
        throw error;
      }
      if (stillStored) throw error;
      throw new InvalidGrantError("device_code already used");
    }
  }
}

function isWithinApprovedScope(
  accepted: AbstractScope | undefined,
  approved: AbstractScope | null | undefined,
): boolean {
  if (!accepted || accepted.size === 0) return true;
  return approved ? approved.has(accepted) : false;
}
