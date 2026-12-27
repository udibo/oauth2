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

import { rejectLegacyTime } from "../../utils/_time-options.ts";
import { isSecretPlaceholder, Secret } from "../../models/secret.ts";
import { isPast } from "../../utils/_expiry.ts";
import type { AnyOAuth2Types, OAuth2Types } from "../../models/types.ts";
import type {
  CodeExchange,
  DeviceCodeTokenStore,
  TokenPolicy,
} from "../services/token.ts";
import type { Token } from "../../models/token.ts";
import { type Scope } from "../../models/scope.ts";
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
import type { DeviceAuthorizationService } from "../services/device-authorization.ts";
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
  settleCodeExchange,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  type TokenRequest,
  type TokenRequestBinding,
} from "./grant.ts";

/**
 * Services required by the device authorization grant.
 */
export interface DeviceAuthorizationGrantServices<
  App extends OAuth2Types,
> extends GrantServices<App> {
  /** Issues tokens and redeems an approved device code in one atomic step. */
  tokenService: DeviceCodeTokenStore<App>;
  /** Generates, stores, and polls device/user codes for the device flow. */
  deviceAuthorizationService: DeviceAuthorizationService<App>;
}

/**
 * Options for configuring the device authorization grant.
 *
 * @see https://datatracker.ietf.org/doc/html/rfc8628
 */
export interface DeviceAuthorizationGrantOptions extends GrantOptions {
  /** Whether to issue a refresh token with the access token. Defaults to `true`. */
  allowRefreshToken?: boolean;
}

/** The implementation behind {@linkcode DeviceAuthorizationGrant}. */
class DeviceAuthorizationGrantClass<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
  // oxlint-disable-next-line typescript/no-explicit-any
> implements Grant<App, DeviceAuthorizationGrantServices<App>> {
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  /**
   * The grant type identifier.
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.4
   */
  readonly grantType = "urn:ietf:params:oauth:grant-type:device_code";
  /** The user approved on another device, so an id_token may follow. */
  readonly issuesIdToken = true;
  /** The service methods this grant calls; see {@linkcode Grant.requiredServices}. */
  readonly requiredServices: GrantServiceRequirements;
  /** The parameters this grant reads once. */
  readonly singletonParameters: readonly string[] = ["device_code"];

  /** Creates the grant from its {@linkcode DeviceAuthorizationGrantOptions}. */
  constructor(options: DeviceAuthorizationGrantOptions = {}) {
    const settings = grantSettings(options, true);
    this.allowRefreshToken = settings.allowRefreshToken;
    this.requiredServices = grantServiceRequirements(this.allowRefreshToken, {
      deviceAuthorizationService: [
        "expiresAt",
        "generateDeviceCode",
        "generateUserCode",
        "getByDeviceCode",
        "revoke",
        "save",
        "updateLastPolled",
      ],
      tokenService: ["exchangeDeviceCode"],
    });
    this.clock = settings.clock;
  }

  /**
   * Initiates a device authorization request.
   *
   * Called by the device authorization endpoint to create a new
   * pending authorization that the user can approve.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc8628#section-3.1
   */
  async initiateDeviceAuthorization(
    client: App["client"],
    services: Pick<
      DeviceAuthorizationGrantServices<App>,
      "deviceAuthorizationService"
    >,
    scope?: Scope | null,
  ): Promise<DeviceAuthorization<App>> {
    const { deviceAuthorizationService } = services;
    rejectLegacyTime(deviceAuthorizationService, "lifetime");
    rejectLegacyTime(deviceAuthorizationService, "interval");
    if (!Number.isFinite(deviceAuthorizationService.intervalSeconds))
      throw new TypeError("Expected finite intervalSeconds");

    const deviceAuthorization: DeviceAuthorization<App> = {
      deviceCode: Secret.from(
        await deviceAuthorizationService.generateDeviceCode(client, scope),
      ),
      userCode: Secret.from(
        await deviceAuthorizationService.generateUserCode(client, scope),
      ),
      expiresAt: await deviceAuthorizationService.expiresAt(client, scope),
      client,
      scope,
      intervalSeconds: deviceAuthorizationService.intervalSeconds,
    };

    return await deviceAuthorizationService.save(deviceAuthorization);
  }

  /**
   * Authenticates the client presenting this grant's token request against
   * the grant's `clientService`, from the credentials the request presents.
   *
   * @throws {InvalidClientError} If authentication fails.
   */
  async authenticateClient(
    { request, body }: TokenRequest,
    services: DeviceAuthorizationGrantServices<App>,
  ): Promise<AuthenticatedClient<App["client"]>> {
    return await authenticateRequestClient(
      request,
      body,
      services.clientService,
    );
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
   * {@linkcode DeviceCodeTokenStore.exchangeDeviceCode}, so a save that
   * fails leaves the approval for the next poll. A token that cannot be
   * generated spends it.
   * Before issuing, the stored scope goes through
   * {@linkcode TokenPolicy.acceptedScope} for the approving user, as
   * on every other grant: a refusal spends the approval and answers
   * `invalid_scope`, a returned scope within the approved one replaces it, a
   * returned scope the user did not approve (any scope at all when the
   * approval named none) spends the approval and answers `invalid_scope`, and
   * an error the policy throws leaves the approval for the next poll, which
   * must still wait out the polling interval. A failed exchange counts as a
   * poll the same way: the approval stays claimable and the retry waits out
   * the interval.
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
    { body, prepareResponse }: TokenRequest,
    services: DeviceAuthorizationGrantServices<App>,
    { client }: AuthenticatedClient<App["client"]>,
    binding?: TokenRequestBinding,
  ): Promise<Token<App>> {
    const { deviceAuthorizationService, tokenService } = services;

    const deviceCode = body.get("device_code");
    if (typeof deviceCode !== "string") {
      throw new InvalidRequestError("device_code parameter required");
    }
    if (isSecretPlaceholder(deviceCode)) {
      throw new InvalidGrantError("invalid device_code");
    }

    const authorization =
      await deviceAuthorizationService.getByDeviceCode(deviceCode);
    if (!authorization) {
      throw new InvalidGrantError("invalid device_code");
    }

    rejectLegacyTime(authorization, "interval");
    if (!Number.isFinite(authorization.intervalSeconds))
      throw new TypeError("Expected finite intervalSeconds");
    if (authorization.client.id !== client.id) {
      throw new InvalidGrantError("device_code was issued to another client");
    }

    if (isPast(authorization.expiresAt, this.clock.now())) {
      await deviceAuthorizationService.revoke({
        kind: "deviceCode",
        deviceCode,
      });
      throw new ExpiredTokenError("device_code has expired");
    }

    if (authorization.lastPolled) {
      const elapsed = this.clock.now() - authorization.lastPolled.getTime();
      const minInterval = authorization.intervalSeconds * 1000;
      if (elapsed < minInterval) {
        authorization.intervalSeconds += 5;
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
      services.tokenPolicy,
      deviceCode,
    );
    let token: Token<App>;
    try {
      token = await generateToken(this, services, {
        client,
        user,
        scope,
        extensions: bindingExtensions(binding),
      });
    } catch (error) {
      await deviceAuthorizationService.revoke({
        kind: "deviceCode",
        deviceCode,
      });
      throw error;
    }
    await prepareResponse?.(token);
    let exchange: CodeExchange<Token<App>>;
    try {
      exchange = await settleCodeExchange(() =>
        tokenService.exchangeDeviceCode(deviceCode, authorization, token),
      );
    } catch (error) {
      await this.#recordPoll(
        deviceAuthorizationService,
        authorization,
        deviceCode,
      ).catch(() => {});
      throw error;
    }
    if (exchange.kind === "claimed") {
      throw new InvalidGrantError("device_code already used");
    }
    if (exchange.kind === "refused") {
      await deviceAuthorizationService
        .revoke({ kind: "deviceCode", deviceCode })
        .catch((error: unknown) => {
          console.error(
            "[@udibo/oauth2] could not consume the device code of a refused exchange:",
            error instanceof Error ? error.message : error,
          );
        });
      throw exchange.error;
    }
    return exchange.token;
  }

  async #acceptedScopeOrSpend(
    deviceAuthorizationService: DeviceAuthorizationService<App>,
    authorization: DeviceAuthorization<App>,
    client: App["client"],
    tokenPolicy: TokenPolicy<App>,
    deviceCode: string,
  ): Promise<Scope | undefined> {
    let accepted: Scope | undefined;
    try {
      accepted = await acceptScope(
        client,
        authorization.user,
        authorization.scope ?? undefined,
        tokenPolicy,
      );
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

  async #recordPoll(
    deviceAuthorizationService: DeviceAuthorizationService<App>,
    authorization: DeviceAuthorization<App>,
    deviceCode: string,
  ): Promise<void> {
    try {
      await deviceAuthorizationService.updateLastPolled(
        { kind: "deviceCode", deviceCode },
        authorization.intervalSeconds,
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
/**
 * The constructor of {@linkcode DeviceAuthorizationGrant}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface DeviceAuthorizationGrantConstructor {
  /**
   * Builds a {@linkcode DeviceAuthorizationGrant} whose client and user types come from the
   * authorization server slot it is put in.
   */
  new (
    options?: DeviceAuthorizationGrantOptions,
  ): DeviceAuthorizationGrant<AnyOAuth2Types>;
  /**
   * Builds a {@linkcode DeviceAuthorizationGrant} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <
    // oxlint-disable-next-line typescript/no-explicit-any
    App extends OAuth2Types = any,
  >(
    options?: DeviceAuthorizationGrantOptions,
  ): DeviceAuthorizationGrant<App>;
  /** The prototype every {@linkcode DeviceAuthorizationGrant} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: DeviceAuthorizationGrant<any>;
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
export const DeviceAuthorizationGrant: DeviceAuthorizationGrantConstructor =
  DeviceAuthorizationGrantClass;
/** A {@linkcode DeviceAuthorizationGrant} instance, typed for the application's `{ client; user }` types. */
export type DeviceAuthorizationGrant<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
> = DeviceAuthorizationGrantClass<App>;

function isWithinApprovedScope(
  accepted: Scope | undefined,
  approved: Scope | null | undefined,
): boolean {
  if (!accepted || accepted.size === 0) return true;
  return approved ? approved.isSupersetOf(accepted) : false;
}
