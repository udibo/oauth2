/**
 * Refresh Token grant type implementation.
 * RFC 6749 Section 6.
 * @module
 */

import { isSecretPlaceholder } from "../../models/secret.ts";
import { isPast } from "../../utils/_expiry.ts";
import type { AnyOAuth2Types, OAuth2Types } from "../../models/types.ts";
import type { RefreshTokenStore } from "../services/token.ts";
import type { RefreshToken } from "../../models/token.ts";
import {
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import {
  assertStoredResource,
  resourceIndicatorOf,
} from "../_resource-indicator.ts";
import type { Clock } from "../../utils/clock.ts";
import {
  type AuthenticatedClient,
  authenticateRequestClient,
} from "../client-authentication.ts";
import {
  bindingExtensions,
  capAtFamilyExpiry,
  acceptScope,
  generateForGrant,
  type GrantServiceRequirements,
  grantServiceRequirements,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  parseScope,
  type TokenRequest,
  type TokenRequestBinding,
} from "./grant.ts";

const REPLAY_GRACE_CLOCK_TOLERANCE_SECONDS = 300;

/** Services required by the refresh token grant. */
export interface RefreshTokenGrantServices<
  App extends OAuth2Types,
> extends GrantServices<App> {
  /** Issues tokens and rotates refresh tokens in one atomic step. */
  tokenService: RefreshTokenStore<App>;
}

/**
 * What the refresh grant observed when a rotated-out refresh token was
 * replayed. Passed to {@link RefreshTokenGrantOptions.onTokenReuse}.
 */
export interface TokenReuseEvent<App extends OAuth2Types> {
  /** The rotation family the replayed token belonged to. */
  familyId: string;
  /** The client the replayed token was issued to. */
  client: App["client"];
  /** The user the replayed token was issued for, if any. */
  user?: App["user"];
  /** Whether {@linkcode TokenStore.revokeFamily} revoked anything. */
  familyRevoked: boolean;
}

/**
 * Options for configuring the refresh token grant. The grant always issues a
 * refresh token, so `allowRefreshToken` is not offered.
 */
export interface RefreshTokenGrantOptions<App extends OAuth2Types> extends Omit<
  GrantOptions,
  "allowRefreshToken"
> {
  /**
   * Called when reuse detection catches a rotated-out refresh token being
   * replayed by the client it was issued to (after the family was revoked) —
   * record it as a security event.
   *
   * Trigger point `token-reuse` (see `docs/extension-points.md`).
   * Fire-and-forget: it is awaited, but a throw is caught and logged, never
   * rethrown, so a failing security-logging hook cannot change the
   * client-facing `invalid_grant` a replayed token always yields.
   */
  onTokenReuse?: (event: TokenReuseEvent<App>) => void | Promise<void>;
  /**
   * Seconds after a refresh token is rotated during which presenting it again
   * is answered with `invalid_grant` but not treated as reuse: the family
   * keeps its live token and `onTokenReuse` does not fire. Defaults to `0`,
   * which turns the grace off.
   *
   * It covers a client that sends a request with the old refresh token after
   * its own concurrent request already rotated it, such as a backend-for-
   * frontend whose instances do not coordinate refreshes, so that one
   * straggler does not sign the user out. It applies only while the family
   * still has a live refresh token, and only to a token the grant rotated
   * out, not to one revoked any other way. Outside the window, or with no
   * live successor, reuse detection runs as usual.
   *
   * The cost is that a stolen refresh token replayed within the window after
   * the legitimate client rotated it goes unflagged: the family is not
   * revoked and no reuse event is raised. It cuts the other way too: when a
   * thief rotates a stolen live token first, the legitimate client's replay
   * within the window is refused without revoking the family, so the thief
   * keeps the session and the user is the one signed out. Keep the window to
   * seconds.
   *
   * Needs a token service whose `rotate` sets {@linkcode RefreshToken.rotatedAt}
   * and whose `hasLiveRefreshToken` reports the family's live token. The
   * window is measured by the token service's `isWithinReplayGrace`, on the
   * store's clock. The store's answer is honored only while `rotatedAt` is no more than five
   * minutes ahead of this process's clock and no more than the grace plus
   * five minutes behind it, so a faulty store check cannot excuse replays
   * indefinitely.
   */
  replayGraceSeconds?: number;
  /**
   * Opts refresh into single-resource indicators (RFC 8707). Defaults to
   * `false`, which keeps refusing a resource-bound refresh token with
   * `invalid_target` and ignores `resource` on the request.
   *
   * When `true`, a resource-bound refresh token refreshes: the request may
   * repeat its exact {@linkcode RefreshToken.resource} or omit `resource`,
   * and the successor access and refresh tokens keep the binding. For an
   * unbound token any `resource` is `invalid_target`, so a binding is never
   * added at refresh. A different, malformed or repeated value is
   * `invalid_target` and is refused before rotation, leaving the presented
   * token live. Narrowing to, or switching among, other resources is not
   * supported: a token carries at most one.
   *
   * Requires a token store that round-trips {@linkcode Token.resource} on
   * refresh tokens; the grant refuses a successor whose store loses it.
   *
   * @default false
   * @see https://www.rfc-editor.org/rfc/rfc8707.html#section-2.2
   */
  resourceIndicators?: boolean;
}

/** The implementation behind {@linkcode RefreshTokenGrant}. */
class RefreshTokenGrantClass<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
  // oxlint-disable-next-line typescript/no-explicit-any
> implements Grant<App, RefreshTokenGrantServices<App>> {
  /** Whether tokens with a user are issued a refresh token. */
  readonly allowRefreshToken: boolean;
  /** Time source for expiry checks. */
  readonly clock: Clock;
  /** The OAuth2 grant type: `refresh_token`. */
  readonly grantType = "refresh_token";
  /** A refresh carries the original authentication, so an id_token may follow. */
  readonly issuesIdToken = true;
  /** The service methods this grant calls; see {@linkcode Grant.requiredServices}. */
  readonly requiredServices: GrantServiceRequirements;
  /** The parameters this grant reads once. */
  readonly singletonParameters: readonly string[] = ["refresh_token", "scope"];
  #onTokenReuse?: (event: TokenReuseEvent<App>) => void | Promise<void>;
  readonly #replayGraceSeconds: number;
  /**
   * Whether single-resource indicators are enabled. See
   * {@linkcode RefreshTokenGrantOptions.resourceIndicators}.
   */
  readonly resourceIndicators: boolean;

  /** Creates the grant from its {@linkcode RefreshTokenGrantOptions}. */
  constructor(options: RefreshTokenGrantOptions<App> = {}) {
    const settings = grantSettings({ ...options, allowRefreshToken: true });
    this.allowRefreshToken = settings.allowRefreshToken;
    this.requiredServices = grantServiceRequirements(this.allowRefreshToken, {
      tokenService: [
        "getRefreshToken",
        "getRevokedRefreshToken",
        "hasLiveRefreshToken",
        "isWithinReplayGrace",
        "revokeFamily",
        "rotate",
      ],
      tokenPolicy: ["refreshTokenFamilyExpiresAt"],
    });
    this.clock = settings.clock;
    this.#onTokenReuse = options.onTokenReuse;
    const graceSeconds = options.replayGraceSeconds ?? 0;
    if (!Number.isFinite(graceSeconds) || graceSeconds < 0) {
      throw new RangeError(
        `replayGraceSeconds must be a non-negative number of seconds, got ${graceSeconds}`,
      );
    }
    this.#replayGraceSeconds = graceSeconds;
    this.resourceIndicators = options.resourceIndicators ?? false;
  }

  /**
   * Authenticates the client presenting this grant's token request against
   * the grant's `clientService`, from the credentials the request presents.
   *
   * @throws {InvalidClientError} If authentication fails.
   */
  async authenticateClient(
    { request, body }: TokenRequest,
    services: RefreshTokenGrantServices<App>,
  ): Promise<AuthenticatedClient<App["client"]>> {
    return await authenticateRequestClient(
      request,
      body,
      services.clientService,
    );
  }

  /**
   * Handles a token request for the refresh token grant. Issues a new access
   * token and rotates the refresh token from a valid, unexpired refresh token.
   *
   * Rotation claims the exchanged token and saves its successor in one call
   * to {@linkcode RefreshTokenStore.rotate}.
   *
   * Rotation renews the refresh token's sliding lifetime, bounded by the
   * family's absolute cap from
   * `TokenPolicy.refreshTokenFamilyExpiresAt` when the
   * record carries a {@linkcode RefreshToken.familyCreatedAt} anchor: both the
   * access and refresh expiries are clamped to the family's ceiling, and once
   * the cap has passed the exchange fails, so the client must obtain a fresh
   * authorization.
   *
   * @throws {InvalidRequestError} If `refresh_token` is missing.
   * @throws {InvalidGrantError} If the refresh token is unknown, expired or
   * was issued to another client, its family has outlived the absolute cap, a
   * concurrent exchange already claimed it, or its successor was revoked
   * before it could be returned. Another client's presentation leaves the
   * token live.
   * @throws {InvalidScopeError} If the requested scope exceeds the original grant.
   * @throws {InvalidTargetError} Before spending the presented token: without
   * {@linkcode resourceIndicators}, when it is resource-bound; with it, when
   * the request names a resource other than the token's own binding.
   * @throws {ServerError} If the token store does not round-trip a successor's
   * resource.
   */
  async token(
    { body, prepareResponse }: TokenRequest,
    services: RefreshTokenGrantServices<App>,
    { client, method }: AuthenticatedClient<App["client"]>,
    binding?: TokenRequestBinding,
  ): Promise<RefreshToken<App>> {
    const { tokenService } = services;

    const refreshTokenStr = body.get("refresh_token");
    if (typeof refreshTokenStr !== "string") {
      throw new InvalidRequestError("refresh_token parameter required");
    }
    if (isSecretPlaceholder(refreshTokenStr)) {
      throw new InvalidGrantError("invalid refresh_token");
    }

    const currentToken = await tokenService.getRefreshToken(refreshTokenStr);
    if (!currentToken) {
      // Reuse detection: an unknown-but-previously-rotated token means the
      // old member of a rotation family was replayed (stolen or raced) —
      // revoke the entire family so neither party keeps a live session.
      const replayed =
        await tokenService.getRevokedRefreshToken(refreshTokenStr);
      if (replayed && typeof replayed.client.id !== "string") {
        throw new ServerError(
          "the token store returned a revoked refresh token whose client id is not a string",
        );
      }
      if (
        replayed?.familyId &&
        replayed.client.id === client.id &&
        !(await this.#withinReplayGrace(tokenService, replayed))
      ) {
        const familyRevoked = await tokenService.revokeFamily(
          replayed.familyId,
        );
        await this.#notifyTokenReuse({
          familyId: replayed.familyId,
          client: replayed.client,
          user: replayed.user,
          familyRevoked,
        });
      }
      throw new InvalidGrantError("invalid refresh_token");
    }
    if (
      currentToken.refreshTokenExpiresAt &&
      isPast(currentToken.refreshTokenExpiresAt, this.clock.now())
    ) {
      throw new InvalidGrantError("invalid refresh_token");
    }

    const { client: tokenClient, user } = currentToken;
    const scope = currentToken.refreshScope ?? currentToken.scope ?? undefined;
    if (client.id !== tokenClient.id) {
      throw new InvalidGrantError("refresh_token was issued to another client");
    }

    if (
      currentToken.confirmation &&
      method === "none" &&
      binding?.confirmation?.jkt !== currentToken.confirmation.jkt
    ) {
      throw new InvalidGrantError("refresh_token is bound to another DPoP key");
    }

    const resource = this.resourceIndicators
      ? (currentToken.resource ?? undefined)
      : undefined;
    if (this.resourceIndicators) {
      const requested = resourceIndicatorOf(body);
      if (requested !== undefined && requested !== resource) {
        throw new InvalidTargetError("invalid resource");
      }
    } else if (currentToken.resource !== undefined) {
      throw new InvalidTargetError("resource-bound refresh is not supported");
    }

    // RFC 6749 §6: a requested scope may only narrow, never exceed, the original grant.
    let nextScope = scope;
    const requestedScopeText = body.get("scope");
    if (typeof requestedScopeText === "string") {
      const requestedScope = parseScope(requestedScopeText);
      if (requestedScope) {
        if (!scope || !scope.isSupersetOf(requestedScope)) {
          throw new InvalidScopeError(
            "requested scope exceeds the scope of the original grant",
          );
        }
        nextScope = requestedScope;
      }
    }

    const accepted = await acceptScope(
      client,
      user,
      nextScope,
      services.tokenPolicy,
    );
    if (accepted && (!nextScope || !nextScope.isSupersetOf(accepted))) {
      throw new InvalidScopeError("policy exceeds the requested refresh scope");
    }
    const familyExpiresAt = currentToken.familyCreatedAt
      ? await services.tokenPolicy.refreshTokenFamilyExpiresAt(
          client,
          user,
          currentToken.familyCreatedAt,
          scope,
        )
      : undefined;
    if (familyExpiresAt && isPast(familyExpiresAt, this.clock.now())) {
      throw new InvalidGrantError("refresh_token family expired");
    }

    const nextToken = await generateForGrant(
      this,
      services,
      {
        client,
        user,
        scope: accepted,
        authenticationContext: currentToken.authenticationContext,
        familyExpiresAt,
        resource,
        extensions: bindingExtensions(binding),
      },
      scope,
    );

    const nextRefreshToken: RefreshToken<App> =
      "refreshToken" in nextToken
        ? (nextToken as RefreshToken<App>)
        : {
            ...nextToken,
            refreshToken: currentToken.refreshToken,
            refreshTokenExpiresAt: currentToken.refreshTokenExpiresAt,
          };
    if (scope && !accepted?.equals(scope))
      nextRefreshToken.refreshScope = scope;
    // A rotation stays in its ancestor's family so replaying any rotated-out
    // member revokes the whole chain.
    nextRefreshToken.familyId =
      currentToken.familyId ?? nextRefreshToken.familyId;
    nextRefreshToken.familyCreatedAt =
      currentToken.familyCreatedAt ?? nextRefreshToken.familyCreatedAt;
    if (familyExpiresAt) {
      capAtFamilyExpiry(nextRefreshToken, familyExpiresAt);
    }

    await prepareResponse?.(nextRefreshToken);
    const rotated = await tokenService.rotate(currentToken, nextRefreshToken);
    if (!rotated) {
      throw new InvalidGrantError("refresh_token was already consumed");
    }
    if (
      (rotated.scope ? !accepted?.equals(rotated.scope) : !!accepted) ||
      (rotated.refreshScope && !scope?.isSupersetOf(rotated.refreshScope))
    ) {
      if (nextRefreshToken.familyId)
        await tokenService.revokeFamily(nextRefreshToken.familyId);
      throw new ServerError("stored token changed the approved scope");
    }
    if (this.resourceIndicators) {
      await assertStoredResource(tokenService, rotated, resource);
    }
    return rotated;
  }

  async #withinReplayGrace(
    tokenService: RefreshTokenGrantServices<App>["tokenService"],
    replayed: RefreshToken<App>,
  ): Promise<boolean> {
    const { rotatedAt, familyId } = replayed;
    if (this.#replayGraceSeconds === 0 || !rotatedAt || !familyId) {
      return false;
    }
    const elapsedMs = this.clock.now() - rotatedAt.getTime();
    const withinWindow =
      this.#withinClockTolerance(elapsedMs) &&
      (await tokenService.isWithinReplayGrace(
        replayed,
        this.#replayGraceSeconds,
      ));
    if (!withinWindow) return false;
    return await tokenService.hasLiveRefreshToken(familyId);
  }

  #withinClockTolerance(elapsedMs: number): boolean {
    const toleranceMs = REPLAY_GRACE_CLOCK_TOLERANCE_SECONDS * 1000;
    return (
      elapsedMs >= -toleranceMs &&
      elapsedMs <= this.#replayGraceSeconds * 1000 + toleranceMs
    );
  }

  async #notifyTokenReuse(event: TokenReuseEvent<App>): Promise<void> {
    if (!this.#onTokenReuse) return;
    try {
      await this.#onTokenReuse(event);
    } catch (error) {
      console.error(
        "[@udibo/oauth2] onTokenReuse hook failed:",
        error instanceof Error ? error.message : error,
      );
    }
  }
}
/**
 * The constructor of {@linkcode RefreshTokenGrant}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface RefreshTokenGrantConstructor {
  /**
   * Builds a {@linkcode RefreshTokenGrant} whose client and user types come from the
   * authorization server slot it is put in.
   */
  new (
    options?: RefreshTokenGrantOptions<AnyOAuth2Types>,
  ): RefreshTokenGrant<AnyOAuth2Types>;
  /**
   * Builds a {@linkcode RefreshTokenGrant} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <
    // oxlint-disable-next-line typescript/no-explicit-any
    App extends OAuth2Types = any,
  >(
    options?: RefreshTokenGrantOptions<App>,
  ): RefreshTokenGrant<App>;
  /** The prototype every {@linkcode RefreshTokenGrant} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: RefreshTokenGrant<any>;
}

/**
 * The refresh token grant type.
 * https://datatracker.ietf.org/doc/html/rfc6749.html#section-6
 *
 * Allows clients to obtain a new access token using a refresh token
 * without requiring the user to re-authenticate.
 */
export const RefreshTokenGrant: RefreshTokenGrantConstructor =
  RefreshTokenGrantClass;
/** A {@linkcode RefreshTokenGrant} instance, typed for the application's `{ client; user }` types. */
export type RefreshTokenGrant<
  // oxlint-disable-next-line typescript/no-explicit-any
  App extends OAuth2Types = any,
> = RefreshTokenGrantClass<App>;
