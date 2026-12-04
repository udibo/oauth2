import type { ClientInterface } from "../../models/client.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { AuthenticationContext } from "../../models/authentication.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { DeviceAuthorization } from "../../models/device-authorization.ts";
import type {
  ActorClaim,
  RefreshToken,
  Token,
  TokenConfirmation,
} from "../../models/token.ts";
import type { AbstractScope, BasicScope } from "../../models/scope.ts";
import type { ClientServiceInterface } from "./client.ts";
import type { UserServiceInterface } from "./user.ts";

/**
 * Identifies which grant is asking
 * {@linkcode TokenServiceInterface.acceptedResource} for a decision, passed as
 * its fifth argument. One policy serves machine issuance
 * (`client_credentials`, where `user` is whatever
 * `ClientServiceInterface.getUser` resolves for the client and nobody
 * interacts) and user issuance at the authorization endpoint
 * (`authorization_code`, after a person signed in and consented), so a policy
 * that should treat them differently reads `grantType`.
 *
 * @example
 * ```ts
 * const context: ResourcePolicyContext = { grantType: "authorization_code" };
 * ```
 */
export interface ResourcePolicyContext {
  /**
   * The grant asking: `client_credentials` at the token endpoint, or
   * `authorization_code` at the authorization endpoint. A custom grant may
   * pass its own `grant_type`.
   */
  readonly grantType: string;
}

/**
 * Protocol claims beyond the RFC 9068 set that a grant passes to
 * {@linkcode TokenServiceInterface.generateAccessToken}. A signed-token
 * generator must emit each one present: `actor` as the `act` claim and
 * `confirmation` as the `cnf` claim.
 *
 * @example
 * ```ts
 * import type { AccessTokenExtensions } from "@udibo/oauth2/server/authorization";
 *
 * const extensions: AccessTokenExtensions = {
 *   actor: { sub: "agent-client", client_id: "agent-client" },
 * };
 * ```
 */
export interface AccessTokenExtensions {
  /** The RFC 8693 `act` claim of a token issued by token exchange. */
  readonly actor?: ActorClaim;
  /** The RFC 9449 key binding of a DPoP-bound token, emitted as `cnf`. */
  readonly confirmation?: TokenConfirmation;
}

/**
 * Minimal interface for reading/validating tokens.
 *
 * This is all a resource server needs to authenticate requests.
 * Implement this when your resource server validates tokens against
 * an external authorization server (e.g., via introspection) or
 * a shared token store.
 */
export interface TokenReaderInterface<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
> {
  /** Retrieves an existing token by access token string. */
  getToken(
    accessToken: string,
  ): Promise<Token<Client, User, Scope> | undefined>;
}

/**
 * Full service interface for token lifecycle management.
 *
 * Extends {@linkcode TokenReaderInterface} with methods for generating,
 * saving, and revoking tokens. Used by the authorization server and
 * its grant types.
 *
 * **A token need not have a user.** The client credentials grant (RFC 6749
 * §4.4) has no resource owner, so when `ClientServiceInterface.getUser`
 * resolves none it calls `acceptedScope`, `generateAccessToken`, and
 * `accessTokenExpiresAt` with `user: undefined` and saves a {@linkcode Token}
 * whose `user` is unset. An implementation that
 * dereferences `user` without checking will throw on those requests, and a
 * store with a non-nullable user column cannot persist the result — decide
 * scope and lifetime from the client alone when it is absent.
 * `generateRefreshToken` and `refreshTokenExpiresAt` always receive a user:
 * a token with no resource owner is never issued a refresh token.
 */
export interface TokenServiceInterface<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
> extends TokenReaderInterface<Client, User, Scope> {
  /** Lifetime of access tokens in seconds. */
  accessTokenLifetime: number;

  /** Lifetime of refresh tokens in seconds. */
  refreshTokenLifetime: number;

  /**
   * Validates and returns the accepted scope for a client and user. Return a
   * scope to grant it (it may narrow the requested scope, RFC 6749 §3.3),
   * `null`/`undefined` to accept the requested scope as-is, or `false` to
   * reject with `invalid_scope`. `user` is `undefined` for a client acting as
   * its own resource owner (client credentials).
   * @returns The accepted scope, null/undefined to accept as-is, or false to reject.
   */
  acceptedScope(
    client: Client,
    user: User | undefined,
    scope?: Scope | null,
  ): Promise<Scope | null | undefined | false>;

  /**
   * Decides whether one RFC 8707 resource may be bound to a token. Its
   * presence opts client-credentials issuance into one resource per token;
   * the authorization code grant consults it at the authorization endpoint
   * only when constructed with `resourceIndicators: true`. Called after
   * client authentication and scope acceptance (after consent at the
   * authorization endpoint, with the consented scope), even when no resource
   * was supplied. Only `true` accepts; other results refuse with
   * `invalid_target`. The URI is validated and passed unchanged; decide
   * resource availability, client authority and scope compatibility here.
   * `user` is the signed-in user at the authorization endpoint, and the
   * client's own user, if any, for client credentials.
   *
   * One policy serves both grants. The optional fifth argument names the
   * grant asking ({@linkcode ResourcePolicyContext}); check `client` as well
   * as `user`, or a machine client whose `getUser` resolves a person can be
   * bound to any resource that person may use, with no interaction. The
   * comparison of the bound value at later steps is exact, so accept only the
   * canonical spelling of each resource: a variant spelling accepted here is
   * stored as given and becomes the token's `aud`, which a resource server
   * expecting the canonical value rejects.
   *
   * Leave this method absent to preserve legacy extension-parameter behavior.
   * Enabling it requires persisting `Token.resource` and forwarding the sixth
   * `generateAccessToken` argument to signed-token generation. The device
   * authorization and password grants do not support resource indicators.
   */
  acceptedResource?(
    client: Client,
    user: User | undefined,
    resource: string | undefined,
    scope?: Scope | null,
    context?: ResourcePolicyContext,
  ): Promise<boolean>;

  /**
   * Generates an access token string. `user` is `undefined` for a client
   * acting as its own resource owner (client credentials) — a signed-token
   * generator names the client as the subject then, per RFC 9068 §2.2.
   * Forward `authenticationContext` to a signed-token generator so it uses
   * the credential's event, including the original event on refresh.
   * `expiresAt` is the expiry the grant will store for this token — already
   * clamped to the refresh family's cap when one applies. Forward it too, so
   * a signed token's `exp` never outlives what the server itself honors; the
   * grants always pass it, and a wrapper that drops it leaves offline
   * verifiers accepting the token past its stored expiry.
   * `resource`, when supplied, is the URI the token is bound to: accepted by
   * an opted-in client-credentials policy, or carried from a resource-bound
   * authorization code or refresh token. A signed token must restrict its
   * audience to this value; dropping it can issue a token for a different
   * API.
   * `extensions` carries claims a signed token must state, such as the
   * `actor` of a token issued by token exchange; forward it unchanged.
   */
  generateAccessToken(
    client: Client,
    user: User | undefined,
    scope?: Scope | null,
    authenticationContext?: AuthenticationContext,
    expiresAt?: Date,
    resource?: string,
    extensions?: AccessTokenExtensions,
  ): Promise<string>;

  /** Generates a refresh token string. */
  generateRefreshToken(
    client: Client,
    user: User,
    scope?: Scope | null,
  ): Promise<string | undefined>;

  /**
   * Gets the date that a new access token would expire at. `user` is
   * `undefined` for a client acting as its own resource owner (client
   * credentials).
   */
  accessTokenExpiresAt(
    client: Client,
    user: User | undefined,
    scope?: Scope | null,
  ): Promise<Date | undefined>;

  /** Gets the date that a new refresh token would expire at. */
  refreshTokenExpiresAt(
    client: Client,
    user: User,
    scope?: Scope | null,
  ): Promise<Date | undefined>;

  /**
   * Gets the absolute date a rotation family stops being refreshable, from the
   * family's anchor ({@linkcode RefreshToken.familyCreatedAt}).
   *
   * **This method is the whole cap.** The grants clamp a rotation's access and
   * refresh expiries to the date it returns and answer `invalid_grant` once
   * that date has passed; a refresh-token record without `familyCreatedAt` is
   * never capped. Return `undefined` — or leave the method off
   * entirely, which is the default — and the family is never capped, however
   * the service is otherwise configured. Implement it to cap per client (see
   * {@linkcode AbstractTokenService.refreshTokenMaxLifetime} for the
   * service-wide version, which is what the abstract implementation reads).
   *
   * `user` is the refreshed token's own — `undefined` when the store returns a
   * token that has none, so cap from the client alone in that case.
   */
  refreshTokenFamilyExpiresAt?(
    client: Client,
    user: User | undefined,
    familyCreatedAt: Date,
    scope?: Scope | null,
  ): Promise<Date | undefined>;

  /**
   * Retrieves an existing token by refresh token. The record's `accessToken`
   * is not read from this lookup and may be an empty string.
   */
  getRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<Client, User, Scope> | undefined>;

  /** Persists a refresh token and returns the saved record. */
  save(
    token: RefreshToken<Client, User, Scope>,
  ): Promise<RefreshToken<Client, User, Scope>>;
  /** Persists an access token and returns the saved record. */
  save(token: Token<Client, User, Scope>): Promise<Token<Client, User, Scope>>;
  /**
   * Persists either token kind and returns the saved record. Preserve
   * `authenticationContext` on save and every read, including refresh and
   * revoked records; never reconstruct it from a user's current session.
   * Preserve `resource` exactly too when resource policy is enabled, on
   * access, refresh and revoked records alike. The grants refuse a saved
   * result that loses its binding, and the authorization code and refresh
   * grants also read a bound token back through `getToken` and
   * `getRefreshToken` to check it.
   */
  save(
    token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  ): Promise<Token<Client, User, Scope> | RefreshToken<Client, User, Scope>>;

  /**
   * Revokes a token record. Resolves `true` only for the call that removed a
   * live token, and `false` for every other call, including concurrent calls
   * for the same token.
   *
   * **Implementations must compare and delete atomically**, whether or not
   * the service implements `rotate` or `revokeRotated`: without them the
   * refresh grant claims a refresh token through this boolean, so a revoke
   * that reads then deletes lets overlapping refreshes each save a live
   * successor. In SQL this is a `DELETE` whose affected-row count is the
   * answer. `runTokenServiceContractTests` races concurrent callers on one
   * refresh token to check it.
   */
  revoke(
    token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  ): Promise<boolean>;
  /**
   * Revokes a token by string, using `hint` (`access_token`/`refresh_token`,
   * RFC 7009 §2.1) to disambiguate which kind to look up first. Resolves
   * `true` only for the call that removed a live token, atomically, as the
   * record form does.
   */
  revoke(token: string, hint?: string | null): Promise<boolean>;
  /**
   * Revokes a token given as a record or string. Resolves `true` only for the
   * call that removed a live token: compare and delete atomically, so
   * concurrent calls for one token see exactly one `true`.
   */
  revoke(
    token:
      | Token<Client, User, Scope>
      | RefreshToken<Client, User, Scope>
      | string,
    hint?: string | null,
  ): Promise<boolean>;

  /**
   * Revokes a refresh token that has just been superseded by rotation.
   * Atomically claims the active token: resolves `true` once, and `false` for
   * concurrent or repeated claims. The grant saves a successor only after a
   * successful claim. `revoke` carries the same guarantee in every store.
   *
   * Rotation is bookkeeping inside a **continuing** grant: the person stays
   * signed in and the successor token takes over. Implement this when
   * {@linkcode revoke} carries end-of-grant side effects — ending the session
   * the token belongs to, cascading to sibling records — so a routine refresh
   * cannot terminate the very session it renews. When absent, the refresh
   * grant falls back to {@linkcode revoke}.
   *
   * Stamp the revoked record with {@linkcode RefreshToken.rotatedAt} here and
   * return it, with its `familyId`, from {@linkcode getRevokedRefreshToken}.
   * The refresh grant's `replayGraceSeconds` reads it, and the revocation
   * endpoint revokes the family of a token presented after rotation replaced
   * it, so a sign-out racing a refresh still ends the successor.
   */
  revokeRotated?(token: RefreshToken<Client, User, Scope>): Promise<boolean>;

  /**
   * Rotates a refresh token in one atomic step: claims `current` and persists
   * `next`, its successor in the same family, or does neither. Resolves the
   * saved successor, or `undefined` with nothing persisted when `current` was
   * already claimed or revoked, or its family has been revoked. Concurrent
   * calls for one `current` produce exactly one successor.
   *
   * When implemented, the refresh grant calls it instead of
   * {@linkcode revokeRotated} (or {@linkcode revoke}) followed by
   * {@linkcode save}. Without it, the grant claims and saves in two calls,
   * and a request that presents `current` between them finds it revoked with
   * no live successor: reuse detection revokes the family and fires
   * `onTokenReuse`, so a benign concurrent refresh signs the person out, and a
   * store whose `revokeFamily` does not keep the family revoked leaves the
   * successor live.
   *
   * Treat the claim as a rotation, never an end of grant: stamp the
   * rotated-out record with {@linkcode RefreshToken.rotatedAt} exactly as
   * {@linkcode revokeRotated} does, keep it findable through
   * {@linkcode getRevokedRefreshToken}, and revoke its access token as
   * `revokeRotated` would. Make it linearizable with
   * {@linkcode revokeFamily}, as that method requires.
   * `runTokenRotationContractTests` checks it under concurrent callers, with
   * the store's barrier wired between its claim and its insert.
   */
  rotate?(
    current: RefreshToken<Client, User, Scope>,
    next: RefreshToken<Client, User, Scope>,
  ): Promise<RefreshToken<Client, User, Scope> | undefined>;

  /**
   * Revokes all tokens issued with the given authorization code, called by the
   * authorization code grant when a code is presented after it was claimed.
   * Returns true if any tokens were revoked, which the grant reports as a code
   * replay (RFC 6819 §4.4.1.1).
   *
   * After the client check below passes, revoke every live member of the
   * rotation families of those tokens too, as {@linkcode revokeFamily} does,
   * keeping them revoked against a rotation in flight. A refresh token rotated
   * from the code's token carries no `code`, so revoking only the tokens saved
   * with the code leaves the stolen code's session refreshing once it has
   * rotated.
   *
   * `client` is the client that presented the code. Revoke only when it is the
   * client the code's tokens were issued to; for any other client revoke
   * nothing and resolve `false`. A different confidential client could never
   * have redeemed the code, since that needs the code's own client's
   * credentials, so its replay says nothing about theft. A store that ignores
   * `client` revokes on any client's replay, which lets a client that sees a
   * leaked, spent code end the session it started.
   *
   * `codeVerifierHash`, the SHA-256 hex digest of the `code_verifier` the
   * replay presented, is passed for a client that did not authenticate with a
   * secret. When it is given, also revoke only when it equals the
   * {@linkcode Token.codeVerifierHash} persisted with the code's tokens;
   * tokens saved without one never match. Omitted, the client check alone
   * applies. A store that ignores it lets anyone holding a public client's
   * spent code end the session it started.
   *
   * With {@linkcode exchangeCode}, make the two linearizable: a call that
   * begins once `exchangeCode` has claimed the code must find and revoke the
   * token it saved. Committing the claim and the insert together, as one
   * database transaction does, meets this.
   *
   * @see https://datatracker.ietf.org/doc/html/rfc6819#section-4.4.1.1
   */
  revokeCode(
    code: string,
    client?: Client,
    codeVerifierHash?: string,
  ): Promise<boolean>;

  /**
   * Exchanges an authorization code in one atomic step: claims
   * `authorizationCode` as `AuthorizationCodeServiceInterface.revoke`
   * would, and persists `token`, the token issued from it, or does neither.
   * Resolves the saved token, or `undefined` with nothing persisted when the
   * code was already claimed or never stored. Concurrent calls for one code
   * persist exactly one token. `token.code` is already set to the code.
   *
   * When implemented, the authorization code grant calls it instead of
   * claiming the code through the authorization code service and saving the
   * token with {@linkcode save}. Without it, the grant claims and saves in two
   * calls, and a replay that arrives between them finds the code claimed but
   * no token to revoke: the replay is refused, and the token the first
   * exchange saves next stays live. With it, a replay finds the token
   * {@linkcode revokeCode} can revoke.
   *
   * After a successful call the code service's `get` must resolve `undefined`
   * for the code, as after `revoke`. A failed insert must leave the code
   * claimable. Store the token so `revokeCode` finds it by the code, with its
   * {@linkcode Token.codeVerifierHash}, and make the two linearizable, as
   * `revokeCode` requires.
   * `runCodeExchangeContractTests` checks it under concurrent callers, with
   * the store's barrier wired between its claim and its insert.
   */
  exchangeCode?(
    authorizationCode: AuthorizationCode<Client, User, Scope>,
    token: Token<Client, User, Scope>,
  ): Promise<Token<Client, User, Scope> | undefined>;

  /**
   * Redeems an approved device authorization in one atomic step: claims
   * `authorization` as `DeviceAuthorizationServiceInterface.revoke` would,
   * removing it by both of its codes, and persists `token`, the token issued
   * from it, or does neither. Resolves the saved token, or `undefined` with
   * nothing persisted when the authorization was already claimed or never
   * stored. Concurrent calls for one device code persist exactly one token.
   *
   * When implemented, the device authorization grant calls it instead of
   * claiming with `revoke` and saving with {@linkcode save}. Without it, the
   * grant claims and then saves in two calls, so a save that fails after the
   * claim spends the user's approval and the device must start over. A failed
   * insert must leave the authorization claimable; committing the delete and
   * the insert in one database transaction meets this.
   */
  exchangeDeviceCode?(
    authorization: DeviceAuthorization<Client, User, Scope>,
    token: Token<Client, User, Scope>,
  ): Promise<Token<Client, User, Scope> | undefined>;

  /**
   * Looks up a refresh token that has already been revoked/rotated out. The
   * refresh grant's reuse detection reads it, and so does the revocation
   * endpoint, to revoke the family of a token rotation replaced. Implement
   * this (with {@linkcode revokeFamily}) by keeping revoked refresh-token
   * records findable instead of deleting them; when absent, reuse detection
   * is silently disabled and `/revoke` cannot reach a successor.
   *
   * Return the tombstone unconditionally. Apply any replay grace through
   * `RefreshTokenGrantOptions.replayGraceSeconds`, judged on the store's clock
   * by {@linkcode isWithinReplayGrace} when it needs one, never by hiding
   * recent tombstones here: a hidden tombstone also hides the family from a
   * sign-out racing the refresh, which then leaves the successor live.
   */
  getRevokedRefreshToken?(
    refreshToken: string,
  ): Promise<RefreshToken<Client, User, Scope> | undefined>;

  /**
   * Revokes every token belonging to a rotation family — called by the
   * refresh grant when a rotated-out member is replayed, so a stolen token
   * can't keep a session alive, and by the revocation endpoint when it is
   * given a token whose tombstone carries {@linkcode RefreshToken.rotatedAt}.
   * Returns true if anything was revoked.
   *
   * `/revoke` ends the family without firing `onTokenReuse`; it reports the
   * revocation to `AuthorizationServerOptions.onRotatedOutRevocation` instead.
   *
   * Without {@linkcode rotate}, keep the family revoked: a successor that a
   * concurrent rotation saves after this call must be stored already revoked,
   * as `MemoryTokenService` does. A store that implements `rotate` meets this
   * through the linearizability below, since the refresh grant then never
   * saves a rotation's successor separately.
   *
   * With {@linkcode rotate}, make the two linearizable: once this resolves,
   * the family has no live member and no later `rotate` of a member
   * succeeds, and a `rotate` that committed before this began has its
   * successor revoked. A store whose `rotate` can be paused between its claim
   * and its insert meets this by taking one per-family lock in both methods.
   */
  revokeFamily?(familyId: string): Promise<boolean>;

  /**
   * Revokes every token issued to the user: access tokens, refresh tokens and
   * their rotation families. Call it when the account's password is reset,
   * its credentials change or it is compromised, after ending the sessions
   * that could obtain new tokens. Resolves `true` when at least one live
   * token was removed.
   *
   * Keep the user's families revoked as {@linkcode revokeFamily} does: a
   * successor that a rotation which claimed before this call saves
   * afterwards must be stored already revoked. With {@linkcode rotate}, make
   * the two linearizable as `revokeFamily` and `rotate` are: take the lock of
   * each of the user's families, including one whose member a rotation has
   * claimed and not yet replaced, so a rotation in flight either commits
   * before the sweep and has its successor revoked, or fails. A refresh token
   * saved without a `familyId` has no family to keep revoked. Authorization
   * codes and device approvals not yet exchanged are not tokens; end them in
   * their own stores. `runTokenRotationContractTests` checks the race with
   * `rotate`.
   */
  revokeByUser?(userId: string): Promise<boolean>;

  /**
   * Whether the rotation family still has a live, unexpired refresh token.
   * Read by the refresh grant's `replayGraceSeconds`: without it, the grace
   * never applies and every replay is treated as reuse.
   */
  hasLiveRefreshToken?(familyId: string): Promise<boolean>;

  /**
   * Whether `tombstone`, a record {@linkcode getRevokedRefreshToken} just
   * returned, was rotated out no more than `graceSeconds` ago, measured on the
   * clock that stamped its rotation. Implement it when that clock is the
   * store's own, such as a database's, so instances whose clocks drift
   * apart agree on the refresh grant's `replayGraceSeconds` window. Without
   * it, the grant compares {@linkcode RefreshToken.rotatedAt} with its own
   * clock.
   *
   * The grant calls it only when `replayGraceSeconds` is above zero and the
   * tombstone carries `rotatedAt` and a `familyId`; `graceSeconds` may be
   * fractional. The window still needs {@linkcode hasLiveRefreshToken}.
   * The grant treats the replay as outside the window, whatever this
   * resolves, once `rotatedAt` is more than five minutes ahead of the
   * grant's clock or more than `graceSeconds` plus five minutes behind it.
   * Implementing this never licenses hiding a tombstone from
   * `getRevokedRefreshToken`.
   */
  isWithinReplayGrace?(
    tombstone: RefreshToken<Client, User, Scope>,
    graceSeconds: number,
  ): Promise<boolean>;
}

/** Options for configuring an abstract token service. */
export interface AbstractTokenServiceOptions<
  Client extends ClientInterface,
  User,
> {
  /** Lifetime of access tokens in seconds. Defaults to 3600 (1 hour). */
  accessTokenLifetime?: number;
  /** Lifetime of refresh tokens in seconds. Defaults to 1209600 (14 days). */
  refreshTokenLifetime?: number;
  /**
   * Absolute lifetime of a refresh-token family in seconds, read by this
   * class's {@linkcode AbstractTokenService.refreshTokenFamilyExpiresAt}. Omit
   * to leave families uncapped, so rotation extends a family indefinitely.
   * Must be at least `refreshTokenLifetime`.
   */
  refreshTokenMaxLifetime?: number;
  /** Client service for hydrating tokens. */
  clientService?: ClientServiceInterface<Client, User>;
  /** User service for hydrating tokens. */
  userService?: UserServiceInterface<User>;
  /** Time source for token expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * Abstract token service with sensible defaults for token generation.
 *
 * Provides default implementations for:
 * - `acceptedScope` — accepts scope as-is
 * - `generateAccessToken` / `generateRefreshToken` — crypto.randomUUID()
 * - `accessTokenExpiresAt` / `refreshTokenExpiresAt` — based on lifetime settings
 *
 * Subclasses must implement the storage methods:
 * `getToken`, `getRefreshToken`, `save`, `revoke`, `revokeCode`
 */
export abstract class AbstractTokenService<
  Client extends ClientInterface,
  User,
  Scope extends AbstractScope = BasicScope,
> implements TokenServiceInterface<Client, User, Scope> {
  /** Lifetime of access tokens in seconds. */
  accessTokenLifetime: number;
  /** Lifetime of refresh tokens in seconds. */
  refreshTokenLifetime: number;
  /**
   * Absolute lifetime of a refresh-token family in seconds, or `undefined` for
   * an uncapped family. Enforced only through this class's
   * {@linkcode refreshTokenFamilyExpiresAt}: an override that ignores it
   * ignores the cap.
   */
  refreshTokenMaxLifetime?: number;
  /** Client service used by subclasses to hydrate tokens. */
  protected clientService?: ClientServiceInterface<Client, User>;
  /** User service used by subclasses to hydrate tokens. */
  protected userService?: UserServiceInterface<User>;
  /** Time source for token expiry. */
  protected clock: Clock;

  /**
   * Lifetimes default to 3600 seconds (access) and 1209600 seconds / 14 days
   * (refresh) when not supplied. `refreshTokenMaxLifetime` has no default —
   * refresh-token families are uncapped unless one is configured.
   *
   * @throws {TypeError} If `refreshTokenLifetime` exceeds
   * `refreshTokenMaxLifetime`, which would truncate every issued refresh token.
   */
  constructor(options?: AbstractTokenServiceOptions<Client, User>) {
    this.accessTokenLifetime = options?.accessTokenLifetime ?? 3600;
    this.refreshTokenLifetime = options?.refreshTokenLifetime ?? 1209600;
    this.refreshTokenMaxLifetime = options?.refreshTokenMaxLifetime;
    if (
      this.refreshTokenMaxLifetime !== undefined &&
      this.refreshTokenLifetime > this.refreshTokenMaxLifetime
    ) {
      throw new TypeError(
        "refreshTokenLifetime must not exceed refreshTokenMaxLifetime",
      );
    }
    this.clientService = options?.clientService;
    this.userService = options?.userService;
    this.clock = options?.clock ?? systemClock;
  }

  /**
   * Accepts the requested scope unchanged. Override to narrow or reject scope
   * (return `false` to reject with `invalid_scope`).
   */
  acceptedScope(
    _client: Client,
    _user: User | undefined,
    scope?: Scope | null,
  ): Promise<Scope | null | undefined | false> {
    return Promise.resolve(scope);
  }

  /** Generates an opaque access token string. Override to issue a different format. */
  generateAccessToken(
    _client: Client,
    _user: User | undefined,
    _scope?: Scope | null,
    _authenticationContext?: AuthenticationContext,
    _expiresAt?: Date,
    _resource?: string,
  ): Promise<string> {
    return Promise.resolve(crypto.randomUUID());
  }

  /** Generates an opaque refresh token string. Override to issue a different format. */
  generateRefreshToken(
    _client: Client,
    _user: User,
    _scope?: Scope | null,
  ): Promise<string | undefined> {
    return Promise.resolve(crypto.randomUUID());
  }

  /** Computes the access token expiry as now plus {@linkcode accessTokenLifetime}. */
  accessTokenExpiresAt(
    _client: Client,
    _user: User | undefined,
    _scope?: Scope | null,
  ): Promise<Date | undefined> {
    return Promise.resolve(
      new Date(this.clock.now() + this.accessTokenLifetime * 1000),
    );
  }

  /** Computes the refresh token expiry as now plus {@linkcode refreshTokenLifetime}. */
  refreshTokenExpiresAt(
    _client: Client,
    _user: User,
    _scope?: Scope | null,
  ): Promise<Date | undefined> {
    return Promise.resolve(
      new Date(this.clock.now() + this.refreshTokenLifetime * 1000),
    );
  }

  /**
   * Computes the family's absolute expiry as its anchor plus
   * {@linkcode refreshTokenMaxLifetime}, or `undefined` when no cap is
   * configured. Override to cap per client instead of service-wide.
   */
  refreshTokenFamilyExpiresAt(
    _client: Client,
    _user: User | undefined,
    familyCreatedAt: Date,
    _scope?: Scope | null,
  ): Promise<Date | undefined> {
    return Promise.resolve(
      this.refreshTokenMaxLifetime == null
        ? undefined
        : new Date(
            familyCreatedAt.getTime() + this.refreshTokenMaxLifetime * 1000,
          ),
    );
  }

  /** Retrieves a persisted token by its access token string. */
  abstract getToken(
    accessToken: string,
  ): Promise<Token<Client, User, Scope> | undefined>;

  /** Retrieves a persisted token by its refresh token string. */
  abstract getRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<Client, User, Scope> | undefined>;

  /** Persists a refresh token and returns the saved record. */
  abstract save(
    token: RefreshToken<Client, User, Scope>,
  ): Promise<RefreshToken<Client, User, Scope>>;
  /** Persists an access token and returns the saved record. */
  abstract save(
    token: Token<Client, User, Scope>,
  ): Promise<Token<Client, User, Scope>>;
  /** Persists either token kind and returns the saved record. */
  abstract save(
    token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  ): Promise<Token<Client, User, Scope> | RefreshToken<Client, User, Scope>>;

  /** Revokes a token record. Resolves true if a token was revoked. */
  abstract revoke(
    token: Token<Client, User, Scope> | RefreshToken<Client, User, Scope>,
  ): Promise<boolean>;
  /**
   * Revokes a token by string, using `hint` (`access_token`/`refresh_token`,
   * RFC 7009 §2.1) to disambiguate which kind to look up first.
   */
  abstract revoke(token: string, hint?: string | null): Promise<boolean>;
  /** Revokes a token given as a record or string. Resolves true if revoked. */
  abstract revoke(
    token:
      | Token<Client, User, Scope>
      | RefreshToken<Client, User, Scope>
      | string,
    hint?: string | null,
  ): Promise<boolean>;

  /**
   * Revokes every token issued from the given authorization code, returning
   * true if any were revoked (signaling code replay per RFC 6819 §4.4.1.1).
   * Revoke nothing when `client` is not the client the tokens were issued to,
   * or when `codeVerifierHash` is given and is not the one they were saved
   * with ({@linkcode TokenServiceInterface.revokeCode} explains why).
   */
  abstract revokeCode(
    code: string,
    client?: Client,
    codeVerifierHash?: string,
  ): Promise<boolean>;
}
