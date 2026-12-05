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
import type { ScopeInterface, BasicScope } from "../../models/scope.ts";
import type { OAuth2Error } from "../../errors.ts";

/**
 * Identifies which grant is asking
 * {@linkcode ResourcePolicy.acceptedResource} for a decision, passed as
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
 * {@linkcode TokenGenerator.generateAccessToken}. A signed-token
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
  Scope extends ScopeInterface = BasicScope,
> {
  /** Retrieves an existing token by access token string. */
  getToken(
    accessToken: string,
  ): Promise<Token<Client, User, Scope> | undefined>;
}

/** Which kind of token a raw value names, as RFC 7009 §2.1 hints it. */
export type TokenTypeHint = "access_token" | "refresh_token";

/**
 * What {@linkcode TokenPolicy.acceptedScope} decides: grant the
 * requested scope, grant a different one in its place (such as a default when
 * none was requested), or refuse with
 * `invalid_scope`.
 */
export type ScopeDecision<Scope extends ScopeInterface = BasicScope> =
  | { kind: "accept" }
  | { kind: "grant"; scope: Scope }
  | { kind: "reject" };

/**
 * What a grant asks a {@linkcode TokenGenerator} to mint as an access token.
 *
 * `user` is absent for a client acting as its own resource owner (client
 * credentials); a signed-token generator names the client as the subject
 * then, per RFC 9068 §2.2. `authenticationContext` is the credential's event,
 * including the original event on refresh. `expiresAt` is the expiry the
 * grant will store, already clamped to the refresh family's cap, so a signed
 * token's `exp` never outlives what the server honors. `resource` is the
 * RFC 8707 target the token is bound to; a signed token must restrict its
 * audience to it. `extensions` carries further claims a signed token must
 * state, such as `act` and `cnf`.
 *
 * @example
 * ```ts
 * import type { AccessTokenRequest } from "@udibo/oauth2/server/authorization";
 * import type { ClientInterface } from "@udibo/oauth2/server";
 *
 * const request: AccessTokenRequest<ClientInterface, { id: string }> = {
 *   client: { id: "client-1" },
 *   user: { id: "user-1" },
 *   expiresAt: new Date("2026-01-01T01:00:00Z"),
 * };
 * ```
 */
export interface AccessTokenRequest<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> {
  /** The client the token is issued to. */
  readonly client: Client;
  /** The resource owner, absent for client credentials. */
  readonly user?: User;
  /** The granted scope. */
  readonly scope?: Scope;
  /** The authentication event the token carries. */
  readonly authenticationContext?: AuthenticationContext;
  /** The expiry the grant stores for this token. */
  readonly expiresAt?: Date;
  /** The RFC 8707 resource the token is bound to. */
  readonly resource?: string;
  /** Further claims the token states, such as `act` and `cnf`. */
  readonly extensions?: AccessTokenExtensions;
}

/**
 * What a grant asks a {@linkcode TokenGenerator} to mint as a refresh token.
 * A token with no resource owner is never issued one, so `user` is required.
 *
 * @example
 * ```ts
 * import type { RefreshTokenRequest } from "@udibo/oauth2/server/authorization";
 * import type { ClientInterface } from "@udibo/oauth2/server";
 *
 * const request: RefreshTokenRequest<ClientInterface, { id: string }> = {
 *   client: { id: "client-1" },
 *   user: { id: "user-1" },
 * };
 * ```
 */
export interface RefreshTokenRequest<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> {
  /** The client the token is issued to. */
  readonly client: Client;
  /** The resource owner. */
  readonly user: User;
  /** The granted scope. */
  readonly scope?: Scope;
}

/**
 * Mints token strings. The grants resolve one per request with their other
 * services, as `tokenGenerator`. Use {@linkcode opaqueTokenGenerator} for
 * random opaque tokens, or `jwtTokenGenerator` for RFC 9068 access tokens.
 * Whether a refresh token is issued at all is the grant's
 * `allowRefreshToken` setting, not the generator's.
 */
export interface TokenGenerator<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> {
  /** Mints an access token string for `request`. */
  generateAccessToken(
    request: AccessTokenRequest<Client, User, Scope>,
  ): Promise<string>;
  /** Mints a refresh token string for `request`. */
  generateRefreshToken(
    request: RefreshTokenRequest<Client, User, Scope>,
  ): Promise<string>;
}

/**
 * Decides what a grant may issue: the scope and the expiries. The grants
 * resolve one per request with their other services, as `tokenPolicy`. Use
 * {@linkcode defaultTokenPolicy} for fixed lifetimes that accept the
 * requested scope.
 *
 * `user` is `undefined` for a client acting as its own resource owner (client
 * credentials); decide from the client alone then.
 */
export interface TokenPolicy<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> {
  /**
   * Decides the scope to grant a client and user: `{ kind: "accept" }` grants
   * the requested scope as-is, `{ kind: "grant", scope }` grants `scope` in
   * its place (RFC 6749 §3.3), and `{ kind: "reject" }` answers
   * `invalid_scope`.
   */
  acceptedScope(
    client: Client,
    user: User | undefined,
    scope?: Scope,
  ): Promise<ScopeDecision<Scope>>;

  /** The expiry of a new access token, or `undefined` for none. */
  accessTokenExpiresAt(
    client: Client,
    user: User | undefined,
    scope?: Scope,
  ): Promise<Date | undefined>;

  /** The expiry of a new refresh token, or `undefined` for none. */
  refreshTokenExpiresAt(
    client: Client,
    user: User,
    scope?: Scope,
  ): Promise<Date | undefined>;

  /**
   * The absolute date a rotation family stops being refreshable, from the
   * family's anchor ({@linkcode RefreshToken.familyCreatedAt}).
   *
   * **This method is the whole cap.** The grants clamp a rotation's access and
   * refresh expiries to the date it returns and answer `invalid_grant` once
   * that date has passed; a refresh-token record without `familyCreatedAt` is
   * never capped. Return `undefined` and the family is never capped.
   *
   * `user` is the refreshed token's own: `undefined` when the store returns a
   * token that has none, so cap from the client alone in that case.
   */
  refreshTokenFamilyExpiresAt(
    client: Client,
    user: User | undefined,
    familyCreatedAt: Date,
    scope?: Scope,
  ): Promise<Date | undefined>;
}

/**
 * Decides whether one RFC 8707 resource may be bound to a token. Passed as
 * the `resourceIndicators` option of the authorization code, client
 * credentials and token exchange grants, which enables resource indicators on
 * them.
 */
export interface ResourcePolicy<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> {
  /**
   * Resolves `true` to bind `resource` (or no resource, when `undefined`) to
   * the token; any other result refuses with `invalid_target`. Called after
   * client authentication and scope acceptance (after consent at the
   * authorization endpoint, with the consented scope), even when no resource
   * was supplied. The URI is validated and passed unchanged; decide resource
   * availability, client authority and scope compatibility here. `user` is
   * the signed-in user at the authorization endpoint, and the client's own
   * user, if any, for client credentials.
   *
   * One policy serves every grant, and `context` names the one asking.
   * Check `client` as well as `user`, or a machine client whose `getUser`
   * resolves a person can be bound to any resource that person may use, with
   * no interaction. The bound value is compared exactly at later steps, so
   * accept only the canonical spelling of each resource: a variant accepted
   * here is stored as given and becomes the token's `aud`, which a resource
   * server expecting the canonical value rejects.
   *
   * Enabling resource indicators requires a token store that persists
   * `Token.resource`. The device authorization and password grants do not
   * support resource indicators.
   */
  acceptedResource(
    client: Client,
    user: User | undefined,
    resource: string | undefined,
    scope: Scope | undefined,
    context: ResourcePolicyContext,
  ): Promise<boolean>;
}

/**
 * Token storage: the store the grants save tokens to, and the reader the
 * resource server validates them with. It holds no lifetimes and mints no
 * strings; {@linkcode TokenPolicy} and {@linkcode TokenGenerator} do that.
 * The grants resolve it per request as `tokenService`.
 *
 * **A token need not have a user.** The client credentials grant (RFC 6749
 * §4.4) has no resource owner, so when `ClientServiceInterface.getUser`
 * resolves none it saves a {@linkcode Token} whose `user` is unset. A store
 * with a non-nullable user column cannot persist the result.
 */
export interface TokenStore<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> extends TokenReaderInterface<Client, User, Scope> {
  /**
   * Retrieves an existing token by refresh token. The record's `accessToken`
   * is not read from this lookup and may be an empty string.
   */
  getRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<Client, User, Scope> | undefined>;

  /**
   * Persists an access token that has no refresh token and returns the saved
   * record. Preserve `authenticationContext` on save and every read,
   * including refresh and revoked records; never reconstruct it from a
   * user's current session. Preserve `resource` exactly too when resource
   * policy is enabled, on access, refresh and revoked records alike. The
   * grants refuse a saved result that loses its binding, and the
   * authorization code and refresh grants also read a bound token back
   * through `getToken` and `getRefreshToken` to check it.
   */
  save(
    token: Token<Client, User, Scope> & { refreshToken?: undefined },
  ): Promise<Token<Client, User, Scope>>;

  /**
   * Persists an access token with its refresh token and returns the saved
   * record, under the same preservation rules as {@linkcode save}.
   */
  saveRefreshToken(
    token: RefreshToken<Client, User, Scope>,
  ): Promise<RefreshToken<Client, User, Scope>>;

  /**
   * Revokes a token by its raw value, as the revocation endpoint receives it.
   * `tokenType` names which kind the value is; revoking either value of a
   * token removes the whole token. Resolves `true` only for the call that
   * removed a live token, and `false` for every other call, including
   * concurrent calls for the same token.
   *
   * **Implementations must compare and delete atomically**: the revocation
   * endpoint and the grants build single-use checks on this boolean, so a
   * revoke that reads then deletes answers true to every overlapping caller.
   * In SQL this is a `DELETE` whose affected-row count is the
   * answer. `runTokenStoreContractTests` races concurrent callers on one
   * refresh token to check it.
   */
  revoke(value: string, tokenType: TokenTypeHint): Promise<boolean>;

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
  getRevokedRefreshToken(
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
   * Make it linearizable with {@linkcode RefreshTokenStore.rotate}: once this resolves,
   * the family has no live member and no later `rotate` of a member
   * succeeds, and a `rotate` that committed before this began has its
   * successor revoked. A store whose `rotate` can be paused between its claim
   * and its insert meets this by taking one per-family lock in both methods.
   */
  revokeFamily(familyId: string): Promise<boolean>;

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
  revokeByUser(userId: string): Promise<boolean>;
}

/**
 * What {@linkcode AuthorizationCodeTokenStore.exchangeCode} and
 * {@linkcode DeviceCodeTokenStore.exchangeDeviceCode} resolve. A store
 * failure, which must leave the code claimable, is thrown instead.
 *
 * - `exchanged`: the store claimed the code and saved `token`.
 * - `claimed`: the code was already claimed, or never stored; nothing was
 *   saved. The grant answers `invalid_grant`, and the authorization code
 *   grant checks the presentation for replay.
 * - `refused`: the store will not issue a token for this code, for example
 *   because the token conflicts with what the code allows; nothing was
 *   saved. The grant consumes the code and answers with `error`, which must
 *   have a status below 500: one of 500 or more is read as a failure.
 *
 * `spec/exchange.yaml` states what the grant does for each outcome.
 */
export type CodeExchange<T> =
  | { readonly kind: "exchanged"; readonly token: T }
  | { readonly kind: "claimed" }
  | { readonly kind: "refused"; readonly error: OAuth2Error };

/**
 * The token store the authorization code grant needs: a
 * {@linkcode TokenStore} that also exchanges a code for its token
 * atomically and revokes a replayed code's tokens.
 */
export interface AuthorizationCodeTokenStore<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> extends TokenStore<Client, User, Scope> {
  /**
   * Exchanges the presented authorization `code` in one atomic step: claims
   * it as `AuthorizationCodeServiceInterface.revoke` would, and persists
   * `token`, the token issued from it, or does neither. Key the claim and the
   * saved token on `code`, never on `authorizationCode.code`;
   * `authorizationCode` is the record the grant read for it, passed so the
   * store can check the token against it. Concurrent calls for one code
   * persist exactly one token. `token.code` is already set to `code`.
   *
   * Resolves a {@linkcode CodeExchange}: `exchanged` with the saved token,
   * `claimed` with nothing persisted when the code was already claimed or
   * never stored, or `refused` with nothing persisted when the store will
   * not issue this token. Throw only when the store fails, and leave the
   * code claimable then. A thrown {@linkcode OAuth2Error} with a status
   * below 500 is read as `refused`, so a store that throws one to refuse
   * still has the code consumed; a `refused` error with a status of 500 or
   * more is read as a failure.
   *
   * The authorization code grant calls it for every exchange, so a replay
   * never arrives between a claim and a save: it finds the token
   * {@linkcode revokeCode} can revoke.
   *
   * After an `exchanged` result the code service's `get` must resolve
   * `undefined` for the code, as after `revoke`. Store the token so
   * `revokeCode` finds it by the code, with its
   * {@linkcode Token.codeVerifierHash}, and make the two linearizable, as
   * `revokeCode` requires.
   * `runCodeExchangeContractTests` checks it under concurrent callers, with
   * the store's barrier wired between its claim and its insert.
   */
  exchangeCode(
    code: string,
    authorizationCode: AuthorizationCode<Client, User, Scope>,
    token: Token<Client, User, Scope>,
  ): Promise<CodeExchange<Token<Client, User, Scope>>>;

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
}

/**
 * The token store the device authorization grant needs: a
 * {@linkcode TokenStore} that also redeems an approved device
 * authorization for its token atomically.
 */
export interface DeviceCodeTokenStore<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> extends TokenStore<Client, User, Scope> {
  /**
   * Redeems the approved device authorization for the presented
   * `deviceCode` in one atomic step: claims it as
   * `DeviceAuthorizationServiceInterface.revoke` would, removing it by both
   * of its codes, and persists `token`, the token issued from it, or does
   * neither. Key the claim on `deviceCode`, never on
   * `authorization.deviceCode`. Concurrent calls for one device code persist
   * exactly one token.
   *
   * Resolves a {@linkcode CodeExchange}: `exchanged` with the saved token,
   * `claimed` with nothing persisted when the authorization was already
   * claimed or never stored, or `refused` with nothing persisted when the
   * store will not issue this token. Throw only when the store fails, and
   * leave the authorization claimable then, so the device's next poll can
   * still redeem it; committing the delete and the insert in one database
   * transaction meets this. A thrown {@linkcode OAuth2Error} with a status
   * below 500 is read as `refused`; a `refused` error with a status of 500 or
   * more is read as a failure.
   */
  exchangeDeviceCode(
    deviceCode: string,
    authorization: DeviceAuthorization<Client, User, Scope>,
    token: Token<Client, User, Scope>,
  ): Promise<CodeExchange<Token<Client, User, Scope>>>;
}

/**
 * The token store the refresh token grant needs: a
 * {@linkcode TokenStore} that also rotates refresh tokens
 * atomically and answers the replay-grace questions.
 */
export interface RefreshTokenStore<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
> extends TokenStore<Client, User, Scope> {
  /**
   * Rotates a refresh token in one atomic step: claims `current` and persists
   * `next`, its successor in the same family, or does neither. Resolves the
   * saved successor, or `undefined` with nothing persisted when `current` was
   * already claimed or revoked, or its family has been revoked. Concurrent
   * calls for one `current` produce exactly one successor.
   *
   * The refresh grant calls it for every refresh, so claiming and saving
   * never happen in two calls a concurrent request could fall between.
   *
   * Treat the claim as a rotation, never an end of grant: stamp the
   * rotated-out record with {@linkcode RefreshToken.rotatedAt}, keep it
   * findable through {@linkcode getRevokedRefreshToken}, and revoke its access
   * token. Make it linearizable with
   * {@linkcode revokeFamily}, as that method requires.
   * `runTokenRotationContractTests` checks it under concurrent callers, with
   * the store's barrier wired between its claim and its insert.
   */
  rotate(
    current: RefreshToken<Client, User, Scope>,
    next: RefreshToken<Client, User, Scope>,
  ): Promise<RefreshToken<Client, User, Scope> | undefined>;

  /**
   * Whether the rotation family still has a live, unexpired refresh token.
   * Read by the refresh grant's `replayGraceSeconds`: while it answers
   * `false`, the grace never applies and every replay is treated as reuse.
   */
  hasLiveRefreshToken(familyId: string): Promise<boolean>;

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
  isWithinReplayGrace(
    tombstone: RefreshToken<Client, User, Scope>,
    graceSeconds: number,
  ): Promise<boolean>;
}

/** Options for {@linkcode defaultTokenPolicy}. */
export interface DefaultTokenPolicyOptions {
  /** Lifetime of access tokens in seconds. Defaults to 3600 (1 hour). */
  accessTokenLifetime?: number;
  /** Lifetime of refresh tokens in seconds. Defaults to 1209600 (14 days). */
  refreshTokenLifetime?: number;
  /**
   * Absolute lifetime of a refresh-token family in seconds. Omit to leave
   * families uncapped, so rotation extends a family indefinitely. Must be at
   * least `refreshTokenLifetime`.
   */
  refreshTokenMaxLifetime?: number;
  /** Time source for token expiry. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

/**
 * A {@linkcode TokenPolicy} with fixed lifetimes that accepts the requested
 * scope unchanged:
 *
 * - Access tokens expire `accessTokenLifetime` seconds after issue (1 hour
 *   by default), refresh tokens `refreshTokenLifetime` seconds after (14 days
 *   by default).
 * - A rotation family ends `refreshTokenMaxLifetime` seconds after its
 *   anchor, or never when that is omitted.
 *
 * Wrap it to decide scope or lifetimes per client.
 *
 * @throws {TypeError} If `refreshTokenLifetime` exceeds
 * `refreshTokenMaxLifetime`, which would truncate every issued refresh token.
 *
 * @example
 * ```ts
 * import { defaultTokenPolicy } from "@udibo/oauth2/server/authorization";
 *
 * const tokenPolicy = defaultTokenPolicy({ accessTokenLifetime: 900 });
 * ```
 */
export function defaultTokenPolicy<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
>(options: DefaultTokenPolicyOptions = {}): TokenPolicy<Client, User, Scope> {
  const accessTokenLifetime = options.accessTokenLifetime ?? 3600;
  const refreshTokenLifetime = options.refreshTokenLifetime ?? 1209600;
  const refreshTokenMaxLifetime = options.refreshTokenMaxLifetime;
  if (
    refreshTokenMaxLifetime !== undefined &&
    refreshTokenLifetime > refreshTokenMaxLifetime
  ) {
    throw new TypeError(
      "refreshTokenLifetime must not exceed refreshTokenMaxLifetime",
    );
  }
  const clock = options.clock ?? systemClock;
  return {
    acceptedScope: () => Promise.resolve({ kind: "accept" }),
    accessTokenExpiresAt: () =>
      Promise.resolve(new Date(clock.now() + accessTokenLifetime * 1000)),
    refreshTokenExpiresAt: () =>
      Promise.resolve(new Date(clock.now() + refreshTokenLifetime * 1000)),
    refreshTokenFamilyExpiresAt: (_client, _user, familyCreatedAt) =>
      Promise.resolve(
        refreshTokenMaxLifetime === undefined
          ? undefined
          : new Date(
              familyCreatedAt.getTime() + refreshTokenMaxLifetime * 1000,
            ),
      ),
  };
}

/**
 * A {@linkcode TokenGenerator} that mints random opaque tokens
 * (`crypto.randomUUID()`) for both access and refresh tokens. A resource
 * server validates them by looking them up in the token store.
 *
 * @example
 * ```ts
 * import { opaqueTokenGenerator } from "@udibo/oauth2/server/authorization";
 *
 * const tokenGenerator = opaqueTokenGenerator();
 * ```
 */
export function opaqueTokenGenerator<
  Client extends ClientInterface,
  User,
  Scope extends ScopeInterface = BasicScope,
>(): TokenGenerator<Client, User, Scope> {
  return {
    generateAccessToken: () => Promise.resolve(crypto.randomUUID()),
    generateRefreshToken: () => Promise.resolve(crypto.randomUUID()),
  };
}
