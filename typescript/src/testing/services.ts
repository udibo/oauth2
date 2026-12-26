/**
 * In-memory implementations of the authorization server's service interfaces.
 *
 * The `Memory*` family is the public, generic version of the fixtures the
 * library uses for its own tests. They satisfy the `UserService`,
 * `ClientService`, `TokenStore`, `AuthorizationCodeService`,
 * and `DeviceAuthorizationService` contracts using `Map`-backed storage that lives only for the process /
 * test lifetime.
 *
 * They are deliberately **not** for production: tokens and codes vanish on
 * restart, there is no concurrency control, and nothing is ever reclaimed — an
 * expired record stays in its `Map` until something revokes it, and the
 * revoked-refresh-token tombstones that reuse detection reads are kept for the
 * process lifetime, so memory grows with every token issued. Port the shape to
 * a database and it needs the expiry sweep or row TTL these fixtures skip. Use
 * them to:
 *
 * - Spin up a stand-in authorization server in tests of consumer apps.
 * - Prototype an OAuth2 integration before the database schema lands.
 * - Drive examples that need realistic data without DB infrastructure.
 *
 * Pair with `createMemoryAuthorizationServer` for the one-shot factory
 * variant, or compose directly when you need finer control.
 *
 * @module
 */

import { rejectLegacyTime } from "../utils/_time-options.ts";
import { Secret } from "../models/secret.ts";
import { isPast } from "../utils/_expiry.ts";
import type { OAuth2Types } from "../models/types.ts";
import { type Clock, systemClock } from "../utils/clock.ts";
import { timingSafeEqualString } from "../utils/crypto.ts";
import type { Client } from "../models/client.ts";
import type { User } from "../models/user.ts";
import type { AuthenticationContext } from "../models/authentication.ts";
import { snapshotAuthenticationContext } from "../utils/authentication-context.ts";
import type { AuthorizationCode } from "../models/authorization-code.ts";
import type {
  ActorClaim,
  RefreshToken,
  Token,
  TokenConfirmation,
} from "../models/token.ts";
import type { DeviceAuthorization } from "../models/device-authorization.ts";
import type { Scope } from "../models/scope.ts";
import type { AuthorizationCodeService } from "../server/services/authorization-code.ts";
import type { ClientService } from "../server/services/client.ts";
import type {
  DeviceAuthorizationKey,
  DeviceAuthorizationService,
} from "../server/services/device-authorization.ts";
import type {
  AuthorizationCodeTokenStore,
  CodeExchange,
  DeviceCodeTokenStore,
  RefreshTokenStore,
  TokenTypeHint,
} from "../server/services/token.ts";
import { ServerError } from "../errors.ts";
import type { UserService } from "../server/services/user.ts";
import {
  type PasswordCredential,
  type PasswordHasher,
  PasswordIdentityService,
} from "../identity/password.ts";

import { sha256Hash } from "../server/utils/hash.ts";

const FIXTURE_PBKDF2_ITERATIONS = 1_000;

/** Options for {@link MemoryUserService}. */
export interface MemoryUserServiceOptions {
  /**
   * Hasher used to mint and check credentials. Defaults to
   * {@link PasswordIdentityService} at a deliberately low iteration count:
   * these credentials live in a `Map` that dies with the process, so a
   * production work factor defends nothing here and only slows a test suite
   * down. Credentials still record their `params`, so one minted by a
   * production-strength hasher and handed to {@link
   * MemoryUserService.setCredential} verifies unchanged. Pass your own hasher
   * to exercise the real cost.
   */
  passwords?: PasswordHasher;
}

/** Minimal user shape the default `MemoryUserService` knows how to index. */
export interface MemoryUserShape extends User {
  /** Login name used by the resource-owner password and credential lookups. */
  username: string;
}

/**
 * In-memory `UserService` implementation.
 *
 * Generic over the user type — supply your real app's `User` interface
 * (extending {@link MemoryUserShape}) so fixtures match production data.
 */
export class MemoryUserService<
  U extends MemoryUserShape,
> implements UserService<U> {
  #usersById = new Map<string, U>();
  #usersByUsername = new Map<string, U>();
  #credentialsByUserId = new Map<string, PasswordCredential>();
  readonly #passwords: PasswordHasher;

  /** Applies the password-hasher default; construct with no arguments for it. */
  constructor(options: MemoryUserServiceOptions = {}) {
    this.#passwords =
      options.passwords ??
      new PasswordIdentityService({ iterations: FIXTURE_PBKDF2_ITERATIONS });
  }

  /** Adds a user with the given password. Throws on duplicate id or username. */
  async add(user: U, password: string): Promise<void> {
    if (this.#usersById.has(user.id)) {
      throw new Error(`User with id "${user.id}" already exists`);
    }
    if (this.#usersByUsername.has(user.username)) {
      throw new Error(`User with username "${user.username}" already exists`);
    }
    this.#usersById.set(user.id, user);
    this.#usersByUsername.set(user.username, user);
    this.#credentialsByUserId.set(
      user.id,
      await this.#passwords.hash(password),
    );
  }

  /** Looks up a user by id, or resolves `undefined` when none is stored. */
  get(id: string): Promise<U | undefined> {
    return Promise.resolve(this.#usersById.get(id));
  }

  /**
   * Resolves the user when the username exists and the password verifies
   * against its stored salt/hash, otherwise `undefined`. Backs the
   * resource-owner password-credentials grant.
   */
  async getAuthenticated(
    username: string,
    password: string,
  ): Promise<U | undefined> {
    const user = this.#usersByUsername.get(username);
    if (!user) return undefined;
    const credential = this.#credentialsByUserId.get(user.id);
    if (!credential) return undefined;
    return (await this.#passwords.verify(password, credential))
      ? user
      : undefined;
  }

  /** Looks up a user by username without a password check, or `undefined`. */
  findByUsername(username: string): Promise<U | undefined> {
    return Promise.resolve(this.#usersByUsername.get(username));
  }

  /**
   * The user's stored password credential, or `undefined`. Shape-compatible
   * with the identity layer's `IdentityUserStore.getCredential`, so a
   * memory-backed store can drive the own-auth flows (sign-in, password
   * reset) in examples and tests.
   */
  getCredential(userId: string): Promise<PasswordCredential | undefined> {
    return Promise.resolve(this.#credentialsByUserId.get(userId));
  }

  /**
   * Replace the user's stored password credential (e.g. after a password
   * reset). Matches `IdentityUserStore.setCredential`.
   * @throws Error when no user with `userId` exists.
   */
  setCredential(userId: string, credential: PasswordCredential): Promise<void> {
    if (!this.#usersById.has(userId)) {
      throw new Error(`User with id "${userId}" does not exist`);
    }
    this.#credentialsByUserId.set(userId, credential);
    return Promise.resolve();
  }
}

/** Options for {@link MemoryClientService}. */
export interface MemoryClientServiceOptions<U> {
  /** Resolves the owner returned by `getUser` for the client-credentials grant. */
  userService: UserService<U>;
}

/** The implementation behind {@linkcode MemoryClientService}. */
class MemoryClientServiceClass<
  App extends OAuth2Types,
> implements ClientService<App> {
  #clientsById = new Map<string, App["client"]>();
  #secretHashByClientId = new Map<string, string>();
  #ownerUserIdByClientId = new Map<string, string>();
  #userService: UserService<App["user"]>;

  /**
   * Creates an empty client store backed by the given user service.
   *
   * @param options.userService Resolves the owner returned by
   * {@linkcode getUser} for the client-credentials grant.
   */
  constructor(options: MemoryClientServiceOptions<App["user"]>) {
    this.#userService = options.userService;
  }

  /**
   * Registers a client. Pass `secret` to make it confidential; omit for a
   * public client. `ownerUserId` is the user returned by {@link getUser},
   * used by the client-credentials grant.
   * @throws Error when a client with the same id is already registered.
   */
  async add(
    client: App["client"],
    secret?: string,
    ownerUserId?: string,
  ): Promise<void> {
    if (this.#clientsById.has(client.id)) {
      throw new Error(`Client with id "${client.id}" already exists`);
    }
    this.#clientsById.set(client.id, client);
    if (secret) {
      this.#secretHashByClientId.set(client.id, await sha256Hash(secret));
    }
    if (ownerUserId) {
      this.#ownerUserIdByClientId.set(client.id, ownerUserId);
    }
  }

  /** Looks up a client by id, or resolves `undefined` when none is stored. */
  get(id: string): Promise<App["client"] | undefined> {
    return Promise.resolve(this.#clientsById.get(id));
  }

  /**
   * Resolves the client when authentication succeeds, otherwise `undefined`.
   * Confidential clients (registered with a secret) require a matching
   * `secret`; public clients (registered without one) must present none, so a
   * secret they were never issued fails authentication rather than being
   * ignored. An empty `secret` counts as none.
   */
  async getAuthenticated(
    id: string,
    secret?: string,
  ): Promise<App["client"] | undefined> {
    const client = this.#clientsById.get(id);
    if (!client) return undefined;
    const storedHash = this.#secretHashByClientId.get(id);
    if (!storedHash) return secret ? undefined : client;
    if (!secret) return undefined;
    if (!timingSafeEqualString(await sha256Hash(secret), storedHash)) {
      return undefined;
    }
    return client;
  }

  /**
   * Resolves the user registered as the client's owner via the `ownerUserId`
   * passed to {@linkcode add}, or `undefined` when none was set.
   */
  getUser(client: App["client"]): Promise<App["user"] | undefined> {
    const userId = this.#ownerUserIdByClientId.get(client.id);
    if (!userId) return Promise.resolve(undefined);
    return this.#userService.get(userId);
  }
}
/**
 * The constructor of {@linkcode MemoryClientService}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface MemoryClientServiceConstructor {
  /**
   * Builds a {@linkcode MemoryClientService} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <App extends OAuth2Types = never>(
    options: MemoryClientServiceOptions<App["user"]>,
  ): MemoryClientService<App>;
  /**
   * Builds a {@linkcode MemoryClientService}, inferring the client and user types from the
   * services in `options`.
   */
  new <C extends Client, U>(
    options: MemoryClientServiceOptions<U>,
  ): MemoryClientService<{ client: C; user: U }>;
  /** The prototype every {@linkcode MemoryClientService} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: MemoryClientService<any>;
}

/**
 * In-memory `ClientService` implementation.
 *
 * A client is treated as confidential when {@link add} is called with a
 * secret, and public when it is not — there is no separate flag to
 * remember. `getAuthenticated` requires the secret for confidential
 * clients, and requires public clients to present none.
 */
export const MemoryClientService: MemoryClientServiceConstructor =
  MemoryClientServiceClass;
/** A {@linkcode MemoryClientService} instance, typed for the application's `{ client; user }` types. */
export type MemoryClientService<App extends OAuth2Types> =
  MemoryClientServiceClass<App>;

/** Options for {@link MemoryTokenStore}. */
export interface MemoryTokenStoreOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Resolves clients when hydrating stored tokens back into full records. */
  clientService: ClientService<App>;
  /** Resolves users when hydrating stored tokens back into full records. */
  userService: UserService<App["user"]>;
  /**
   * The code store {@linkcode MemoryTokenStore.exchangeCode} claims codes
   * from; required for the authorization code grant. `exchangeCode` claims
   * from the code store's own map, so a subclass that overrides the code
   * store's `revoke` is bypassed.
   */
  authorizationCodeService?: MemoryAuthorizationCodeService<App>;
  /**
   * The device-authorization store
   * {@linkcode MemoryTokenStore.exchangeDeviceCode} claims from; required
   * for the device authorization grant. `exchangeDeviceCode` claims from the
   * store's own maps, so a subclass that overrides the store's `revoke` is
   * bypassed.
   */
  deviceAuthorizationService?: MemoryDeviceAuthorizationService<App>;
  /** Time source for expiry and rotation. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

interface StoredToken {
  resource?: string;
  actor?: ActorClaim;
  exchangedFrom?: string;
  confirmation?: TokenConfirmation;
  authenticationContext?: AuthenticationContext;
  accessTokenHash: string;
  accessTokenExpiresAt?: Date;
  clientId: string;
  userId?: string;
  scope?: Scope | null;
  refreshTokenHash?: string;
  refreshTokenExpiresAt?: Date;
  codeHash?: string;
  codeVerifierHash?: string;
  familyId?: string;
  familyCreatedAt?: Date;
  refreshScope?: Scope;
  rotatedAt?: Date;
}

/** The implementation behind {@linkcode MemoryTokenStore}. */
class MemoryTokenStoreClass<App extends OAuth2Types<MemoryUserShape>>
  implements
    AuthorizationCodeTokenStore<App>,
    DeviceCodeTokenStore<App>,
    RefreshTokenStore<App>
{
  readonly #clock: Clock;
  #clientService: ClientService<App>;
  #userService: UserService<App["user"]>;
  #tokensByAccessHash = new Map<string, StoredToken>();
  #tokensByRefreshHash = new Map<string, StoredToken>();
  #tokensByCodeHash = new Map<
    string,
    {
      clientId: string;
      codeVerifierHash?: string;
      accessTokenHashes: Set<string>;
      familyIds: Set<string>;
    }
  >();
  #revokedByRefreshHash = new Map<string, StoredToken>();
  #revokedFamilies = new Set<string>();
  #codes?: MemoryAuthorizationCodeService<App>;
  #devices?: MemoryDeviceAuthorizationService<App>;

  /**
   * Creates an empty token store.
   *
   * @param options Backing client/user services, and the code and device
   * stores that `exchangeCode` and `exchangeDeviceCode` claim from.
   */
  constructor(options: MemoryTokenStoreOptions<App>) {
    this.#clock = options.clock ?? systemClock;
    this.#clientService = options.clientService;
    this.#userService = options.userService;
    this.#codes = options.authorizationCodeService;
    this.#devices = options.deviceAuthorizationService;
  }

  /**
   * Claims the approved authorization for `deviceCode` from the paired
   * `deviceAuthorizationService` and saves the token issued from it in one
   * step, or does neither, resolving `claimed` when the authorization was
   * already claimed or never stored.
   *
   * @throws {ServerError} When the service was constructed without
   * `deviceAuthorizationService`.
   */
  async exchangeDeviceCode(
    deviceCode: string,
    _authorization: DeviceAuthorization<App>,
    token: Token<App>,
  ): Promise<CodeExchange<Token<App>>> {
    const devices = this.#devices;
    if (!devices) {
      throw new ServerError(
        "MemoryTokenStore needs deviceAuthorizationService to exchange device codes",
      );
    }
    const deviceCodeHash = await sha256Hash(deviceCode);
    const stored = await this.#prepare(token);
    if (!claimStoredDeviceCode(devices, deviceCodeHash)) {
      return { kind: "claimed" };
    }
    this.#store(stored);
    return { kind: "exchanged", token };
  }

  /**
   * Claims `code` from the paired `authorizationCodeService` and saves the
   * token issued from it in one step, or does neither, resolving `claimed`
   * when the code was already claimed or never stored.
   *
   * @throws {ServerError} When the service was constructed without
   * `authorizationCodeService`.
   */
  async exchangeCode(
    code: string,
    _authorizationCode: AuthorizationCode<App>,
    token: Token<App>,
  ): Promise<CodeExchange<Token<App>>> {
    const codes = this.#codes;
    if (!codes) {
      throw new ServerError(
        "MemoryTokenStore needs authorizationCodeService to exchange codes",
      );
    }
    const codeHash = await sha256Hash(code);
    const stored = await this.#prepare({ ...token, code: new Secret(code) });
    if (!claimStoredCode(codes, codeHash)) return { kind: "claimed" };
    this.#store(stored);
    return { kind: "exchanged", token };
  }

  async #hydrate(
    stored: StoredToken,
    accessToken: string,
    refreshToken?: string,
  ): Promise<Token<App> | undefined> {
    const client = await this.#clientService.get(stored.clientId);
    if (!client) return undefined;
    const user = stored.userId
      ? await this.#userService.get(stored.userId)
      : undefined;
    if (stored.userId && !user) return undefined;
    const token: Token<App> = {
      accessToken: new Secret(accessToken),
      accessTokenExpiresAt: stored.accessTokenExpiresAt,
      client,
      user,
      scope: stored.scope,
      authenticationContext: snapshotAuthenticationContext(
        stored.authenticationContext,
      ),
    };
    if (stored.resource !== undefined) token.resource = stored.resource;
    if (stored.actor) token.actor = structuredClone(stored.actor);
    if (stored.exchangedFrom) token.exchangedFrom = stored.exchangedFrom;
    if (stored.confirmation) {
      token.confirmation = { jkt: stored.confirmation.jkt };
    }
    if (stored.refreshTokenHash) {
      return {
        ...token,
        refreshToken: new Secret(refreshToken ?? ""),
        refreshTokenExpiresAt: stored.refreshTokenExpiresAt,
        familyId: stored.familyId,
        familyCreatedAt: stored.familyCreatedAt,
        ...(stored.refreshScope ? { refreshScope: stored.refreshScope } : {}),
        rotatedAt: stored.rotatedAt,
      } as RefreshToken<App>;
    }
    return token;
  }

  /**
   * Resolves the token whose access token hashes to the given value, with its
   * client and user rehydrated, or `undefined` when not found.
   */
  async getToken(accessToken: string): Promise<Token<App> | undefined> {
    const stored = this.#tokensByAccessHash.get(await sha256Hash(accessToken));
    if (!stored) return undefined;
    if (!this.#exchangedFromLive(stored)) {
      this.#tokensByAccessHash.delete(stored.accessTokenHash);
      return undefined;
    }
    return this.#hydrate(stored, accessToken);
  }

  #exchangedFromLive(stored: StoredToken): boolean {
    for (
      let parent = stored.exchangedFrom;
      parent !== undefined;
      parent = this.#tokensByAccessHash.get(parent)?.exchangedFrom
    ) {
      if (!this.#tokensByAccessHash.has(parent)) return false;
    }
    return true;
  }

  /**
   * Resolves the refresh token whose value hashes to the given input, with its
   * client and user rehydrated, or `undefined` when not found.
   */
  async getRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<App> | undefined> {
    const stored = this.#tokensByRefreshHash.get(
      await sha256Hash(refreshToken),
    );
    if (!stored) return undefined;
    return this.#hydrate(stored, "", refreshToken) as Promise<
      RefreshToken<App> | undefined
    >;
  }

  /**
   * Persists a token, indexing it by hashed access token (and hashed refresh
   * token, plus authorization-code hash when a `code` is present so
   * {@linkcode revokeCode} can find it). Returns the input unchanged.
   */
  async save(
    token: Token<App> & { refreshToken?: undefined },
  ): Promise<Token<App>> {
    if (token.refreshToken !== undefined) {
      throw new TypeError("save takes no refresh token; use saveRefreshToken");
    }
    this.#store(await this.#prepare(token));
    return token;
  }

  /**
   * Persists a token with its refresh token, indexing both hashes like
   * {@linkcode save}. Returns the input unchanged.
   */
  async saveRefreshToken(token: RefreshToken<App>): Promise<RefreshToken<App>> {
    this.#store(await this.#prepare(token));
    return token;
  }

  async #prepare(token: Token<App> | RefreshToken<App>): Promise<StoredToken> {
    const stored: StoredToken = {
      accessTokenHash: await sha256Hash(token.accessToken.expose()),
      accessTokenExpiresAt: token.accessTokenExpiresAt,
      clientId: token.client.id,
      userId: token.user?.id,
      scope: token.scope,
      authenticationContext: snapshotAuthenticationContext(
        token.authenticationContext,
      ),
    };
    if (token.resource !== undefined) stored.resource = token.resource;
    if (token.actor) stored.actor = structuredClone(token.actor);
    if (token.exchangedFrom) stored.exchangedFrom = token.exchangedFrom;
    if (token.confirmation) {
      stored.confirmation = { jkt: token.confirmation.jkt };
    }
    if (token.code) stored.codeHash = await sha256Hash(token.code.expose());
    if (token.codeVerifierHash) {
      stored.codeVerifierHash = token.codeVerifierHash;
    }
    if ("refreshToken" in token) {
      const rt = token as RefreshToken<App>;
      stored.refreshTokenHash = await sha256Hash(rt.refreshToken.expose());
      stored.refreshTokenExpiresAt = rt.refreshTokenExpiresAt;
      stored.familyId = rt.familyId;
      stored.familyCreatedAt = rt.familyCreatedAt;
      stored.refreshScope = rt.refreshScope;
    }
    return stored;
  }

  #store(stored: StoredToken): void {
    if (stored.codeHash) {
      let bucket = this.#tokensByCodeHash.get(stored.codeHash);
      if (!bucket) {
        bucket = {
          clientId: stored.clientId,
          codeVerifierHash: stored.codeVerifierHash,
          accessTokenHashes: new Set(),
          familyIds: new Set(),
        };
        this.#tokensByCodeHash.set(stored.codeHash, bucket);
      }
      bucket.accessTokenHashes.add(stored.accessTokenHash);
      if (stored.familyId) bucket.familyIds.add(stored.familyId);
    }
    if (stored.refreshTokenHash) {
      if (stored.familyId && this.#revokedFamilies.has(stored.familyId)) {
        this.#tombstone(stored.refreshTokenHash, stored);
        return;
      }
      this.#tokensByRefreshHash.set(stored.refreshTokenHash, stored);
    }
    this.#tokensByAccessHash.set(stored.accessTokenHash, stored);
  }

  /**
   * Removes a token by its raw access or refresh token value, as `tokenType`
   * names. Resolves `true` when something was removed.
   */
  async revoke(value: string, tokenType: TokenTypeHint): Promise<boolean> {
    const hashed = await sha256Hash(value);
    const stored =
      tokenType === "refresh_token"
        ? this.#tokensByRefreshHash.get(hashed)
        : this.#tokensByAccessHash.get(hashed);
    if (!stored) return false;
    this.#tokensByAccessHash.delete(stored.accessTokenHash);
    if (stored.refreshTokenHash) {
      this.#tombstone(stored.refreshTokenHash, stored);
      this.#tokensByRefreshHash.delete(stored.refreshTokenHash);
    }
    return true;
  }

  /**
   * Claims `current` and saves `next` in one step, stamping the rotated-out
   * tombstone with `rotatedAt`. Resolves
   * `undefined`, saving nothing, when `current` is no longer live or either
   * token's family has been revoked.
   */
  async rotate(
    current: RefreshToken<App>,
    next: RefreshToken<App>,
  ): Promise<RefreshToken<App> | undefined> {
    const currentHash = await sha256Hash(current.refreshToken.expose());
    const successor = await this.#prepare(next);
    const stored = this.#tokensByRefreshHash.get(currentHash);
    if (
      !stored ||
      [stored.familyId, successor.familyId].some(
        (familyId) => familyId && this.#revokedFamilies.has(familyId),
      )
    ) {
      return undefined;
    }
    stored.rotatedAt = new Date(this.#clock.now());
    this.#tokensByAccessHash.delete(stored.accessTokenHash);
    this.#tokensByRefreshHash.delete(currentHash);
    this.#tombstone(currentHash, stored);
    this.#store(successor);
    return next;
  }

  /** Whether the family has a live refresh token that has not expired. */
  hasLiveRefreshToken(familyId: string): Promise<boolean> {
    const now = this.#clock.now();
    for (const stored of this.#tokensByRefreshHash.values()) {
      if (
        stored.familyId === familyId &&
        (!stored.refreshTokenExpiresAt ||
          !isPast(stored.refreshTokenExpiresAt, now))
      ) {
        return Promise.resolve(true);
      }
    }
    return Promise.resolve(false);
  }

  /**
   * Whether the tombstone was rotated out no more than `graceSeconds` ago,
   * judged from the rotation time this store recorded rather than the one on
   * the record passed in. Resolves `false` for a token it holds no rotated-out
   * tombstone for.
   */
  async isWithinReplayGrace(
    tombstone: RefreshToken<App>,
    graceSeconds: number,
  ): Promise<boolean> {
    const rotatedAt = this.#revokedByRefreshHash.get(
      await sha256Hash(tombstone.refreshToken.expose()),
    )?.rotatedAt;
    if (!rotatedAt) return false;
    return this.#clock.now() - rotatedAt.getTime() <= graceSeconds * 1000;
  }

  #tombstone(refreshTokenHash: string, stored: StoredToken): void {
    this.#revokedByRefreshHash.set(refreshTokenHash, stored);
  }

  /**
   * Looks up a revoked/rotated-out refresh token for the refresh grant's
   * reuse detection: revoked refresh records are kept as tombstones instead
   * of deleted.
   */
  async getRevokedRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<App> | undefined> {
    const stored = this.#revokedByRefreshHash.get(
      await sha256Hash(refreshToken),
    );
    if (!stored) return undefined;
    return this.#hydrate(stored, "", refreshToken) as Promise<
      RefreshToken<App> | undefined
    >;
  }

  /**
   * Revokes every live token in a rotation family (reuse detection response)
   * and keeps the family revoked, so a successor a concurrent rotation saves
   * afterwards is stored already revoked. Resolves `true` when at least one
   * live token was removed.
   */
  revokeFamily(familyId: string): Promise<boolean> {
    return Promise.resolve(this.#revokeFamily(familyId));
  }

  /**
   * Revokes every token issued to `userId` and keeps each of the user's
   * rotation families revoked, as {@linkcode revokeFamily} does. Resolves
   * `true` when at least one live token was removed.
   */
  revokeByUser(userId: string): Promise<boolean> {
    const families = new Set<string>();
    let revoked = false;
    for (const tokens of [
      this.#tokensByRefreshHash,
      this.#tokensByAccessHash,
      this.#revokedByRefreshHash,
    ]) {
      for (const stored of tokens.values()) {
        if (stored.userId === userId && stored.familyId) {
          families.add(stored.familyId);
        }
      }
    }
    for (const familyId of families) {
      if (this.#revokeFamily(familyId)) revoked = true;
    }
    for (const [hash, stored] of this.#tokensByRefreshHash) {
      if (stored.userId === userId) {
        this.#tombstone(hash, stored);
        this.#tokensByRefreshHash.delete(hash);
        revoked = true;
      }
    }
    for (const [hash, stored] of this.#tokensByAccessHash) {
      if (stored.userId === userId) {
        this.#tokensByAccessHash.delete(hash);
        revoked = true;
      }
    }
    return Promise.resolve(revoked);
  }

  #revokeFamily(familyId: string): boolean {
    this.#revokedFamilies.add(familyId);
    let revoked = false;
    for (const [hash, stored] of this.#tokensByRefreshHash) {
      if (stored.familyId === familyId) {
        this.#tombstone(hash, stored);
        this.#tokensByRefreshHash.delete(hash);
        this.#tokensByAccessHash.delete(stored.accessTokenHash);
        revoked = true;
      }
    }
    for (const [hash, stored] of this.#tokensByAccessHash) {
      if (stored.familyId === familyId) {
        this.#tokensByAccessHash.delete(hash);
        revoked = true;
      }
    }
    return revoked;
  }

  /**
   * Removes every token issued from the given authorization code, used when a
   * code is replayed, and revokes the rotation families of those tokens as
   * {@linkcode revokeFamily} does, so their rotated successors end with them.
   * Resolves `true` when tokens were issued from the code.
   * Removes nothing and resolves `false` when `client` is given and is not the
   * client the code's tokens were issued to, or when `codeVerifierHash` is
   * given and is not the one they were saved with.
   */
  async revokeCode(
    code: string,
    client?: App["client"],
    codeVerifierHash?: string,
  ): Promise<boolean> {
    const codeHash = await sha256Hash(code);
    const bucket = this.#tokensByCodeHash.get(codeHash);
    if (!bucket || bucket.accessTokenHashes.size === 0) return false;
    if (client && client.id.toString() !== bucket.clientId.toString()) {
      return false;
    }
    if (
      codeVerifierHash !== undefined &&
      codeVerifierHash !== bucket.codeVerifierHash
    ) {
      return false;
    }
    for (const familyId of bucket.familyIds) this.#revokeFamily(familyId);
    for (const accessTokenHash of bucket.accessTokenHashes) {
      const stored = this.#tokensByAccessHash.get(accessTokenHash);
      if (stored) {
        this.#tokensByAccessHash.delete(accessTokenHash);
        if (stored.refreshTokenHash) {
          this.#tokensByRefreshHash.delete(stored.refreshTokenHash);
        }
      }
    }
    this.#tokensByCodeHash.delete(codeHash);
    return true;
  }
}
/**
 * The constructor of {@linkcode MemoryTokenStore}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface MemoryTokenStoreConstructor {
  /**
   * Builds a {@linkcode MemoryTokenStore} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <App extends OAuth2Types<MemoryUserShape> = never>(
    options: MemoryTokenStoreOptions<App>,
  ): MemoryTokenStore<App>;
  /**
   * Builds a {@linkcode MemoryTokenStore}, inferring the client and user types from the
   * services in `options`.
   */
  new <C extends Client, U extends MemoryUserShape>(
    options: MemoryTokenStoreOptions<{ client: C; user: U }>,
  ): MemoryTokenStore<{ client: C; user: U }>;
  /** The prototype every {@linkcode MemoryTokenStore} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: MemoryTokenStore<any>;
}

/**
 * In-memory {@linkcode TokenStore}. Tokens are hashed on write and looked up
 * by hash, mirroring how a real database-backed token store would keep them.
 * Pair it with a `TokenPolicy` such as `defaultTokenPolicy()` and a
 * `TokenGenerator` such as `opaqueTokenGenerator()`.
 */
export const MemoryTokenStore: MemoryTokenStoreConstructor =
  MemoryTokenStoreClass;
/** A {@linkcode MemoryTokenStore} instance, typed for the application's `{ client; user }` types. */
export type MemoryTokenStore<App extends OAuth2Types<MemoryUserShape>> =
  MemoryTokenStoreClass<App>;

/** Options for {@link MemoryAuthorizationCodeService}. */
export interface MemoryAuthorizationCodeServiceOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Resolves clients when hydrating stored codes back into full records. */
  clientService: ClientService<App>;
  /** Resolves users when hydrating stored codes back into full records. */
  userService: UserService<App["user"]>;
  /** Lifetime in seconds. Defaults to 10 minutes. */
  lifetimeSeconds?: number;
  /** Time source for expiry and rotation. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

interface StoredAuthorizationCode {
  authenticationContext?: AuthenticationContext;
  expiresAt: Date;
  clientId: string;
  userId: string;
  scope?: Scope | null;
  redirectUri?: string;
  challenge?: string;
  challengeMethod?: string;
  nonce?: string;
  dpopJkt?: string;
  resource?: string;
  actor?: ActorClaim;
}

let claimStoredCode: <App extends OAuth2Types<MemoryUserShape>>(
  service: MemoryAuthorizationCodeService<App>,
  codeHash: string,
) => boolean;

/** The implementation behind {@linkcode MemoryAuthorizationCodeService}. */
class MemoryAuthorizationCodeServiceClass<
  App extends OAuth2Types<MemoryUserShape>,
> implements AuthorizationCodeService<App> {
  readonly #clock: Clock;
  /** Authorization-code lifetime in seconds applied by {@linkcode expiresAt}. */
  lifetimeSeconds: number;
  #clientService: ClientService<App>;
  #userService: UserService<App["user"]>;
  #codes = new Map<string, StoredAuthorizationCode>();

  static {
    claimStoredCode = (service, codeHash) => service.#codes.delete(codeHash);
  }

  /**
   * Creates an empty authorization-code store.
   *
   * @param options Backing client/user services and optional code lifetime.
   */
  constructor(options: MemoryAuthorizationCodeServiceOptions<App>) {
    this.#clock = options.clock ?? systemClock;
    this.#clientService = options.clientService;
    this.#userService = options.userService;
    rejectLegacyTime(options, "lifetime");
    this.lifetimeSeconds = options.lifetimeSeconds ?? 600;
  }

  /** Mints a random opaque authorization code. */
  generateCode(
    _client: App["client"],
    _user: App["user"],
    _scope?: Scope | null,
  ): Promise<string> {
    return Promise.resolve(crypto.randomUUID());
  }

  /** Returns now plus {@linkcode lifetime}. */
  expiresAt(
    _client: App["client"],
    _user: App["user"],
    _scope?: Scope | null,
  ): Promise<Date> {
    return Promise.resolve(
      new Date(this.#clock.now() + this.lifetimeSeconds * 1000),
    );
  }

  /**
   * Resolves the code whose value hashes to the given input, with its client
   * and user rehydrated, or `undefined` when not found or either is missing.
   */
  async get(code: string): Promise<AuthorizationCode<App> | undefined> {
    const stored = this.#codes.get(await sha256Hash(code));
    if (!stored) return undefined;
    const client = await this.#clientService.get(stored.clientId);
    const user = await this.#userService.get(stored.userId);
    if (!client || !user) return undefined;
    const authorizationCode: AuthorizationCode<App> = {
      code: new Secret(code),
      expiresAt: stored.expiresAt,
      client,
      user,
      scope: stored.scope,
      redirectUri: stored.redirectUri,
      challenge: stored.challenge,
      challengeMethod: stored.challengeMethod,
      nonce: stored.nonce,
      authenticationContext: snapshotAuthenticationContext(
        stored.authenticationContext,
      ),
    };
    if (stored.resource !== undefined) {
      authorizationCode.resource = stored.resource;
    }
    if (stored.dpopJkt !== undefined)
      authorizationCode.dpopJkt = stored.dpopJkt;
    if (stored.actor) authorizationCode.actor = structuredClone(stored.actor);
    return authorizationCode;
  }

  /**
   * Persists an authorization code indexed by its hash, including the PKCE
   * challenge, redirect URI, resource, DPoP thumbprint and actor. Returns the input unchanged.
   */
  async save(
    authorizationCode: AuthorizationCode<App>,
  ): Promise<AuthorizationCode<App>> {
    const hashed = await sha256Hash(authorizationCode.code.expose());
    this.#codes.set(hashed, {
      expiresAt: authorizationCode.expiresAt,
      clientId: authorizationCode.client.id,
      userId: authorizationCode.user.id,
      scope: authorizationCode.scope,
      redirectUri: authorizationCode.redirectUri,
      challenge: authorizationCode.challenge,
      challengeMethod: authorizationCode.challengeMethod,
      nonce: authorizationCode.nonce,
      authenticationContext: snapshotAuthenticationContext(
        authorizationCode.authenticationContext,
      ),
      ...(authorizationCode.resource !== undefined
        ? { resource: authorizationCode.resource }
        : {}),
      ...(authorizationCode.dpopJkt !== undefined
        ? { dpopJkt: authorizationCode.dpopJkt }
        : {}),
      ...(authorizationCode.actor
        ? { actor: structuredClone(authorizationCode.actor) }
        : {}),
    });
    return authorizationCode;
  }

  /**
   * Removes a code by its raw value. Resolves `true` when a code was removed,
   * `false` otherwise.
   */
  async revoke(code: string): Promise<boolean> {
    return this.#codes.delete(await sha256Hash(code));
  }
}
/**
 * The constructor of {@linkcode MemoryAuthorizationCodeService}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface MemoryAuthorizationCodeServiceConstructor {
  /**
   * Builds a {@linkcode MemoryAuthorizationCodeService} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <App extends OAuth2Types<MemoryUserShape> = never>(
    options: MemoryAuthorizationCodeServiceOptions<App>,
  ): MemoryAuthorizationCodeService<App>;
  /**
   * Builds a {@linkcode MemoryAuthorizationCodeService}, inferring the client and user types from the
   * services in `options`.
   */
  new <C extends Client, U extends MemoryUserShape>(
    options: MemoryAuthorizationCodeServiceOptions<{ client: C; user: U }>,
  ): MemoryAuthorizationCodeService<{ client: C; user: U }>;
  /** The prototype every {@linkcode MemoryAuthorizationCodeService} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: MemoryAuthorizationCodeService<any>;
}

/** In-memory `AuthorizationCodeService` implementation. */
export const MemoryAuthorizationCodeService: MemoryAuthorizationCodeServiceConstructor =
  MemoryAuthorizationCodeServiceClass;
/** A {@linkcode MemoryAuthorizationCodeService} instance, typed for the application's `{ client; user }` types. */
export type MemoryAuthorizationCodeService<
  App extends OAuth2Types<MemoryUserShape>,
> = MemoryAuthorizationCodeServiceClass<App>;

/** Options for {@link MemoryDeviceAuthorizationService}. */
export interface MemoryDeviceAuthorizationServiceOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Resolves clients when hydrating stored authorizations into full records. */
  clientService: ClientService<App>;
  /** Resolves users when hydrating stored authorizations into full records. */
  userService: UserService<App["user"]>;
  /** Lifetime in seconds. Defaults to 30 minutes. */
  lifetimeSeconds?: number;
  /** Polling interval floor in seconds. Defaults to 5. */
  intervalSeconds?: number;
  /** Time source for expiry and rotation. Defaults to {@linkcode systemClock}. */
  clock?: Clock;
}

interface StoredDeviceAuthorization {
  deviceCodeHash: string;
  userCodeHash: string;
  expiresAt: Date;
  clientId: string;
  scope?: Scope | null;
  interval: number;
  authorized?: boolean;
  userId?: string;
  denied?: boolean;
  lastPolled?: Date;
}

let claimStoredDeviceCode: <App extends OAuth2Types<MemoryUserShape>>(
  service: MemoryDeviceAuthorizationService<App>,
  deviceCodeHash: string,
) => boolean;

/** The implementation behind {@linkcode MemoryDeviceAuthorizationService}. */
class MemoryDeviceAuthorizationServiceClass<
  App extends OAuth2Types<MemoryUserShape>,
> implements DeviceAuthorizationService<App> {
  readonly #clock: Clock;
  /** Device-authorization lifetime in seconds applied by {@linkcode expiresAt}. */
  lifetimeSeconds: number;
  /** Minimum seconds clients must wait between token-endpoint polls. */
  intervalSeconds: number;
  #clientService: ClientService<App>;
  #userService: UserService<App["user"]>;
  #byDeviceCode = new Map<string, StoredDeviceAuthorization>();
  #byUserCode = new Map<string, StoredDeviceAuthorization>();

  static {
    claimStoredDeviceCode = (service, deviceCodeHash) => {
      const stored = service.#byDeviceCode.get(deviceCodeHash);
      if (!stored) return false;
      service.#byDeviceCode.delete(deviceCodeHash);
      service.#byUserCode.delete(stored.userCodeHash);
      return true;
    };
  }

  /**
   * Creates an empty device-authorization store.
   *
   * @param options Backing client/user services and optional lifetime and
   * polling interval.
   */
  constructor(options: MemoryDeviceAuthorizationServiceOptions<App>) {
    this.#clock = options.clock ?? systemClock;
    this.#clientService = options.clientService;
    this.#userService = options.userService;
    rejectLegacyTime(options, "lifetime");
    rejectLegacyTime(options, "interval");
    this.lifetimeSeconds = options.lifetimeSeconds ?? 1800;
    this.intervalSeconds = options.intervalSeconds ?? 5;
  }

  /** Mints a random opaque device code (polled by the device). */
  generateDeviceCode(
    _client: App["client"],
    _scope?: Scope | null,
  ): Promise<string> {
    return Promise.resolve(crypto.randomUUID());
  }

  /**
   * Mints a short, human-enterable user code in `XXXX-XXXX` form drawn from an
   * unambiguous alphabet (no vowels or look-alike digits).
   */
  generateUserCode(
    _client: App["client"],
    _scope?: Scope | null,
  ): Promise<string> {
    const chars = "BCDFGHJKLMNPQRSTVWXYZ23456789";
    let code = "";
    const array = new Uint8Array(8);
    crypto.getRandomValues(array);
    for (let i = 0; i < 8; i++) {
      code += chars[array[i] % chars.length];
      if (i === 3) code += "-";
    }
    return Promise.resolve(code);
  }

  /** Returns now plus {@linkcode lifetime}. */
  expiresAt(_client: App["client"], _scope?: Scope | null): Promise<Date> {
    return Promise.resolve(
      new Date(this.#clock.now() + this.lifetimeSeconds * 1000),
    );
  }

  async #hydrate(
    stored: StoredDeviceAuthorization,
    deviceCode: string,
    userCode: string,
  ): Promise<DeviceAuthorization<App> | undefined> {
    const client = await this.#clientService.get(stored.clientId);
    if (!client) return undefined;
    const user = stored.userId
      ? await this.#userService.get(stored.userId)
      : undefined;
    if (stored.userId && !user) return undefined;
    return {
      deviceCode: new Secret(deviceCode),
      userCode: new Secret(userCode),
      expiresAt: stored.expiresAt,
      client,
      scope: stored.scope,
      intervalSeconds: stored.interval,
      authorized: stored.authorized,
      user,
      denied: stored.denied,
      lastPolled: stored.lastPolled,
    };
  }

  /**
   * Persists a device authorization indexed by both its hashed device code and
   * hashed user code. Returns the input unchanged.
   */
  async save(
    authorization: DeviceAuthorization<App>,
  ): Promise<DeviceAuthorization<App>> {
    const deviceCodeHash = await sha256Hash(authorization.deviceCode.expose());
    const userCodeHash = await sha256Hash(authorization.userCode.expose());
    const stored: StoredDeviceAuthorization = {
      deviceCodeHash,
      userCodeHash,
      expiresAt: authorization.expiresAt,
      clientId: authorization.client.id,
      scope: authorization.scope,
      interval: authorization.intervalSeconds,
      authorized: authorization.authorized,
      userId: authorization.user?.id,
      denied: authorization.denied,
      lastPolled: authorization.lastPolled,
    };
    this.#byDeviceCode.set(deviceCodeHash, stored);
    this.#byUserCode.set(userCodeHash, stored);
    return authorization;
  }

  /**
   * Resolves the authorization for a device code (the value the device polls
   * with), client and user rehydrated, or `undefined` when not found.
   */
  async getByDeviceCode(
    deviceCode: string,
  ): Promise<DeviceAuthorization<App> | undefined> {
    const stored = this.#byDeviceCode.get(await sha256Hash(deviceCode));
    if (!stored) return undefined;
    return this.#hydrate(stored, deviceCode, "");
  }

  /**
   * Resolves the authorization for a user code (the value the user enters in a
   * browser), client and user rehydrated, or `undefined` when not found.
   */
  async getByUserCode(
    userCode: string,
  ): Promise<DeviceAuthorization<App> | undefined> {
    const stored = this.#byUserCode.get(await sha256Hash(userCode));
    if (!stored) return undefined;
    return this.#hydrate(stored, "", userCode);
  }

  async #findStored(
    key: DeviceAuthorizationKey,
  ): Promise<StoredDeviceAuthorization | undefined> {
    return key.kind === "deviceCode"
      ? this.#byDeviceCode.get(await sha256Hash(key.deviceCode))
      : this.#byUserCode.get(await sha256Hash(key.userCode));
  }

  async #hydrateFor(
    stored: StoredDeviceAuthorization,
    key: DeviceAuthorizationKey,
  ): Promise<DeviceAuthorization<App>> {
    const authorization =
      key.kind === "deviceCode"
        ? await this.#hydrate(stored, key.deviceCode, "")
        : await this.#hydrate(stored, "", key.userCode);
    if (!authorization) {
      throw new Error("device authorization's client or user is gone");
    }
    return authorization;
  }

  async #findPending(
    key: DeviceAuthorizationKey,
    method: string,
  ): Promise<StoredDeviceAuthorization> {
    const stored = await this.#findStored(key);
    if (!stored) {
      throw new Error(`${method}: device authorization not found`);
    }
    if (stored.authorized || stored.denied) {
      throw new Error(`${method}: device authorization already decided`);
    }
    if (isPast(stored.expiresAt, this.#clock.now())) {
      throw new Error(`${method}: device authorization expired`);
    }
    return stored;
  }

  /**
   * Marks the pending authorization granted by `user`, optionally replacing
   * its `scope`, so a subsequent device-code poll can exchange it for a token.
   * Returns the updated record. Throws when the authorization is not stored,
   * has expired, or was already approved or denied.
   */
  async approve(
    key: DeviceAuthorizationKey,
    user: App["user"],
    scope?: Scope | null,
  ): Promise<DeviceAuthorization<App>> {
    const stored = await this.#findPending(key, "approve");
    stored.authorized = true;
    stored.userId = user.id;
    if (scope !== undefined) stored.scope = scope;
    return this.#hydrateFor(stored, key);
  }

  /**
   * Marks the pending authorization denied so a subsequent poll is rejected.
   * Returns the updated record. Throws when the authorization is not stored,
   * has expired, or was already approved or denied.
   */
  async deny(key: DeviceAuthorizationKey): Promise<DeviceAuthorization<App>> {
    const stored = await this.#findPending(key, "deny");
    stored.denied = true;
    return this.#hydrateFor(stored, key);
  }

  /**
   * Records that the device just polled, storing its current `interval`, so
   * `slow_down` rate limiting can be enforced. Returns the updated record.
   * Throws when the authorization is not stored.
   */
  async updateLastPolled(
    key: DeviceAuthorizationKey,
    interval: number,
  ): Promise<DeviceAuthorization<App>> {
    const stored = await this.#findStored(key);
    if (!stored) {
      throw new Error("updateLastPolled: device authorization not found");
    }
    stored.lastPolled = new Date(this.#clock.now());
    stored.interval = interval;
    return this.#hydrateFor(stored, key);
  }

  /**
   * Removes a device authorization named by either code, dropping both its
   * device-code and user-code lookups. Resolves `true` only for the call that
   * removed a live authorization, `false` otherwise.
   */
  async revoke(key: DeviceAuthorizationKey): Promise<boolean> {
    const stored = await this.#findStored(key);
    if (!stored) return false;
    const deleted = this.#byDeviceCode.delete(stored.deviceCodeHash);
    this.#byUserCode.delete(stored.userCodeHash);
    return deleted;
  }
}
/**
 * The constructor of {@linkcode MemoryDeviceAuthorizationService}. Called without type arguments it
 * infers the client and user types from the services passed; called with
 * them it takes the one `{ client; user }` object type.
 */
export interface MemoryDeviceAuthorizationServiceConstructor {
  /**
   * Builds a {@linkcode MemoryDeviceAuthorizationService} for the application's types written out as
   * one `{ client; user }` object type.
   */
  new <App extends OAuth2Types<MemoryUserShape> = never>(
    options: MemoryDeviceAuthorizationServiceOptions<App>,
  ): MemoryDeviceAuthorizationService<App>;
  /**
   * Builds a {@linkcode MemoryDeviceAuthorizationService}, inferring the client and user types from the
   * services in `options`.
   */
  new <C extends Client, U extends MemoryUserShape>(
    options: MemoryDeviceAuthorizationServiceOptions<{ client: C; user: U }>,
  ): MemoryDeviceAuthorizationService<{ client: C; user: U }>;
  /** The prototype every {@linkcode MemoryDeviceAuthorizationService} shares. */
  // oxlint-disable-next-line typescript/no-explicit-any
  readonly prototype: MemoryDeviceAuthorizationService<any>;
}

/** In-memory `DeviceAuthorizationService` implementation. */
export const MemoryDeviceAuthorizationService: MemoryDeviceAuthorizationServiceConstructor =
  MemoryDeviceAuthorizationServiceClass;
/** A {@linkcode MemoryDeviceAuthorizationService} instance, typed for the application's `{ client; user }` types. */
export type MemoryDeviceAuthorizationService<
  App extends OAuth2Types<MemoryUserShape>,
> = MemoryDeviceAuthorizationServiceClass<App>;
