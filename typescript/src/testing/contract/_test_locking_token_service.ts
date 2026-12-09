import type { CodeExchange } from "../../server/services/token.ts";
import type { OAuth2Types } from "../../models/types.ts";
import type { Scope } from "../../models/scope.ts";
import type { RefreshToken, Token } from "../../models/token.ts";
import type {
  ScopeDecision,
  TokenTypeHint,
} from "../../server/services/token.ts";
import type { MemoryUserShape } from "../services.ts";
import type {
  RotationTokenStore,
  TokenRotationBarriers,
} from "./token-rotation.ts";

type AnyToken<App extends OAuth2Types> = Token<App> | RefreshToken<App>;

/**
 * A token store shaped like a database-backed one: `rotate` awaits between its
 * claim and its insert, both become visible only when it commits, and
 * `rotate` and `revokeFamily` serialize on a per-family lock instead of a
 * revoked-family marker. It proves that `runTokenRotationContractTests`
 * holds a rotation where such a store needs it held. Given `familyIdFormat`,
 * it throws on a family id outside it, as a typed column would.
 */
export class LockingTokenService<
  App extends OAuth2Types<MemoryUserShape>,
> implements RotationTokenStore<App> {
  accessTokenLifetime = 3600;
  refreshTokenLifetime = 1_209_600;
  readonly #barriers: TokenRotationBarriers;
  readonly #byAccess = new Map<string, AnyToken<App>>();
  readonly #byRefresh = new Map<string, RefreshToken<App>>();
  readonly #revoked = new Map<string, RefreshToken<App>>();
  readonly #byCode = new Map<string, Set<string>>();
  readonly #codeClients = new Map<string, string>();
  readonly #codeVerifierHashes = new Map<string, string | undefined>();
  readonly #codeFamilies = new Map<string, Set<string>>();
  readonly #locks = new Map<string, Promise<void>>();
  readonly #familyIdFormat: RegExp | undefined;
  readonly #revokeByUserLocksFamilies: boolean;
  readonly #tombstoneAfterInsert: boolean;

  constructor(
    barriers: TokenRotationBarriers,
    options: {
      familyIdFormat?: RegExp;
      revokeByUserLocksFamilies?: boolean;
      tombstoneAfterInsert?: boolean;
    } = {},
  ) {
    this.#barriers = barriers;
    this.#familyIdFormat = options.familyIdFormat;
    this.#revokeByUserLocksFamilies = options.revokeByUserLocksFamilies ?? true;
    this.#tombstoneAfterInsert = options.tombstoneAfterInsert ?? false;
  }

  protected checkFamilyId(familyId: string | undefined): void {
    if (
      familyId !== undefined &&
      this.#familyIdFormat &&
      !this.#familyIdFormat.test(familyId)
    ) {
      throw new TypeError(`invalid input syntax for family id: "${familyId}"`);
    }
  }

  acceptedScope(
    _client: App["client"],
    _user: App["user"] | undefined,
    _scope?: Scope | null,
  ): Promise<ScopeDecision> {
    return Promise.resolve({ kind: "accept" });
  }

  generateAccessToken(): Promise<string> {
    return Promise.resolve(crypto.randomUUID());
  }

  generateRefreshToken(): Promise<string> {
    return Promise.resolve(crypto.randomUUID());
  }

  accessTokenExpiresAt(): Promise<Date> {
    return Promise.resolve(
      new Date(Date.now() + this.accessTokenLifetime * 1000),
    );
  }

  refreshTokenExpiresAt(): Promise<Date> {
    return Promise.resolve(
      new Date(Date.now() + this.refreshTokenLifetime * 1000),
    );
  }

  refreshTokenFamilyExpiresAt(): Promise<Date | undefined> {
    return Promise.resolve(undefined);
  }

  getToken(accessToken: string): Promise<Token<App> | undefined> {
    const token = this.#byAccess.get(accessToken);
    return Promise.resolve(token && { ...token });
  }

  getRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<App> | undefined> {
    const token = this.#byRefresh.get(refreshToken);
    return Promise.resolve(token && { ...token });
  }

  getRevokedRefreshToken(
    refreshToken: string,
  ): Promise<RefreshToken<App> | undefined> {
    const token = this.#revoked.get(refreshToken);
    return Promise.resolve(token && { ...token });
  }

  save(token: Token<App> & { refreshToken?: undefined }): Promise<Token<App>> {
    this.#insert({ ...token });
    return Promise.resolve(token);
  }

  saveRefreshToken(token: RefreshToken<App>): Promise<RefreshToken<App>> {
    this.checkFamilyId(token.familyId);
    this.#insert({ ...token });
    return Promise.resolve(token);
  }

  async revoke(value: string, tokenType: TokenTypeHint): Promise<boolean> {
    const find = (): AnyToken<App> | undefined =>
      tokenType === "refresh_token"
        ? this.#byRefresh.get(value)
        : this.#byAccess.get(value);
    const seen = find();
    if (!seen) return false;
    const familyId = "familyId" in seen ? seen.familyId : undefined;
    return await this.#withFamilyLock(familyId, () => {
      const found = find();
      if (!found) return Promise.resolve(false);
      this.#remove(found);
      return Promise.resolve(true);
    });
  }

  protected claimRotated(token: RefreshToken<App>): Promise<boolean> {
    const found = this.#byRefresh.get(token.refreshToken.expose());
    if (!found) return Promise.resolve(false);
    this.#remove(found, new Date());
    return Promise.resolve(true);
  }

  rotate(
    current: RefreshToken<App>,
    next: RefreshToken<App>,
  ): Promise<RefreshToken<App> | undefined> {
    this.checkFamilyId(current.familyId);
    this.checkFamilyId(next.familyId);
    return this.#withFamilyLock(current.familyId, async () => {
      const parent = this.#byRefresh.get(current.refreshToken.expose());
      if (!parent) return undefined;
      const successor = { ...next };
      if (this.#tombstoneAfterInsert) {
        this.#byAccess.delete(parent.accessToken.expose());
        this.#byRefresh.delete(parent.refreshToken.expose());
      }
      try {
        await this.#barriers.afterClaim();
      } catch (error) {
        if (this.#tombstoneAfterInsert) this.#insert(parent);
        throw error;
      }
      this.#remove(parent, new Date());
      this.#insert(successor);
      return next;
    });
  }

  isWithinReplayGrace(
    tombstone: RefreshToken<App>,
    graceSeconds: number,
  ): Promise<boolean> {
    const rotatedAt = this.#revoked.get(
      tombstone.refreshToken.expose(),
    )?.rotatedAt;
    return Promise.resolve(
      rotatedAt !== undefined &&
        Date.now() - rotatedAt.getTime() <= graceSeconds * 1000,
    );
  }

  exchangeCode(): Promise<CodeExchange<Token<App>>> {
    return Promise.reject(
      new Error("LockingTokenService does not exchange authorization codes"),
    );
  }

  revokeFamily(familyId: string): Promise<boolean> {
    this.checkFamilyId(familyId);
    return this.#withFamilyLock(familyId, () => {
      let revoked = false;
      for (const token of [...this.#byRefresh.values()]) {
        if (token.familyId === familyId) {
          this.#remove(token);
          revoked = true;
        }
      }
      return Promise.resolve(revoked);
    });
  }

  async revokeByUser(userId: string): Promise<boolean> {
    let revoked = false;
    if (this.#revokeByUserLocksFamilies) {
      const families = new Set<string>();
      for (const token of [
        ...this.#byRefresh.values(),
        ...this.#revoked.values(),
      ]) {
        if (token.user?.id === userId && token.familyId) {
          families.add(token.familyId);
        }
      }
      for (const familyId of families) {
        if (await this.revokeFamily(familyId)) revoked = true;
      }
    }
    for (const token of [...this.#byAccess.values()]) {
      if (token.user?.id === userId) {
        this.#remove(token);
        revoked = true;
      }
    }
    return revoked;
  }

  hasLiveRefreshToken(familyId: string): Promise<boolean> {
    this.checkFamilyId(familyId);
    const now = Date.now();
    return Promise.resolve(
      [...this.#byRefresh.values()].some(
        (token) =>
          token.familyId === familyId &&
          (!token.refreshTokenExpiresAt ||
            token.refreshTokenExpiresAt.getTime() > now),
      ),
    );
  }

  async revokeCode(
    code: string,
    client?: App["client"],
    codeVerifierHash?: string,
  ): Promise<boolean> {
    const accessTokens = this.#byCode.get(code);
    if (client && this.#codeClients.get(code) !== client.id.toString()) {
      return false;
    }
    if (
      codeVerifierHash !== undefined &&
      this.#codeVerifierHashes.get(code) !== codeVerifierHash
    ) {
      return false;
    }
    if (!accessTokens?.size) return false;
    for (const familyId of this.#codeFamilies.get(code) ?? []) {
      await this.revokeFamily(familyId);
    }
    for (const accessToken of accessTokens) {
      const found = this.#byAccess.get(accessToken);
      if (found) this.#remove(found);
    }
    this.#byCode.delete(code);
    this.#codeFamilies.delete(code);
    return true;
  }

  #insert(token: AnyToken<App>): void {
    this.#byAccess.set(token.accessToken.expose(), token);
    if ("refreshToken" in token)
      this.#byRefresh.set(token.refreshToken.expose(), token);
    if (token.code) {
      const bucket = this.#byCode.get(token.code.expose()) ?? new Set();
      bucket.add(token.accessToken.expose());
      this.#byCode.set(token.code.expose(), bucket);
      this.#codeClients.set(token.code.expose(), token.client.id.toString());
      this.#codeVerifierHashes.set(token.code.expose(), token.codeVerifierHash);
      if ("refreshToken" in token && token.familyId) {
        const families =
          this.#codeFamilies.get(token.code.expose()) ?? new Set();
        families.add(token.familyId);
        this.#codeFamilies.set(token.code.expose(), families);
      }
    }
  }

  #remove(token: AnyToken<App>, rotatedAt?: Date): void {
    this.#byAccess.delete(token.accessToken.expose());
    if ("refreshToken" in token) {
      this.#byRefresh.delete(token.refreshToken.expose());
      this.#revoked.set(token.refreshToken.expose(), { ...token, rotatedAt });
    }
  }

  async #withFamilyLock<T>(
    familyId: string | undefined,
    critical: () => Promise<T>,
  ): Promise<T> {
    if (familyId === undefined) return await critical();
    const previous = this.#locks.get(familyId) ?? Promise.resolve();
    const released = Promise.withResolvers<void>();
    const tail = previous.then(() => released.promise);
    this.#locks.set(familyId, tail);
    await previous;
    try {
      return await critical();
    } finally {
      released.resolve();
      if (this.#locks.get(familyId) === tail) this.#locks.delete(familyId);
    }
  }
}
