/**
 * Contract test suites for the storage DPoP (RFC 9449) relies on: a
 * {@link DpopReplayStore} spends each proof exactly once, even under
 * concurrent spends, and a {@link TokenStore} keeps a bound
 * token's `confirmation` through every read, since a store that drops it
 * turns a sender-constrained token into a bearer token.
 *
 * @example Verify a database-backed replay store
 * ```ts
 * import { runDpopReplayStoreContractTests } from "@udibo/oauth2/testing/contract";
 * import type { DpopReplayStore } from "@udibo/oauth2/server";
 *
 * declare function freshReplayStore(): Promise<DpopReplayStore>;
 *
 * runDpopReplayStoreContractTests({ makeStore: freshReplayStore });
 * ```
 *
 * @module
 */

import { type Clock, systemClock } from "../../utils/clock.ts";
import { beforeEach, describe, expect, it } from "vitest";
import type { ClientInterface } from "../../models/client.ts";
import type { ScopeInterface, BasicScope } from "../../models/scope.ts";
import type { RefreshToken } from "../../models/token.ts";
import type { DpopReplayStore } from "../../server/dpop.ts";
import type { ClientServiceInterface } from "../../server/services/client.ts";
import type { TokenStore } from "../../server/services/token.ts";
import type { UserServiceInterface } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";

/** Options for {@link runDpopReplayStoreContractTests}. */
export interface DpopReplayStoreContractOptions {
  /** Returns a fresh, empty store for each test. */
  makeStore(): Promise<DpopReplayStore> | DpopReplayStore;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

/**
 * Registers the {@link DpopReplayStore} contract: one key spends once until
 * it expires, keys are independent, and of concurrent spends of one key
 * exactly one succeeds.
 */
export function runDpopReplayStoreContractTests(
  options: DpopReplayStoreContractOptions,
): void {
  const clock = options.clock ?? systemClock;
  describe(options.describeName ?? "DpopReplayStore contract", () => {
    let store: DpopReplayStore;
    const later = (): Date => new Date(clock.now() + 60_000);

    beforeEach(async () => {
      store = await options.makeStore();
    });

    it("spends a key once [contract:dpop-replay-store/spends-key-once]", async () => {
      expect(await store.spend("jkt:jti-1", later())).toBe(true);
      expect(await store.spend("jkt:jti-1", later())).toBe(false);
    });

    it("spends distinct keys independently [contract:dpop-replay-store/spends-distinct-keys-independently]", async () => {
      expect(await store.spend("jkt:jti-1", later())).toBe(true);
      expect(await store.spend("jkt:jti-2", later())).toBe(true);
      expect(await store.spend("other:jti-1", later())).toBe(true);
    });

    it("lets exactly one of concurrent spends of one key succeed [contract:dpop-replay-store/lets-exactly-concurrent-spends-key]", async () => {
      const results = await Promise.all(
        Array.from({ length: 16 }, () => store.spend("jkt:race", later())),
      );
      expect(results.filter(Boolean)).toHaveLength(1);
    });

    it("spends a key again once its record has expired [contract:dpop-replay-store/spends-key-again-once-record]", async () => {
      expect(
        await store.spend("jkt:expired", new Date(clock.now() - 1_000)),
      ).toBe(true);
      expect(await store.spend("jkt:expired", later())).toBe(true);
    });
  });
}

/** Options for {@link runDpopTokenStorageContractTests}. */
export interface DpopTokenStorageContractOptions<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends ScopeInterface = BasicScope,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserServiceInterface<U>;
        clientService: ClientServiceInterface<C, U>;
        tokenService: TokenStore<C, U, S>;
      }>
    | {
        userService: UserServiceInterface<U>;
        clientService: ClientServiceInterface<C, U>;
        tokenService: TokenStore<C, U, S>;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserServiceInterface<U>,
    user: U,
    password: string,
  ): Promise<void>;
  /** Persists a client into the client service under test. */
  addClient(service: ClientServiceInterface<C, U>, client: C): Promise<void>;
  /** Builds the user fixture. Defaults to `{ id: "dpop-user", username: "dpop-user" }`. */
  makeUser?(): U;
  /** Builds the client fixture. Defaults to `{ id: "dpop-client" }`. */
  makeClient?(): C;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

/**
 * Registers the DPoP token storage contract: `confirmation` survives `save`,
 * `getToken` and `getRefreshToken`, and a token saved without one reads back
 * without one.
 *
 * @example
 * ```ts
 * import {
 *   MemoryClientService,
 *   MemoryTokenStore,
 *   MemoryUserService,
 * } from "@udibo/oauth2/testing";
 * import { runDpopTokenStorageContractTests } from "@udibo/oauth2/testing/contract";
 * import type { ClientInterface } from "@udibo/oauth2/server";
 *
 * type User = { id: string; username: string };
 *
 * runDpopTokenStorageContractTests<ClientInterface, User>({
 *   makeServices: () => {
 *     const userService = new MemoryUserService<User>();
 *     const clientService = new MemoryClientService<ClientInterface, User>({
 *       userService,
 *     });
 *     const tokenService = new MemoryTokenStore<ClientInterface, User>({
 *       clientService,
 *       userService,
 *     });
 *     return { userService, clientService, tokenService };
 *   },
 *   addUser: (service, user, password) =>
 *     (service as MemoryUserService<User>).add(user, password),
 *   addClient: (service, client) =>
 *     (service as MemoryClientService<ClientInterface, User>).add(client),
 * });
 * ```
 */
export function runDpopTokenStorageContractTests<
  C extends ClientInterface,
  U extends MemoryUserShape,
  S extends ScopeInterface = BasicScope,
>(options: DpopTokenStorageContractOptions<C, U, S>): void {
  const clock = options.clock ?? systemClock;
  const makeUser =
    options.makeUser ??
    (() => ({ id: "dpop-user", username: "dpop-user" }) as U);
  const makeClient = options.makeClient ?? (() => ({ id: "dpop-client" }) as C);

  describe(options.describeName ?? "DPoP token storage contract", () => {
    let tokenService: TokenStore<C, U, S>;
    let user: U;
    let client: C;

    beforeEach(async () => {
      const services = await options.makeServices();
      tokenService = services.tokenService;
      user = makeUser();
      client = makeClient();
      await options.addUser(services.userService, user, "password");
      await options.addClient(services.clientService, client);
    });

    async function save(jkt?: string): Promise<RefreshToken<C, U, S>> {
      const token: RefreshToken<C, U, S> = {
        accessToken: crypto.randomUUID(),
        accessTokenExpiresAt: new Date(clock.now() + 3_600_000),
        refreshToken: crypto.randomUUID(),
        refreshTokenExpiresAt: new Date(clock.now() + 3_600_000),
        client,
        user,
        ...(jkt ? { confirmation: { jkt } } : {}),
      };
      await tokenService.saveRefreshToken(token);
      return token;
    }

    it("keeps a bound token's confirmation through every read [contract:dpop-token-storage/keeps-bound-tokens-confirmation-through]", async () => {
      const jkt = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
      const token = await save(jkt);

      expect(
        (await tokenService.getToken(token.accessToken))?.confirmation,
      ).toEqual({ jkt });
      expect(
        (await tokenService.getRefreshToken(token.refreshToken))?.confirmation,
      ).toEqual({ jkt });
    });

    it("reads a token saved without a confirmation back without one [contract:dpop-token-storage/reads-token-saved-without-confirmation]", async () => {
      const token = await save();

      expect(
        (await tokenService.getToken(token.accessToken))?.confirmation,
      ).toBeUndefined();
    });
  });
}
