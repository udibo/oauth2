/**
 * Contract test suite for {@link RefreshTokenStore.rotate} and its
 * linearizability with {@link RefreshTokenStore.revokeFamily}.
 *
 * `runTokenStoreContractTests` checks what one caller sees. This suite
 * checks what concurrent callers see: two rotations of one refresh token, a
 * family revocation racing a rotation, a replay racing a refresh through the
 * refresh grant, a rotation in an unrelated family, and a rotation whose
 * insert fails. Each case asserts the store's end state, the live tokens of
 * the family, not only the value each call resolved.
 *
 * The store under test awaits {@link TokenRotationBarriers.afterClaim} inside
 * `rotate`, between its claim and its insert, so the suite can hold a rotation
 * there and race the other call against it; a store that never reaches the
 * barrier fails every held case. Only a store whose `rotate` never awaits
 * between its claim and its insert, such as `MemoryTokenStore`, opts out with
 * `rotateAwaitsBarrier: false`; the suite then runs those schedules as
 * overlapping calls.
 *
 * @module
 */

import "../_secret-equality.ts";
import { Secret } from "../../models/secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { OAuth2Types } from "../../models/types.ts";
import { assert, beforeEach, describe, expect, it } from "vitest";
import { InvalidGrantError } from "../../errors.ts";
import type { Client } from "../../models/client.ts";
import type { RefreshToken } from "../../models/token.ts";
import { RefreshTokenGrant } from "../../server/grants/refresh-token.ts";
import type {
  RefreshTokenGrantServices,
  TokenReuseEvent,
} from "../../server/grants/refresh-token.ts";
import type { ClientService } from "../../server/services/client.ts";
import {
  type AuthorizationCodeTokenStore,
  defaultTokenPolicy,
  opaqueTokenGenerator,
  type RefreshTokenStore,
  type TokenGenerator,
} from "../../server/services/token.ts";
import type { UserService } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/**
 * The point inside a store's {@linkcode RefreshTokenStore.rotate} at which
 * {@link runTokenRotationContractTests} holds a rotation. Wire it into a test
 * build of the store.
 */
export interface TokenRotationBarriers {
  /**
   * Await this inside `rotate` after claiming `current` and before persisting
   * `next`, still inside the atomic step: within the transaction and holding
   * the family's lock. When it rejects, fail the rotation as a failed insert
   * would: leave `current` live, persist nothing, and reject or resolve
   * `undefined`.
   */
  afterClaim(): Promise<void>;
}

/**
 * A token service that rotates refresh tokens and revokes by authorization
 * code: the one {@link runTokenRotationContractTests} checks.
 */
export type RotationTokenStore<App extends OAuth2Types> =
  RefreshTokenStore<App> & AuthorizationCodeTokenStore<App>;

/** Services built for each case of {@link runTokenRotationContractTests}. */
export interface TokenRotationContractServices<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** The user service the token service hydrates users from. */
  userService: UserService<App["user"]>;
  /** The client service the token service hydrates clients from. */
  clientService: ClientService<App>;
  /** The token service under test. It must implement `rotate`. */
  tokenService: RotationTokenStore<App>;
}

/** Options for {@link runTokenRotationContractTests}. */
export interface TokenRotationContractOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /**
   * Returns fresh services for each case, with `rotate` awaiting
   * `barriers.afterClaim()` between its claim and its insert. A store that
   * sets `rotateAwaitsBarrier: false` ignores `barriers`.
   */
  makeServices(
    barriers: TokenRotationBarriers,
  ):
    | Promise<TokenRotationContractServices<App>>
    | TokenRotationContractServices<App>;
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserService<App["user"]>,
    user: App["user"],
    password: string,
  ): Promise<void>;
  /** Persists a client into the client service under test. */
  addClient(service: ClientService<App>, client: App["client"]): Promise<void>;
  /** Builds a distinct user fixture for the given sequence number. Defaults to a minimal `{ id, username }` shape. */
  makeUser?(seq: number): App["user"];
  /** Builds a distinct client fixture for the given sequence number. Defaults to a client granting `authorization_code` and `refresh_token`. */
  makeClient?(seq: number): App["client"];
  /**
   * Whether `rotate` awaits `barriers.afterClaim()`. Defaults to `true`: the
   * suite holds a rotation between its claim and its insert while it runs a
   * family revocation, a second rotation, a replayed refresh, or a rotation in
   * another family, and fails the insert there. Set `false` only when
   * `rotate` never awaits between its claim and its insert, as in
   * `MemoryTokenStore`; the suite then runs those schedules as overlapping
   * calls, which cannot reach a gap inside `rotate`.
   */
  rotateAwaitsBarrier?: boolean;
  /**
   * Milliseconds the suite lets a call run against a held rotation before it
   * releases the rotation; a call that has not settled by then is taken to
   * be waiting on it. Defaults to 100.
   * The suite cannot see a call blocked inside your store, so it waits
   * this long and releases early only when the call settles. A store whose
   * call needs longer than this to reach its lock or its read gets released
   * before the call lands, and passes the case even without a lock: raise
   * it well above that latency for a store backed by a remote database.
   */
  blockedAfterMs?: number;
  /**
   * Returns a new rotation-family id the store accepts as a
   * {@linkcode RefreshToken.familyId}, distinct on every call. Each case calls
   * it for the two families it uses. Set it when the store keeps family ids in
   * a format other than a UUID. Defaults to `crypto.randomUUID()`.
   */
  makeFamilyId?(): string;
  /**
   * For a durable store that several processes share, opens a new handle
   * onto the backing store this test's `makeServices` set up: the whole
   * service set again, each with its own connection, as a fresh worker would
   * build it. The suite then checks that a refresh token saved through one
   * handle can be rotated after that handle closes, and that several other
   * handles rotating it at once give it exactly one successor. Leave it out
   * for an in-memory store; the suite registers an ignored case naming what
   * is not covered.
   *
   * The suite opens up to 8 handles at once, so size a test pool for
   * that many connections. The race case starts its calls on one event
   * loop, so it only tests a driver that yields during the call; a
   * synchronous driver needs its own multi-process test. A passing run
   * without `openHandle` has not checked cross-connection behaviour.
   */
  openHandle?(
    services: TokenRotationContractServices<App>,
  ):
    | Promise<TokenRotationContractServices<App>>
    | TokenRotationContractServices<App>;
  /**
   * Closes a handle {@linkcode TokenRotationContractOptions.openHandle}
   * opened, releasing its connections, even when the test fails. Defaults to
   * doing nothing.
   */
  closeHandle?(
    services: TokenRotationContractServices<App>,
  ): Promise<void> | void;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
}

interface Hold {
  reached: PromiseWithResolvers<void>;
  release: PromiseWithResolvers<void>;
}

type Settled<T> = PromiseSettledResult<Awaited<T>>;

const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;
const defaultMakeClient = <C extends Client>(seq: number): C =>
  ({
    id: `client-${seq}`,
    grants: ["authorization_code", "refresh_token"],
  }) as C;

async function settledWithin<T>(
  promise: Promise<T>,
  ms: number,
): Promise<boolean> {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const timeout = new Promise<false>((resolve) => {
    timer = setTimeout(() => resolve(false), ms);
  });
  try {
    return await Promise.race([
      promise.then(
        () => true,
        () => true,
      ),
      timeout,
    ]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs the rotation contract suite: concurrent schedules of
 * {@linkcode RefreshTokenStore.rotate} against itself, against
 * {@linkcode RefreshTokenStore.revokeFamily}, and through the refresh
 * grant. The service must implement `rotate`, `revokeFamily` and
 * `getRevokedRefreshToken`.
 */
export function runTokenRotationContractTests<
  App extends OAuth2Types<MemoryUserShape>,
>(options: TokenRotationContractOptions<App>): void {
  const clock = options.clock ?? systemClock;
  const makeUser = options.makeUser ?? defaultMakeUser<App["user"]>;
  const makeClient = options.makeClient ?? defaultMakeClient<App["client"]>;
  const pausable = options.rotateAwaitsBarrier ?? true;
  const blockedAfterMs = options.blockedAfterMs ?? 100;
  const makeFamilyId = options.makeFamilyId ?? (() => crypto.randomUUID());

  describe(options.describeName ?? "TokenStore.rotate contract", () => {
    let clientService: ClientService<App>;
    let tokenService: RotationTokenStore<App>;
    let user: App["user"];
    let client: App["client"];
    let armed: Hold | undefined;
    let family: string;
    let otherFamily: string;

    const barriers: TokenRotationBarriers = {
      async afterClaim() {
        const hold = armed;
        if (!hold) return;
        armed = undefined;
        hold.reached.resolve();
        await hold.release.promise;
      },
    };

    let services: TokenRotationContractServices<App>;

    beforeEach(async () => {
      armed = undefined;
      family = makeFamilyId();
      otherFamily = makeFamilyId();
      services = await options.makeServices(barriers);
      clientService = services.clientService;
      tokenService = services.tokenService;
      user = makeUser(1);
      client = makeClient(1);
      await options.addUser(services.userService, user, "pw");
      await options.addClient(clientService, client);
    });

    function rotate(
      current: RefreshToken<App>,
      next: RefreshToken<App>,
    ): Promise<RefreshToken<App> | undefined> {
      return tokenService.rotate(current, next);
    }

    async function member(familyId: string): Promise<RefreshToken<App>> {
      return {
        accessToken: new Secret(crypto.randomUUID()),
        accessTokenExpiresAt: new Date(clock.now() + 60_000),
        refreshToken: new Secret(crypto.randomUUID()),
        refreshTokenExpiresAt: new Date(clock.now() + 600_000),
        familyId,
        familyCreatedAt: new Date(clock.now() - 60_000),
        client,
        user,
      };
    }

    async function savedMember(familyId: string): Promise<RefreshToken<App>> {
      const token = await member(familyId);
      await tokenService.saveRefreshToken(token);
      return token;
    }

    async function live(
      tokens: RefreshToken<App>[],
    ): Promise<RefreshToken<App>[]> {
      const found: RefreshToken<App>[] = [];
      for (const token of tokens) {
        if (
          (await tokenService.getRefreshToken(token.refreshToken.expose())) ||
          (await tokenService.getToken(token.accessToken.expose()))
        ) {
          found.push(token);
        }
      }
      return found;
    }

    async function liveOf(refreshTokens: string[]): Promise<Secret[]> {
      const found: Secret[] = [];
      for (const refreshToken of refreshTokens) {
        if (await tokenService.getRefreshToken(refreshToken)) {
          found.push(new Secret(refreshToken));
        }
      }
      return found;
    }

    function arm(): Hold {
      const hold: Hold = {
        reached: Promise.withResolvers<void>(),
        release: Promise.withResolvers<void>(),
      };
      armed = hold;
      return hold;
    }

    async function untilHeld<T>(
      hold: Pick<Hold, "reached">,
      rotation: Promise<T>,
      unheld = "rotate settled without awaiting barriers.afterClaim; wire " +
        "the barrier into rotate between its claim and its insert, or, " +
        "only if rotate never awaits between them, set " +
        "rotateAwaitsBarrier: false",
    ): Promise<void> {
      const outcome = await Promise.race([
        hold.reached.promise.then(() => "held" as const),
        rotation.then(
          () => "settled" as const,
          () => "settled" as const,
        ),
      ]);
      assert(outcome === "held", unheld);
    }

    /**
     * Runs `during` while `rotate(current, next)` is held after its claim,
     * or, for a store that cannot be held, while the rotation is in flight.
     */
    async function whileRotating<T>(
      current: RefreshToken<App>,
      next: RefreshToken<App>,
      during: () => Promise<T>,
    ): Promise<[Settled<RefreshToken<App> | undefined>, Settled<T>]> {
      if (!pausable) {
        const rotation = rotate(current, next);
        const other = during();
        return await Promise.all([
          Promise.allSettled([rotation]).then(([r]) => r),
          Promise.allSettled([other]).then(([o]) => o),
        ]);
      }
      const hold = arm();
      const rotation = rotate(current, next);
      await untilHeld(hold, rotation);
      const other = during();
      await settledWithin(other, blockedAfterMs);
      hold.release.resolve();
      return await Promise.all([
        Promise.allSettled([rotation]).then(([r]) => r),
        Promise.allSettled([other]).then(([o]) => o),
      ]);
    }

    /**
     * Wraps the token store to run `beforeRotate` before each `rotate`
     * reaches it, and pairs it with a generator that records every refresh
     * token the grant generates.
     */
    function observe(beforeRotate?: () => Promise<void>): {
      observed: RotationTokenStore<App>;
      tokenGenerator: TokenGenerator<App>;
      issued: string[];
    } {
      const issued: string[] = [];
      const opaque = opaqueTokenGenerator<App>();
      const tokenGenerator: TokenGenerator<App> = {
        generateAccessToken: (request) => opaque.generateAccessToken(request),
        generateRefreshToken: async (request) => {
          const value = await opaque.generateRefreshToken(request);
          issued.push(Secret.from(value).expose());
          return value;
        },
      };
      const observed = new Proxy(tokenService, {
        get(target, prop) {
          if (prop === "rotate" && beforeRotate) {
            return async (
              current: RefreshToken<App>,
              next: RefreshToken<App>,
            ) => {
              await beforeRotate();
              return await rotate(current, next);
            };
          }
          const value = Reflect.get(target, prop, target);
          return typeof value === "function" ? value.bind(target) : value;
        },
      });
      return { observed, tokenGenerator, issued };
    }

    const grantServices = new WeakMap<
      RefreshTokenGrant<App>,
      RefreshTokenGrantServices<App>
    >();

    function refreshGrant(
      service: RotationTokenStore<App>,
      tokenGenerator: TokenGenerator<App>,
      reuseEvents: TokenReuseEvent<App>[],
    ): RefreshTokenGrant<App> {
      const grant = new RefreshTokenGrant<App>({
        onTokenReuse: (event) => {
          reuseEvents.push(event);
        },
      });
      grantServices.set(grant, {
        clientService,
        tokenService: service,
        tokenPolicy: defaultTokenPolicy(),
        tokenGenerator,
      });
      return grant;
    }

    function refresh(
      grant: RefreshTokenGrant<App>,
      refreshToken: string,
    ): Promise<RefreshToken<App>> {
      const body = new FormData();
      body.set("grant_type", "refresh_token");
      body.set("refresh_token", refreshToken);
      return grant.token(
        {
          request: new Request("https://as.test/token", { method: "POST" }),
          body,
        },
        grantServices.get(grant)!,
        { client, method: "none" },
      );
    }

    it("refuses to rotate a member of a family revoked before it began [contract:token-rotation/refuses-rotate-member-family-revoked]", async () => {
      const parent = await savedMember(family);
      const next = await member(family);
      await tokenService.revokeFamily!(family);

      expect(await rotate(parent, next)).toBe(undefined);
      expect(
        await live([parent, next]),
        "a rotation that starts after its family was revoked must not " +
          "give the family a live member again",
      ).toStrictEqual([]);
    });

    it("leaves no live member when the family is revoked while a rotation is in flight [contract:token-rotation/leaves-no-live-member-family]", async () => {
      const parent = await savedMember(family);
      const next = await member(family);

      const [rotated, revoked] = await whileRotating(parent, next, () =>
        tokenService.revokeFamily!(family),
      );

      assert(revoked.status === "fulfilled");
      assert(rotated.status === "fulfilled");
      expect([undefined, next.refreshToken]).toContain(
        rotated.value?.refreshToken,
      );
      expect(
        await live([parent, next]),
        "revokeFamily must wait for a rotation holding the family, or the " +
          "successor that rotation commits afterwards stays live in a " +
          "family the server revoked",
      ).toStrictEqual([]);
    });

    it("leaves no live member when the code that issued the family is replayed while a rotation is in flight [contract:token-rotation/leaves-no-live-member-code]", async () => {
      const code = "replayed-while-rotating";
      const parent = { ...(await member(family)), code: new Secret(code) };
      await tokenService.saveRefreshToken(parent);
      const next = await member(family);

      const [rotated, revoked] = await whileRotating(parent, next, () =>
        tokenService.revokeCode(code, client),
      );

      assert(revoked.status === "fulfilled");
      assert(rotated.status === "fulfilled");
      expect([undefined, next.refreshToken]).toContain(
        rotated.value?.refreshToken,
      );
      expect(
        await live([parent, next]),
        "revokeCode must revoke the code's families as revokeFamily does, " +
          "waiting for a rotation holding one, or the successor that " +
          "rotation commits afterwards stays live after the code's replay",
      ).toStrictEqual([]);
    });

    it("leaves no live member when the user's tokens are revoked while a rotation is in flight [contract:token-rotation/leaves-no-live-member-users]", async () => {
      const parent = await savedMember(family);
      const next = await member(family);

      const [rotated, revoked] = await whileRotating(parent, next, () =>
        tokenService.revokeByUser!(user.id),
      );

      assert(revoked.status === "fulfilled");
      assert(rotated.status === "fulfilled");
      expect([undefined, next.refreshToken]).toContain(
        rotated.value?.refreshToken,
      );
      expect(
        await live([parent, next]),
        "revokeByUser must revoke each of the user's families as " +
          "revokeFamily does, waiting for a rotation holding one, or the " +
          "successor that rotation commits afterwards stays live after " +
          "the user's tokens were revoked",
      ).toStrictEqual([]);
    });

    it("leaves no live member when the rotated-out token is revoked while its rotation is in flight [contract:token-rotation/leaves-no-live-member-revoke]", async () => {
      const parent = await savedMember(family);
      const next = await member(family);

      const [rotated, revoked] = await whileRotating(parent, next, async () => {
        const value = parent.refreshToken.expose();
        if (await tokenService.revoke(value, "refresh_token")) return;
        const tombstone = await tokenService.getRevokedRefreshToken!(value);
        if (tombstone?.rotatedAt && tombstone.familyId) {
          await tokenService.revokeFamily!(tombstone.familyId);
        }
      });

      assert(revoked.status === "fulfilled");
      assert(rotated.status === "fulfilled");
      expect([undefined, next.refreshToken]).toContain(
        rotated.value?.refreshToken,
      );
      expect(
        await live([parent, next]),
        "revoke must either remove the token before a rotation claims it " +
          "or answer false once the rotation's tombstone, with rotatedAt " +
          "and its family, is visible to getRevokedRefreshToken, or the " +
          "revocation endpoint cannot reach the family and the successor " +
          "stays live after the sign-out",
      ).toStrictEqual([]);
    });

    it("revokes the successor of a rotation that committed before the family was revoked [contract:token-rotation/revokes-successor-rotation-committed-before]", async () => {
      const parent = await savedMember(family);
      const next = await member(family);
      expect((await rotate(parent, next))?.refreshToken).toBe(
        next.refreshToken,
      );

      expect(await tokenService.revokeFamily!(family)).toBe(true);
      expect(await live([parent, next])).toStrictEqual([]);
    });

    it("gives concurrent rotations of one refresh token exactly one successor [contract:token-rotation/gives-concurrent-rotations-refresh-token]", async () => {
      const parent = await savedMember(family);
      const successors = await race(() => member(family));

      const results = await race((caller) =>
        rotate(parent, successors[caller]),
      );

      expect(
        results.filter((result) => result !== undefined).length,
        "rotate must claim its parent once, however many callers race",
      ).toBe(1);
      expect(await live([parent, ...successors])).toHaveLength(1);
    });

    it("refuses a second rotation that starts while the first is held after its claim [contract:token-rotation/refuses-second-rotation-starts-first]", async ({
      skip,
    }) => {
      skip(!pausable, "rotate cannot be held (rotateAwaitsBarrier: false)");
      const parent = await savedMember(family);
      const first = await member(family);
      const second = await member(family);

      const [held, racing] = await whileRotating(parent, first, () =>
        rotate(parent, second),
      );

      assert(held.status === "fulfilled" && racing.status === "fulfilled");
      expect(held.value?.refreshToken).toBe(first.refreshToken);
      expect(racing.value).toBe(undefined);
      expect(await live([parent, first, second])).toStrictEqual([first]);
    });

    it("answers a refresh that loses the claim to a concurrent one with invalid_grant, keeping the winner's successor [contract:token-rotation/answers-refresh-loses-claim-concurrent]", async () => {
      const parent = await savedMember(family);
      const held = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      let rotations = 0;
      const { observed, tokenGenerator, issued } = observe(async () => {
        if (rotations++ === 0) {
          held.resolve();
          await release.promise;
        }
      });
      const reuseEvents: TokenReuseEvent<App>[] = [];
      const grant = refreshGrant(observed, tokenGenerator, reuseEvents);

      const first = refresh(grant, parent.refreshToken.expose());
      await untilHeld(
        { reached: held },
        first,
        "the refresh grant settled without calling rotate",
      );
      const second = await refresh(grant, parent.refreshToken.expose());
      release.resolve();
      const firstOutcome = await Promise.allSettled([first]);

      assert(firstOutcome[0].status === "rejected");
      expect(firstOutcome[0].reason).toBeInstanceOf(InvalidGrantError);
      expect(
        reuseEvents,
        "losing the claim is a race, not a replay of a rotated-out token",
      ).toStrictEqual([]);
      const liveRefreshTokens = await liveOf([
        parent.refreshToken.expose(),
        ...issued,
      ]);
      expect(liveRefreshTokens).toStrictEqual([second.refreshToken]);
    });

    it("answers a replay that arrives while a rotation is held after its claim with invalid_grant, without revoking the family [contract:token-rotation/answers-replay-arrives-rotation-held]", async ({
      skip,
    }) => {
      skip(!pausable, "rotate cannot be held (rotateAwaitsBarrier: false)");
      const parent = await savedMember(family);
      const { observed, tokenGenerator, issued } = observe();
      const reuseEvents: TokenReuseEvent<App>[] = [];
      const grant = refreshGrant(observed, tokenGenerator, reuseEvents);

      const hold = arm();
      const first = refresh(grant, parent.refreshToken.expose());
      await untilHeld(hold, first);
      const replay = refresh(grant, parent.refreshToken.expose());
      await settledWithin(replay, blockedAfterMs);
      hold.release.resolve();
      const [firstOutcome, replayOutcome] = await Promise.allSettled([
        first,
        replay,
      ]);

      assert(firstOutcome.status === "fulfilled");
      assert(replayOutcome.status === "rejected");
      expect(replayOutcome.reason).toBeInstanceOf(InvalidGrantError);
      expect(
        reuseEvents,
        "a replay inside the claim-to-insert gap found no live successor " +
          "and was taken for theft",
      ).toStrictEqual([]);
      const liveRefreshTokens = await liveOf([
        parent.refreshToken.expose(),
        ...issued,
      ]);
      expect(liveRefreshTokens).toStrictEqual([
        firstOutcome.value.refreshToken,
      ]);
    });

    it("does not hold a rotation in another family behind a held one [contract:token-rotation/does-not-hold-rotation-another]", async () => {
      const parent = await savedMember(family);
      const next = await member(family);
      const otherParent = await savedMember(otherFamily);
      const otherNext = await member(otherFamily);

      if (!pausable) {
        const [rotated, other] = await Promise.all([
          rotate(parent, next),
          rotate(otherParent, otherNext),
        ]);
        expect(rotated?.refreshToken).toBe(next.refreshToken);
        expect(other?.refreshToken).toBe(otherNext.refreshToken);
        return;
      }
      const hold = arm();
      const rotation = rotate(parent, next);
      await untilHeld(hold, rotation);
      const other = rotate(otherParent, otherNext);
      const settled = await settledWithin(other, 5_000);
      hold.release.resolve();
      expect(
        settled,
        "the family lock must be keyed by family, so one login's " +
          "rotation never waits on another's",
      ).toBe(true);
      expect((await other)?.refreshToken).toBe(otherNext.refreshToken);
      expect((await rotation)?.refreshToken).toBe(next.refreshToken);
    });

    it("leaves the parent live and persists nothing when the successor cannot be persisted [contract:token-rotation/leaves-parent-live-persists-nothing]", async () => {
      const parent = await savedMember(family);
      const unpersistable = await member(family);
      Object.defineProperty(unpersistable, "refreshToken", {
        enumerable: true,
        get(): string {
          throw new Error("forced persistence failure");
        },
      });

      const outcome = await Promise.allSettled([rotate(parent, unpersistable)]);

      if (outcome[0].status === "fulfilled") {
        expect(outcome[0].value).toBe(undefined);
      }
      expect(
        await tokenService.getRefreshToken(parent.refreshToken.expose()),
        "a failed rotation must not spend its parent",
      ).not.toBe(undefined);
      expect(
        await tokenService.getToken(unpersistable.accessToken.expose()),
      ).toBe(undefined);
      const retry = await member(family);
      expect((await rotate(parent, retry))?.refreshToken).toBe(
        retry.refreshToken,
      );
    });

    it("rolls the claim back when the insert fails after it [contract:token-rotation/rolls-claim-back-insert-fails]", async ({
      skip,
    }) => {
      skip(!pausable, "rotate cannot be held (rotateAwaitsBarrier: false)");
      const parent = await savedMember(family);
      const next = await member(family);

      const hold = arm();
      const rotation = rotate(parent, next);
      await untilHeld(hold, rotation);
      hold.release.reject(new Error("forced insert failure"));
      const outcome = await Promise.allSettled([rotation]);

      if (outcome[0].status === "fulfilled") {
        expect(outcome[0].value).toBe(undefined);
      }
      expect(
        await tokenService.getRefreshToken(parent.refreshToken.expose()),
        "the claim and the insert are one step: a failed insert must " +
          "leave the parent live",
      ).not.toBe(undefined);
      expect(await live([next])).toStrictEqual([]);
      expect(
        await tokenService.getRevokedRefreshToken!(next.refreshToken.expose()),
      ).toBe(undefined);
      const retry = await member(family);
      expect(
        (await rotate(parent, retry))?.refreshToken,
        "a failed rotation must release the family",
      ).toBe(retry.refreshToken);
    });

    describe("independent handles", () => {
      const openHandle = options.openHandle;
      if (!openHandle) {
        it.skip("not run across independent handles — a refresh token's survival and single rotation across workers is not covered (no openHandle) [contract:token-rotation/independent-handles-not-covered]", () => {});
        return;
      }
      const open = openHandle;

      async function withHandles<T>(
        count: number,
        use: (handles: TokenRotationContractServices<App>[]) => Promise<T>,
      ): Promise<T> {
        const handles: TokenRotationContractServices<App>[] = [];
        try {
          while (handles.length < count) handles.push(await open(services));
          return await use(handles);
        } finally {
          await Promise.all(
            handles.map((handle) => options.closeHandle?.(handle)),
          );
        }
      }

      async function savedThroughClosedHandle(): Promise<RefreshToken<App>> {
        const token = await member(family);
        await withHandles(1, ([writer]) =>
          writer!.tokenService.saveRefreshToken(token),
        );
        return token;
      }

      it("rotates a refresh token saved through one handle after that handle closes [contract:token-rotation/independent-handles/rotates-token-after-writer-closes]", async () => {
        const parent = await savedThroughClosedHandle();
        const successor = await member(family);
        const rotated = await withHandles(1, ([reader]) =>
          reader!.tokenService.rotate(parent, successor),
        );
        expect(
          rotated?.refreshToken,
          "a refresh token must outlive the worker connection that saved it",
        ).toBe(successor.refreshToken);
        expect(
          await liveOf([
            parent.refreshToken.expose(),
            successor.refreshToken.expose(),
          ]),
        ).toStrictEqual([successor.refreshToken]);
      });

      it(`gives a refresh token exactly one successor across ${CONCURRENT_CALLERS} independent handles rotating it at once [contract:token-rotation/independent-handles/one-successor-n-handles]`, async () => {
        const parent = await savedThroughClosedHandle();
        const successors = await Promise.all(
          Array.from({ length: CONCURRENT_CALLERS }, () => member(family)),
        );
        const results = await withHandles(CONCURRENT_CALLERS, (handles) =>
          Promise.all(
            handles.map((handle, index) =>
              handle.tokenService.rotate(parent, successors[index]!),
            ),
          ),
        );
        expect(
          results.filter((result) => result !== undefined),
          "workers with their own connections rotating one refresh token at " +
            "once must not each mint a successor",
        ).toHaveLength(1);
        expect(await live([parent, ...successors])).toHaveLength(1);
      });
    });
  });
}
