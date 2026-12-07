/**
 * Contract test suite for {@link AuthorizationCodeTokenStore.exchangeCode} and its
 * linearizability with {@link AuthorizationCodeTokenStore.revokeCode}.
 *
 * `runTokenStoreContractTests` checks `revokeCode` for one caller. This
 * suite checks the atomic code exchange under concurrent callers: two
 * exchanges of one code, a replay of the code racing its exchange through
 * the authorization code grant, an exchange of an unrelated code, and an
 * exchange whose insert fails. Each case asserts the store's end state, the
 * live tokens and whether the code can still be claimed, not only the value
 * each call resolved.
 *
 * The store under test awaits {@link CodeExchangeBarriers.afterClaim} inside
 * `exchangeCode`, between its claim and its insert, so the suite can hold an
 * exchange there and race the other call against it; a store that never
 * reaches the barrier fails every held case. Only a store whose
 * `exchangeCode` never awaits between its claim and its insert, such as
 * `MemoryTokenStore` paired with its code store, opts out with
 * `exchangeAwaitsBarrier: false`; the suite then runs those schedules as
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
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { Client } from "../../models/client.ts";
import type { Token } from "../../models/token.ts";
import {
  AuthorizationCodeGrant,
  type CodeReuseEvent,
} from "../../server/grants/authorization-code.ts";
import type { AuthorizationCodeService } from "../../server/services/authorization-code.ts";
import type { ClientService } from "../../server/services/client.ts";
import {
  type AuthorizationCodeTokenStore,
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../../server/services/token.ts";
import type { UserService } from "../../server/services/user.ts";
import { sha256Hash } from "../../server/utils/hash.ts";
import {
  generateCodeChallenge,
  generateCodeVerifier,
} from "../../utils/pkce.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/**
 * The point inside a store's {@linkcode AuthorizationCodeTokenStore.exchangeCode}
 * at which {@link runCodeExchangeContractTests} holds an exchange. Wire it
 * into a test build of the store.
 */
export interface CodeExchangeBarriers {
  /**
   * Await this inside `exchangeCode` after claiming the code and before
   * persisting the token, still inside the atomic step: within the
   * transaction and holding the code's lock. When it rejects, fail the
   * exchange as a failed insert would: leave the code claimable, persist
   * nothing, and reject or resolve `undefined`.
   */
  afterClaim(): Promise<void>;
}

/** Services built for each case of {@link runCodeExchangeContractTests}. */
export interface CodeExchangeContractServices<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** The user service both stores hydrate users from. */
  userService: UserService<App["user"]>;
  /** The client service both stores hydrate clients from. */
  clientService: ClientService<App>;
  /** The code store `exchangeCode` claims codes from. */
  authorizationCodeService: AuthorizationCodeService<App>;
  /** The token service under test. It must implement `exchangeCode`. */
  tokenService: AuthorizationCodeTokenStore<App>;
}

/** Options for {@link runCodeExchangeContractTests}. */
export interface CodeExchangeContractOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /**
   * Returns fresh services for each case, with `exchangeCode` awaiting
   * `barriers.afterClaim()` between its claim and its insert. A store that
   * sets `exchangeAwaitsBarrier: false` ignores `barriers`.
   */
  makeServices(
    barriers: CodeExchangeBarriers,
  ):
    | Promise<CodeExchangeContractServices<App>>
    | CodeExchangeContractServices<App>;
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
   * Whether `exchangeCode` awaits `barriers.afterClaim()`. Defaults to
   * `true`: the suite holds an exchange between its claim and its insert
   * while it runs a second exchange, a replay through the grant, or an
   * exchange of another code, and fails the insert there. Set `false` only
   * when `exchangeCode` never awaits between its claim and its insert, as in
   * `MemoryTokenStore`; the suite then runs those schedules as overlapping
   * calls, which cannot reach a gap inside `exchangeCode`.
   */
  exchangeAwaitsBarrier?: boolean;
  /**
   * Milliseconds the suite lets a call run against a held exchange before it
   * releases the exchange; a call that has not settled by then is taken to be
   * waiting on it. Defaults to 100.
   * The suite cannot see a call blocked inside your store, so it waits
   * this long and releases early only when the call settles. A store whose
   * call needs longer than this to reach its lock or its read gets released
   * before the call lands, and passes the case even without a lock: raise
   * it well above that latency for a store backed by a remote database.
   */
  blockedAfterMs?: number;
  /**
   * Set to `false` when the service's `revokeCode` deliberately ignores its
   * `codeVerifierHash` argument, as `runTokenStoreContractTests` allows. The
   * suite still checks that a token `exchangeCode` saved revokes for its own
   * verifier, and registers an ignored case naming what is not covered — a
   * replay that names a public client, with any verifier, revokes the token
   * `exchangeCode` saved. Defaults to `true`.
   */
  revokeCodeChecksVerifier?: boolean;
  /**
   * A resource URI whose exact round trip through `exchangeCode` to check:
   * the token it resolves and the token `getToken` reads back keep the
   * code's `resource`. Supply it when this store backs an authorization code
   * grant with `resourceIndicators` enabled; leave absent otherwise.
   */
  supportedResource?: string;
  /**
   * For a durable store that several processes share, opens a new handle
   * onto the backing store this test's `makeServices` set up: the whole
   * service set again, each with its own connection, as a fresh worker would
   * build it. The suite then checks that a code saved through one handle can
   * be exchanged after that handle closes, and that several other handles
   * exchanging it at once hand it to exactly one of them. Leave it out for
   * an in-memory store; the suite registers an ignored case naming what is
   * not covered.
   *
   * The suite opens up to 8 handles at once, so size a test pool for
   * that many connections. The race case starts its calls on one event
   * loop, so it only tests a driver that yields during the call; a
   * synchronous driver needs its own multi-process test. A passing run
   * without `openHandle` has not checked cross-connection behaviour.
   */
  openHandle?(
    services: CodeExchangeContractServices<App>,
  ):
    | Promise<CodeExchangeContractServices<App>>
    | CodeExchangeContractServices<App>;
  /**
   * Closes a handle {@linkcode CodeExchangeContractOptions.openHandle}
   * opened, releasing its connections, even when the test fails. Defaults to
   * doing nothing.
   */
  closeHandle?(
    services: CodeExchangeContractServices<App>,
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
 * Runs the code exchange contract suite: concurrent schedules of
 * {@linkcode AuthorizationCodeTokenStore.exchangeCode} against itself, and against
 * a replay of the code through the authorization code grant, which calls
 * {@linkcode AuthorizationCodeTokenStore.revokeCode}. The service must implement
 * `exchangeCode`.
 */
export function runCodeExchangeContractTests<
  App extends OAuth2Types<MemoryUserShape>,
>(options: CodeExchangeContractOptions<App>): void {
  const clock = options.clock ?? systemClock;
  const makeUser = options.makeUser ?? defaultMakeUser<App["user"]>;
  const makeClient = options.makeClient ?? defaultMakeClient<App["client"]>;
  const pausable = options.exchangeAwaitsBarrier ?? true;
  const blockedAfterMs = options.blockedAfterMs ?? 100;
  const expectCodeVerifierCheck = options.revokeCodeChecksVerifier ?? true;

  describe(options.describeName ?? "TokenStore.exchangeCode contract", () => {
    let services: CodeExchangeContractServices<App>;
    let codeService: AuthorizationCodeService<App>;
    let tokenService: AuthorizationCodeTokenStore<App>;
    let user: App["user"];
    let client: App["client"];
    let armed: Hold | undefined;
    let verifiers: Map<string, string>;

    const barriers: CodeExchangeBarriers = {
      async afterClaim() {
        const hold = armed;
        if (!hold) return;
        armed = undefined;
        hold.reached.resolve();
        await hold.release.promise;
      },
    };

    beforeEach(async () => {
      armed = undefined;
      verifiers = new Map();
      services = await options.makeServices(barriers);
      codeService = services.authorizationCodeService;
      tokenService = services.tokenService;
      user = makeUser(1);
      client = makeClient(1);
      await options.addUser(services.userService, user, "pw");
      await options.addClient(services.clientService, client);
    });

    async function exchangeCode(
      authorizationCode: AuthorizationCode<App>,
      token: Token<App>,
    ): Promise<Token<App> | undefined> {
      const exchange = await tokenService.exchangeCode(
        authorizationCode.code.expose(),
        authorizationCode,
        token,
      );
      assert(
        exchange.kind !== "refused",
        `exchangeCode refused a token the suite expects it to save: ${
          exchange.kind === "refused" ? exchange.error.message : ""
        }`,
      );
      return exchange.kind === "exchanged" ? exchange.token : undefined;
    }

    function verifierOf(authorizationCode: AuthorizationCode<App>): string {
      const verifier = verifiers.get(authorizationCode.code.expose());
      assert(verifier, "the suite saved no verifier for this code");
      return verifier;
    }

    async function savedCode(): Promise<AuthorizationCode<App>> {
      const verifier = generateCodeVerifier();
      const authorizationCode: AuthorizationCode<App> = {
        code: Secret.from(await codeService.generateCode(client, user)),
        expiresAt: await codeService.expiresAt(client, user),
        client,
        user,
        challenge: await generateCodeChallenge(verifier),
        challengeMethod: "S256",
      };
      verifiers.set(authorizationCode.code.expose(), verifier);
      await codeService.save(authorizationCode);
      return authorizationCode;
    }

    async function tokenFor(
      authorizationCode: AuthorizationCode<App>,
    ): Promise<Token<App>> {
      const token: Token<App> = {
        accessToken: new Secret(crypto.randomUUID()),
        accessTokenExpiresAt: new Date(clock.now() + 60_000),
        client,
        user,
        code: authorizationCode.code,
      };
      const verifier = verifiers.get(authorizationCode.code.expose());
      if (verifier) token.codeVerifierHash = await sha256Hash(verifier);
      return token;
    }

    async function live(tokens: Token<App>[]): Promise<Secret[]> {
      const found: Secret[] = [];
      for (const token of tokens) {
        if (await tokenService.getToken(token.accessToken.expose())) {
          found.push(token.accessToken);
        }
      }
      return found;
    }

    async function claimable(
      authorizationCode: AuthorizationCode<App>,
    ): Promise<boolean> {
      return (
        (await codeService.get(authorizationCode.code.expose())) !== undefined
      );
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
      hold: Hold,
      exchange: Promise<T>,
    ): Promise<void> {
      const outcome = await Promise.race([
        hold.reached.promise.then(() => "held" as const),
        exchange.then(
          () => "settled" as const,
          () => "settled" as const,
        ),
      ]);
      assert(
        outcome === "held",
        "exchangeCode settled without awaiting barriers.afterClaim; wire " +
          "the barrier into exchangeCode between its claim and its " +
          "insert, or, only if exchangeCode never awaits between them, " +
          "set exchangeAwaitsBarrier: false",
      );
    }

    function codeGrant(
      reuseEvents: CodeReuseEvent<App["client"]>[],
    ): AuthorizationCodeGrant<App> {
      return new AuthorizationCodeGrant<App>({
        requirePKCE: false,
        onCodeReuse: (event) => {
          reuseEvents.push(event);
        },
      });
    }

    function redeem(
      grant: AuthorizationCodeGrant<App>,
      authorizationCode: AuthorizationCode<App>,
    ): Promise<Token<App>> {
      const body = new FormData();
      body.set("grant_type", "authorization_code");
      body.set("code", authorizationCode.code.expose());
      body.set("client_id", client.id.toString());
      body.set("code_verifier", verifierOf(authorizationCode));
      return grant.token(
        {
          request: new Request("https://as.test/token", { method: "POST" }),
          body,
        },
        {
          clientService: services.clientService,
          authorizationCodeService: codeService,
          tokenService,
          tokenPolicy: defaultTokenPolicy(),
          tokenGenerator: opaqueTokenGenerator(),
        },
        { client, method: "none" },
      );
    }

    it("claims the code and saves its token in one call, findable by the code [contract:code-exchange/claims-code-saves-token-call]", async () => {
      const authorizationCode = await savedCode();
      const token = await tokenFor(authorizationCode);

      const saved = await exchangeCode(authorizationCode, token);

      expect(saved?.accessToken).toBe(token.accessToken);
      expect(
        await claimable(authorizationCode),
        "an exchanged code must be spent",
      ).toBe(false);
      expect(await codeService.revoke(authorizationCode.code.expose())).toBe(
        false,
      );
      expect(await live([token])).toStrictEqual([token.accessToken]);
      expect(
        await tokenService.revokeCode(authorizationCode.code.expose(), client),
        "revokeCode must find the token exchangeCode saved by its code",
      ).toBe(true);
      expect(await live([token])).toStrictEqual([]);
    });

    if (options.supportedResource !== undefined) {
      it("keeps the code's resource on the token it saves [contract:code-exchange/keeps-codes-resource-token-saves]", async () => {
        const resource = options.supportedResource!;
        const authorizationCode = await savedCode();
        authorizationCode.resource = resource;
        const token = { ...(await tokenFor(authorizationCode)), resource };

        const saved = await exchangeCode(authorizationCode, token);

        expect(saved?.resource).toBe(resource);
        expect(
          (await tokenService.getToken(token.accessToken.expose()))?.resource,
          "a store must retain the binding, not just return its input",
        ).toBe(resource);
      });
    }

    it("revokes the token it saved for the codeVerifierHash it was saved with [contract:code-exchange/revokes-token-saved-codeverifierhash-was]", async () => {
      const authorizationCode = await savedCode();
      const token = await tokenFor(authorizationCode);
      await exchangeCode(authorizationCode, token);

      expect(
        await tokenService.revokeCode(
          authorizationCode.code.expose(),
          client,
          token.codeVerifierHash,
        ),
        "exchangeCode must persist codeVerifierHash with the token, or a " +
          "replay with the redeeming verifier cannot revoke it",
      ).toBe(true);
      expect(await live([token])).toStrictEqual([]);
    });

    if (expectCodeVerifierCheck) {
      it("keeps the token's codeVerifierHash, so revokeCode refuses another verifier and revokes for its own [contract:code-exchange/keeps-tokens-codeverifierhash-so-revokecode]", async () => {
        const authorizationCode = await savedCode();
        const token = await tokenFor(authorizationCode);
        await exchangeCode(authorizationCode, token);

        expect(
          await tokenService.revokeCode(
            authorizationCode.code.expose(),
            client,
            await sha256Hash(generateCodeVerifier()),
          ),
          "a replay that does not present the redeeming verifier must " +
            "revoke nothing",
        ).toBe(false);
        expect(await live([token])).toStrictEqual([token.accessToken]);
        expect(
          await tokenService.revokeCode(
            authorizationCode.code.expose(),
            client,
            token.codeVerifierHash,
          ),
          "exchangeCode must persist codeVerifierHash with the token, or a " +
            "replay with the redeeming verifier cannot revoke it",
        ).toBe(true);
        expect(await live([token])).toStrictEqual([]);
      });
    } else {
      it.skip("revokeCode ignores the presented verifier — a replay that names a public client, with any verifier, revokes the token exchangeCode saved (revokeCodeChecksVerifier: false) [contract:code-exchange/revokecode-ignores-presented-verifier-replay]", () => {});
    }

    it("refuses a code that was already claimed or never stored, persisting nothing [contract:code-exchange/refuses-code-was-already-claimed]", async () => {
      const claimed = await savedCode();
      await codeService.revoke(claimed.code.expose());
      const afterClaim = await tokenFor(claimed);
      const unknown: AuthorizationCode<App> = {
        ...claimed,
        code: Secret.from(await codeService.generateCode(client, user)),
      };
      const forUnknown = await tokenFor(unknown);

      expect(
        await tokenService.exchangeCode(
          claimed.code.expose(),
          claimed,
          afterClaim,
        ),
      ).toStrictEqual({ kind: "claimed" });
      expect(
        await tokenService.exchangeCode(
          unknown.code.expose(),
          unknown,
          forUnknown,
        ),
      ).toStrictEqual({ kind: "claimed" });
      expect(await live([afterClaim, forUnknown])).toStrictEqual([]);
    });

    it("keys the claim and the saved token on the presented code, not the record's [contract:code-exchange/keys-claim-saved-token-presented]", async () => {
      const presented = await savedCode();
      const other = await savedCode();
      const token = await tokenFor(presented);

      const exchange = await tokenService.exchangeCode(
        presented.code.expose(),
        { ...presented, code: other.code },
        { ...token, code: other.code },
      );

      expect(exchange.kind).toBe("exchanged");
      expect(await claimable(presented), "the presented code is spent").toBe(
        false,
      );
      expect(
        await claimable(other),
        "a code the record names but nobody presented stays claimable",
      ).toBe(true);
      expect(
        await tokenService.revokeCode(presented.code.expose(), client),
        "revokeCode must find the token by the presented code",
      ).toBe(true);
      expect(
        await tokenService.getToken(token.accessToken.expose()),
        "the token is revoked with the presented code",
      ).toBe(undefined);
    });

    it("gives concurrent exchanges of one code exactly one token [contract:code-exchange/gives-concurrent-exchanges-code-exactly]", async () => {
      const authorizationCode = await savedCode();
      const tokens = await race(() => tokenFor(authorizationCode));

      const results = await race((caller) =>
        exchangeCode(authorizationCode, tokens[caller]),
      );

      expect(
        results.filter((result) => result !== undefined).length,
        "exchangeCode must claim its code once, however many callers race",
      ).toBe(1);
      expect(await live(tokens)).toHaveLength(1);
    });

    it("revokes the exchanged token when the code's own client replays it through the grant [contract:code-exchange/revokes-exchanged-token-codes-own]", async () => {
      const authorizationCode = await savedCode();
      const reuseEvents: CodeReuseEvent<App["client"]>[] = [];
      const grant = codeGrant(reuseEvents);
      const issued = await redeem(grant, authorizationCode);

      const replay = await Promise.allSettled([
        redeem(grant, authorizationCode),
      ]);

      assert(replay[0].status === "rejected");
      expect(replay[0].reason).toBeInstanceOf(InvalidGrantError);
      expect(await live([issued])).toStrictEqual([]);
      expect(reuseEvents).toHaveLength(1);
    });

    it("leaves no live token when the code is replayed through the grant while its exchange is in flight [contract:code-exchange/leaves-no-live-token-code]", async () => {
      const authorizationCode = await savedCode();
      const reuseEvents: CodeReuseEvent<App["client"]>[] = [];
      const grant = codeGrant(reuseEvents);

      let outcomes: PromiseSettledResult<Token<App>>[];
      if (pausable) {
        const hold = arm();
        const first = redeem(grant, authorizationCode);
        await untilHeld(hold, first);
        const replay = redeem(grant, authorizationCode);
        await settledWithin(replay, blockedAfterMs);
        hold.release.resolve();
        outcomes = await Promise.allSettled([first, replay]);
      } else {
        outcomes = await Promise.allSettled([
          redeem(grant, authorizationCode),
          redeem(grant, authorizationCode),
        ]);
      }

      const issued = outcomes.flatMap((outcome) =>
        outcome.status === "fulfilled" ? [outcome.value] : [],
      );
      const refused = outcomes.flatMap((outcome) =>
        outcome.status === "rejected" ? [outcome.reason] : [],
      );
      expect(issued).toHaveLength(1);
      expect(refused).toHaveLength(1);
      expect(refused[0]).toBeInstanceOf(InvalidGrantError);
      expect(
        await live(issued),
        "a replay that lands while the exchange is between its claim and " +
          "its insert must still leave no live token issued from the code: " +
          "revokeCode has to see the token, or the replay has to wait for " +
          "the exchange and lose the claim",
      ).toStrictEqual([]);
      expect(reuseEvents).toHaveLength(1);
    });

    it("refuses a second exchange that starts while the first is held after its claim [contract:code-exchange/refuses-second-exchange-starts-first]", async ({
      skip,
    }) => {
      skip(
        !pausable,
        "exchangeCode cannot be held (exchangeAwaitsBarrier: false)",
      );
      const authorizationCode = await savedCode();
      const first = await tokenFor(authorizationCode);
      const second = await tokenFor(authorizationCode);

      const hold = arm();
      const held = exchangeCode(authorizationCode, first);
      await untilHeld(hold, held);
      const racing = exchangeCode(authorizationCode, second);
      await settledWithin(racing, blockedAfterMs);
      hold.release.resolve();

      expect((await held)?.accessToken).toBe(first.accessToken);
      expect(await racing).toBe(undefined);
      expect(await live([first, second])).toStrictEqual([first.accessToken]);
    });

    it("does not hold an exchange of another code behind a held one [contract:code-exchange/does-not-hold-exchange-another]", async ({
      skip,
    }) => {
      skip(
        !pausable,
        "exchangeCode cannot be held (exchangeAwaitsBarrier: false)",
      );
      const authorizationCode = await savedCode();
      const token = await tokenFor(authorizationCode);
      const otherCode = await savedCode();
      const otherToken = await tokenFor(otherCode);

      const hold = arm();
      const exchange = exchangeCode(authorizationCode, token);
      await untilHeld(hold, exchange);
      const other = exchangeCode(otherCode, otherToken);
      const settled = await settledWithin(other, 5_000);
      hold.release.resolve();

      expect(
        settled,
        "the code lock must be keyed by code, so one login's exchange " +
          "never waits on another's",
      ).toBe(true);
      expect((await other)?.accessToken).toBe(otherToken.accessToken);
      expect((await exchange)?.accessToken).toBe(token.accessToken);
    });

    it("leaves the code claimable and persists nothing when the token cannot be persisted [contract:code-exchange/leaves-code-claimable-persists-nothing]", async () => {
      const authorizationCode = await savedCode();
      const unpersistable = await tokenFor(authorizationCode);
      const accessToken = unpersistable.accessToken;
      Object.defineProperty(unpersistable, "accessToken", {
        enumerable: true,
        get(): string {
          throw new Error("forced persistence failure");
        },
      });

      const outcome = await Promise.allSettled([
        exchangeCode(authorizationCode, unpersistable),
      ]);

      if (outcome[0].status === "fulfilled") {
        expect(outcome[0].value).toBe(undefined);
      }
      expect(
        await claimable(authorizationCode),
        "a failed exchange must not spend its code",
      ).toBe(true);
      expect(await tokenService.getToken(accessToken.expose())).toBe(undefined);
      const retry = await tokenFor(authorizationCode);
      expect((await exchangeCode(authorizationCode, retry))?.accessToken).toBe(
        retry.accessToken,
      );
    });

    it("rolls the claim back when the insert fails after it [contract:code-exchange/rolls-claim-back-insert-fails]", async ({
      skip,
    }) => {
      skip(
        !pausable,
        "exchangeCode cannot be held (exchangeAwaitsBarrier: false)",
      );
      const authorizationCode = await savedCode();
      const token = await tokenFor(authorizationCode);

      const hold = arm();
      const exchange = exchangeCode(authorizationCode, token);
      await untilHeld(hold, exchange);
      hold.release.reject(new Error("forced insert failure"));
      const outcome = await Promise.allSettled([exchange]);

      if (outcome[0].status === "fulfilled") {
        expect(outcome[0].value).toBe(undefined);
      }
      expect(
        await claimable(authorizationCode),
        "the claim and the insert are one step: a failed insert must " +
          "leave the code claimable",
      ).toBe(true);
      expect(await live([token])).toStrictEqual([]);
      const retry = await tokenFor(authorizationCode);
      expect(
        (await exchangeCode(authorizationCode, retry))?.accessToken,
        "a failed exchange must release the code",
      ).toBe(retry.accessToken);
    });

    describe("independent handles", () => {
      const openHandle = options.openHandle;
      if (!openHandle) {
        it.skip("not run across independent handles — a code's survival and single redemption across workers is not covered (no openHandle) [contract:code-exchange/independent-handles-not-covered]", () => {});
        return;
      }
      const open = openHandle;

      async function withHandles<T>(
        count: number,
        use: (handles: CodeExchangeContractServices<App>[]) => Promise<T>,
      ): Promise<T> {
        const handles: CodeExchangeContractServices<App>[] = [];
        try {
          while (handles.length < count) handles.push(await open(services));
          return await use(handles);
        } finally {
          await Promise.all(
            handles.map((handle) => options.closeHandle?.(handle)),
          );
        }
      }

      async function codeSavedThroughClosedHandle(): Promise<
        AuthorizationCode<App>
      > {
        return await withHandles(1, async ([writer]) => {
          const authorizationCode: AuthorizationCode<App> = {
            code: Secret.from(
              await writer!.authorizationCodeService.generateCode(client, user),
            ),
            expiresAt: await writer!.authorizationCodeService.expiresAt(
              client,
              user,
            ),
            client,
            user,
          };
          await writer!.authorizationCodeService.save(authorizationCode);
          return authorizationCode;
        });
      }

      it("exchanges a code saved through one handle after that handle closes [contract:code-exchange/independent-handles/exchanges-code-after-writer-closes]", async () => {
        const authorizationCode = await codeSavedThroughClosedHandle();
        const token = await tokenFor(authorizationCode);
        const exchange = await withHandles(1, ([reader]) =>
          reader!.tokenService.exchangeCode(
            authorizationCode.code.expose(),
            authorizationCode,
            token,
          ),
        );
        expect(
          exchange.kind,
          "a code must outlive the worker connection that saved it",
        ).toBe("exchanged");
        expect(await live([token])).toStrictEqual([token.accessToken]);
      });

      it(`hands a code to exactly one of ${CONCURRENT_CALLERS} independent handles exchanging it at once [contract:code-exchange/independent-handles/hands-code-exactly-n-handles]`, async () => {
        const authorizationCode = await codeSavedThroughClosedHandle();
        const tokens = await Promise.all(
          Array.from({ length: CONCURRENT_CALLERS }, () =>
            tokenFor(authorizationCode),
          ),
        );
        const exchanges = await withHandles(CONCURRENT_CALLERS, (handles) =>
          Promise.all(
            handles.map((handle, index) =>
              handle.tokenService.exchangeCode(
                authorizationCode.code.expose(),
                authorizationCode,
                tokens[index]!,
              ),
            ),
          ),
        );
        const winners = exchanges.flatMap((exchange, index) =>
          exchange.kind === "exchanged" ? [tokens[index]!.accessToken] : [],
        );
        expect(
          winners,
          "workers with their own connections exchanging one code at once " +
            "must not each receive a token",
        ).toHaveLength(1);
        expect(
          exchanges.filter((exchange) => exchange.kind === "claimed"),
        ).toHaveLength(CONCURRENT_CALLERS - 1);
        expect(await live(tokens)).toStrictEqual(winners);
        expect(await claimable(authorizationCode)).toBe(false);
      });
    });
  });
}
