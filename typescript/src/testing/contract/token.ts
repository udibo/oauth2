/**
 * Contract test suite for {@link ContractTokenStore} implementations.
 *
 * Verifies the methods the framework actually calls during the OAuth2
 * flows: token persistence, refresh-token lookup, and revocation by token
 * value, by user or by authorization code.
 *
 * Both a token with a user and a token without one are exercised. The client
 * credentials grant (RFC 6749 §4.4) has no resource owner, so the framework
 * persists a token whose `user` is unset — a store that requires a user cannot
 * hold a machine token.
 *
 * The store implements every token capability the grants call:
 * {@linkcode AuthorizationCodeTokenStore}, {@linkcode DeviceCodeTokenStore}
 * and {@linkcode RefreshTokenStore}. `rotate`'s single-caller contract is
 * checked here; `runTokenRotationContractTests` checks it under concurrent
 * callers.
 *
 * @module
 */

import "../_secret-equality.ts";
import { Secret, SECRET_PLACEHOLDER } from "../../models/secret.ts";
import { expectSecretFields } from "./_secret.ts";
import { type Clock, systemClock } from "../../utils/clock.ts";
import type { OAuth2Types } from "../../models/types.ts";
import { setTimeout as delay } from "node:timers/promises";
import { assert, beforeEach, describe, expect, it } from "vitest";
import type { Client } from "../../models/client.ts";
import { Scope } from "../../models/scope.ts";
import type { RefreshToken, Token } from "../../models/token.ts";
import type { ClientService } from "../../server/services/client.ts";
import type {
  AuthorizationCodeTokenStore,
  RefreshTokenStore,
} from "../../server/services/token.ts";
import type { UserService } from "../../server/services/user.ts";
import type { MemoryUserShape } from "../services.ts";
import { CONCURRENT_CALLERS, race } from "./_race.ts";

/**
 * The token store {@link runTokenStoreContractTests} checks: the code
 * grant's replay revocation and the refresh grant's rotation. The code and
 * device-code exchanges have suites of their own, so a store without a
 * device grant need not implement `exchangeDeviceCode` here.
 */
export type ContractTokenStore<App extends OAuth2Types> =
  AuthorizationCodeTokenStore<App> & RefreshTokenStore<App>;

/** Options for {@link runTokenStoreContractTests}. */
export interface TokenStoreContractOptions<
  App extends OAuth2Types<MemoryUserShape>,
> {
  /** Returns fresh services for each test. */
  makeServices():
    | Promise<{
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        tokenService: ContractTokenStore<App>;
      }>
    | {
        userService: UserService<App["user"]>;
        clientService: ClientService<App>;
        tokenService: ContractTokenStore<App>;
      };
  /** Persists a user with the given password into the user service under test. */
  addUser(
    service: UserService<App["user"]>,
    user: App["user"],
    password: string,
  ): Promise<void>;
  /** Persists a client (optionally with a secret and owning user) into the client service under test. */
  addClient(
    service: ClientService<App>,
    client: App["client"],
    secret?: string,
    ownerUserId?: string,
  ): Promise<void>;
  /** Builds a distinct user fixture for the given sequence number. Defaults to a minimal `{ id, username }` shape. */
  makeUser?(seq: number): App["user"];
  /** Builds a distinct client fixture for the given sequence number. Defaults to a client granting `authorization_code` and `refresh_token`. */
  makeClient?(seq: number): App["client"];
  /**
   * A scope value the store can persist for the fixture client, set on the
   * resource-bound tokens. Set it when the store only keeps scopes from a
   * fixed vocabulary, for example `"openid"`. Defaults to `"read"`.
   */
  supportedScope?: string;
  /**
   * A resource URI whose exact token save/read round trip to check. Supply it
   * when this store supports opted-in resource-bound machine issuance; leave
   * absent for stores that only support legacy issuance. This tests storage,
   * not the application's resource authorization policy.
   */
  supportedResource?: string;
  /**
   * A resource URI whose exact round trip through refresh tokens to check:
   * `save` and `getRefreshToken` of a bound refresh token and `getToken` of
   * its access token, the successor of a rotation (through `rotate` when the
   * service implements it), and the rotated-out record from
   * `getRevokedRefreshToken` when the service implements it. Supply it when
   * this store backs the authorization code and refresh grants with
   * `resourceIndicators` enabled; a store that drops the field on a later
   * read silently unbinds the next exchange or refresh. Leave absent
   * otherwise; it is independent of {@linkcode supportedResource}.
   */
  supportedRefreshResource?: string;
  /**
   * Returns a new rotation-family id the store accepts as a
   * {@linkcode RefreshToken.familyId}, distinct on every call. The family cases
   * call it for each family they create and for a family that was never
   * issued, so each case sees only its own families. Users, clients and the
   * authorization-code and unknown-token probes keep fixed values, so a store
   * that keeps state across cases still needs `makeServices` to isolate those.
   * Set it when the store keeps family ids in a format other than a UUID.
   * Defaults to `crypto.randomUUID()`.
   */
  makeFamilyId?(): string;
  /**
   * Set to `false` when the service's `revokeCode` deliberately ignores its
   * `client` argument. The suite then registers an ignored case naming what is
   * not covered — any client that presents a spent code revokes the tokens
   * issued from it, so a client that sees a leaked code can end the session it
   * started — instead of passing in silence. Defaults to `true`.
   */
  revokeCodeChecksClient?: boolean;
  /**
   * Set to `false` when the service's `revokeCode` deliberately ignores its
   * `codeVerifierHash` argument. The suite then registers an ignored case
   * naming what is not covered — a replay that names a public client by
   * `client_id`, with any verifier, revokes the tokens issued from its spent
   * code, so anyone who holds a leaked code can end the session it started —
   * instead of passing in silence. Defaults to `true`.
   */
  revokeCodeChecksVerifier?: boolean;
  /** Overrides the name passed to the outer `describe` block. */
  describeName?: string;
  /**
   * The clock the suite builds its fixture times from. Pass the store's own
   * clock, such as a `ManualClock`, so fixtures agree with it. Defaults to
   * {@linkcode systemClock}.
   */
  clock?: Clock;
  /**
   * Lets `ms` milliseconds pass on the store's clock, for the cases that
   * need time to elapse. Pass `(ms) => clock.advance(ms)` with a
   * `ManualClock`. Defaults to waiting that long in real time.
   */
  advance?(ms: number): Promise<void> | void;
}

const defaultMakeUser = <U extends MemoryUserShape>(seq: number): U =>
  ({ id: `u${seq}`, username: `user${seq}` }) as U;
const defaultMakeClient = <C extends Client>(seq: number): C =>
  ({
    id: `client-${seq}`,
    grants: ["authorization_code", "refresh_token"],
  }) as C;
const defaultMakeFamilyId = (): string => crypto.randomUUID();
const randomVerifierHash = (): string =>
  Array.from(crypto.getRandomValues(new Uint8Array(32)), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");

/** Runs the {@link ContractTokenStore} contract suite. */
export function runTokenStoreContractTests<
  App extends OAuth2Types<MemoryUserShape>,
>(options: TokenStoreContractOptions<App>): void {
  const clock = options.clock ?? systemClock;
  const advance = options.advance ?? ((ms: number) => delay(ms));
  const makeUser = options.makeUser ?? defaultMakeUser<App["user"]>;
  const makeClient = options.makeClient ?? defaultMakeClient<App["client"]>;
  const supportedScope = options.supportedScope ?? "read";
  const makeFamilyId = options.makeFamilyId ?? defaultMakeFamilyId;
  const expectCodeClientCheck = options.revokeCodeChecksClient ?? true;
  const expectCodeVerifierCheck = options.revokeCodeChecksVerifier ?? true;

  describe(options.describeName ?? "TokenStore contract", () => {
    let userService: UserService<App["user"]>;
    let clientService: ClientService<App>;
    let tokenService: ContractTokenStore<App>;
    let user: App["user"];
    let client: App["client"];

    beforeEach(async () => {
      const services = await options.makeServices();
      userService = services.userService;
      clientService = services.clientService;
      tokenService = services.tokenService;
      user = makeUser(1);
      client = makeClient(1);
      await options.addUser(userService, user, "pw");
      await options.addClient(clientService, client);
    });

    async function familyMember(
      familyId: string,
      refreshTokenExpiresAt = new Date(clock.now() + 600_000),
    ): Promise<RefreshToken<App>> {
      const accessToken = crypto.randomUUID();
      const refreshToken = crypto.randomUUID();
      return {
        accessToken: new Secret(accessToken),
        accessTokenExpiresAt: new Date(clock.now() + 60_000),
        refreshToken: new Secret(refreshToken),
        refreshTokenExpiresAt,
        familyId,
        familyCreatedAt: new Date(clock.now() - 60_000),
        client,
        user,
      };
    }

    async function saveFamilyMember(
      familyId: string,
      refreshTokenExpiresAt?: Date,
    ): Promise<RefreshToken<App>> {
      const token = await familyMember(familyId, refreshTokenExpiresAt);
      await tokenService.saveRefreshToken(token);
      return token;
    }

    async function isLive(token: RefreshToken<App>): Promise<boolean> {
      return (
        (await tokenService.getRefreshToken(token.refreshToken.expose())) !==
          undefined ||
        (await tokenService.getToken(token.accessToken.expose())) !== undefined
      );
    }

    async function rotateTo(
      current: RefreshToken<App>,
      next: RefreshToken<App>,
    ): Promise<void> {
      assert(await tokenService.rotate(current, next));
    }

    if (options.supportedResource !== undefined) {
      for (const withUser of [false, true]) {
        it(`preserves the exact resource through save and lookup with${withUser ? "" : "out"} a user [contract:token-store/preserves-exact-resource-through-save]`, async () => {
          const resource = options.supportedResource!;
          const token: Token<App> = {
            accessToken: new Secret(crypto.randomUUID()),
            client,
            scope: new Scope(supportedScope),
            resource,
            ...(withUser ? { user } : {}),
          };
          expect((await tokenService.save(token)).resource).toBe(resource);
          const read = await tokenService.getToken(token.accessToken.expose());
          expect(
            read?.resource,
            "a store must retain the accepted target, not just return its input from save",
          ).toBe(resource);
        });
      }
    }

    if (options.supportedRefreshResource !== undefined) {
      describe("resource-bound refresh tokens", () => {
        const resource = options.supportedRefreshResource!;

        async function boundMember(
          familyId: string,
        ): Promise<RefreshToken<App>> {
          return {
            ...(await familyMember(familyId)),
            scope: new Scope(supportedScope),
            resource,
          };
        }

        it("preserves the exact resource through save, getToken and getRefreshToken [contract:token-store/resource-bound-refresh/preserves-exact-resource-through-save]", async () => {
          const token = await boundMember(makeFamilyId());
          expect((await tokenService.saveRefreshToken(token)).resource).toBe(
            resource,
          );
          expect(
            (await tokenService.getRefreshToken(token.refreshToken.expose()))
              ?.resource,
            "getRefreshToken must restore the binding, or refresh mints unbound tokens",
          ).toBe(resource);
          expect(
            (await tokenService.getToken(token.accessToken.expose()))?.resource,
          ).toBe(resource);
        });

        it("preserves the exact resource on a rotation's successor and on the rotated-out record [contract:token-store/resource-bound-refresh/preserves-exact-resource-rotations-successor]", async () => {
          const familyId = makeFamilyId();
          const current = await boundMember(familyId);
          await tokenService.saveRefreshToken(current);
          const next = await boundMember(familyId);
          const rotated = await tokenService.rotate(current, next);
          expect(rotated?.resource).toBe(resource);
          expect(
            (await tokenService.getRefreshToken(next.refreshToken.expose()))
              ?.resource,
          ).toBe(resource);
          expect(
            (await tokenService.getToken(next.accessToken.expose()))?.resource,
          ).toBe(resource);
          expect(
            (
              await tokenService.getRevokedRefreshToken(
                current.refreshToken.expose(),
              )
            )?.resource,
          ).toBe(resource);
        });
      });
    }

    describe("save + getToken", () => {
      it("round-trips an access-only token [contract:token-store/save-gettoken/round-trips-access-only-token]", async () => {
        const accessToken = crypto.randomUUID();
        const expiresAt = new Date(clock.now() + 60_000);
        const token: Token<App> = {
          accessToken: new Secret(accessToken),
          accessTokenExpiresAt: expiresAt,
          client,
          user,
        };
        await tokenService.save(token);
        const fetched = await tokenService.getToken(accessToken);
        expectSecretFields(fetched, ["accessToken"], "Token");
        expect(fetched?.accessToken.expose()).toBe(accessToken);
        expect(fetched?.client.id).toStrictEqual(client.id);
        expect(
          (fetched?.user as MemoryUserShape | undefined)?.id,
        ).toStrictEqual(user.id);
        expect(fetched?.accessTokenExpiresAt?.getTime()).toBe(
          expiresAt.getTime(),
        );
      });

      it("returns undefined for an unknown access token [contract:token-store/save-gettoken/returns-undefined-unknown-access-token]", async () => {
        expect(await tokenService.getToken("nope")).toBe(undefined);
      });

      it("finds nothing for the placeholder a secret prints, with a token saved [contract:token-store/save-gettoken/finds-nothing-by-placeholder-access-token]", async () => {
        await tokenService.save({
          accessToken: new Secret(crypto.randomUUID()),
          client,
          user,
        });
        expect(
          await tokenService.getToken(SECRET_PLACEHOLDER),
          "a store that saved String(token) instead of token.expose() keys every token by the placeholder",
        ).toBe(undefined);
      });
    });

    describe("tokens with no user", () => {
      it("round-trips a token with no user [contract:token-store/tokens-no-user/round-trips-token-no-user]", async () => {
        const accessToken = crypto.randomUUID();
        await tokenService.save({
          accessToken: new Secret(accessToken),
          client,
        });
        const fetched = await tokenService.getToken(accessToken);
        expect(fetched?.client.id).toStrictEqual(client.id);
        expect(fetched?.user).toBe(undefined);
      });

      it("revokes a token with no user [contract:token-store/tokens-no-user/revokes-token-no-user]", async () => {
        const accessToken = crypto.randomUUID();
        await tokenService.save({
          accessToken: new Secret(accessToken),
          client,
        });
        expect(await tokenService.revoke(accessToken, "access_token")).toBe(
          true,
        );
        expect(await tokenService.getToken(accessToken)).toBe(undefined);
      });
    });

    describe("save + getRefreshToken", () => {
      it("round-trips a refresh token [contract:token-store/save-getrefreshtoken/round-trips-refresh-token]", async () => {
        const accessToken = crypto.randomUUID();
        const refreshToken = crypto.randomUUID();
        const token: RefreshToken<App> = {
          accessToken: new Secret(accessToken),
          accessTokenExpiresAt: new Date(clock.now() + 60_000),
          refreshToken: new Secret(refreshToken),
          refreshTokenExpiresAt: new Date(clock.now() + 600_000),
          client,
          user,
        };
        await tokenService.saveRefreshToken(token);
        const fetched = await tokenService.getRefreshToken(refreshToken);
        expectSecretFields(
          fetched,
          ["accessToken", "refreshToken"],
          "RefreshToken",
        );
        expect(fetched?.refreshToken.expose()).toBe(refreshToken);
        expect(fetched?.client.id).toStrictEqual(client.id);
      });

      it("returns undefined for an unknown refresh token [contract:token-store/save-getrefreshtoken/returns-undefined-unknown-refresh-token]", async () => {
        expect(await tokenService.getRefreshToken("nope")).toBe(undefined);
      });

      it("finds nothing for the placeholder a secret prints, with a refresh token saved [contract:token-store/save-getrefreshtoken/finds-nothing-by-placeholder-refresh-token]", async () => {
        await tokenService.saveRefreshToken({
          accessToken: new Secret(crypto.randomUUID()),
          accessTokenExpiresAt: new Date(clock.now() + 60_000),
          refreshToken: new Secret(crypto.randomUUID()),
          refreshTokenExpiresAt: new Date(clock.now() + 600_000),
          client,
          user,
        });
        expect(
          await tokenService.getRefreshToken(SECRET_PLACEHOLDER),
          "a store that saved String(token) instead of token.expose() keys every token by the placeholder",
        ).toBe(undefined);
      });
    });

    describe("revoke", () => {
      it("revokes by access token string [contract:token-store/revoke/revokes-access-token-string]", async () => {
        const accessToken = crypto.randomUUID();
        await tokenService.save({
          accessToken: new Secret(accessToken),
          client,
          user,
        });
        const ok = await tokenService.revoke(accessToken, "access_token");
        expect(ok).toBe(true);
        expect(await tokenService.getToken(accessToken)).toBe(undefined);
      });

      it("revokes by refresh token string when tokenType is 'refresh_token' [contract:token-store/revoke/revokes-refresh-token-string-hint]", async () => {
        const accessToken = crypto.randomUUID();
        const refreshToken = crypto.randomUUID();
        await tokenService.saveRefreshToken({
          accessToken: new Secret(accessToken),
          refreshToken: new Secret(refreshToken),
          client,
          user,
        } as RefreshToken<App>);
        const ok = await tokenService.revoke(refreshToken, "refresh_token");
        expect(ok).toBe(true);
        expect(await tokenService.getRefreshToken(refreshToken)).toBe(
          undefined,
        );
        expect(await tokenService.getToken(accessToken)).toBe(undefined);
      });

      it("returns false for an unknown token string [contract:token-store/revoke/returns-false-unknown-token-string]", async () => {
        expect(await tokenService.revoke("missing", "access_token")).toBe(
          false,
        );
      });

      it("answers true only for the call that removed a live token [contract:token-store/revoke/answers-true-only-call-removed]", async () => {
        const accessToken = crypto.randomUUID();
        const token: Token<App> = {
          accessToken: new Secret(accessToken),
          client,
          user,
        };
        expect(
          await tokenService.revoke(token.accessToken.expose(), "access_token"),
          "a token that was never saved was not revoked by this call — " +
            "answering true makes a single-use check built on the result inert",
        ).toBe(false);
        await tokenService.save(token);
        expect(
          await tokenService.revoke(token.accessToken.expose(), "access_token"),
        ).toBe(true);
        expect(
          await tokenService.revoke(token.accessToken.expose(), "access_token"),
        ).toBe(false);
      });

      it(`claims a saved refresh token for exactly one of ${CONCURRENT_CALLERS} concurrent callers [contract:token-store/revoke/claims-saved-refresh-token-exactly]`, async () => {
        const token = await saveFamilyMember(makeFamilyId());
        const claims = await race(() =>
          tokenService.revoke(token.refreshToken.expose(), "refresh_token"),
        );
        expect(
          claims.filter(Boolean).length,
          "revoke reports whether this call ended the token; a revoke " +
            "that reads then deletes answers true to every overlapping " +
            "caller, so a single-use check built on it is inert",
        ).toBe(1);
        expect(
          await tokenService.getRefreshToken(token.refreshToken.expose()),
        ).toBe(undefined);
      });
    });

    describe("revokeByUser", () => {
      it("revokes every access and refresh token issued to the user and no one else's [contract:token-store/revokebyuser/revokes-every-access-refresh-token]", async () => {
        const other = makeUser(2);
        await options.addUser(userService, other, "pw");
        const first = await saveFamilyMember(makeFamilyId());
        const second = await saveFamilyMember(makeFamilyId());
        const accessOnly: Token<App> = {
          accessToken: new Secret(crypto.randomUUID()),
          accessTokenExpiresAt: new Date(clock.now() + 60_000),
          client,
          user,
        };
        await tokenService.save(accessOnly);
        const {
          familyId: _,
          familyCreatedAt: __,
          ...familyless
        } = await familyMember(makeFamilyId());
        await tokenService.saveRefreshToken(familyless);
        const othersToken: RefreshToken<App> = {
          ...(await familyMember(makeFamilyId())),
          accessToken: new Secret(crypto.randomUUID()),
          refreshToken: new Secret(crypto.randomUUID()),
          user: other,
        };
        await tokenService.saveRefreshToken(othersToken);

        expect(await tokenService.revokeByUser(user.id)).toBe(true);

        for (const token of [first, second, familyless]) {
          expect(
            await isLive(token),
            "revokeByUser must end every refresh token and access token " +
              "issued to the user",
          ).toBe(false);
        }
        expect(
          await tokenService.getToken(accessOnly.accessToken.expose()),
          "revokeByUser must end an access token issued without a refresh token",
        ).toBe(undefined);
        expect(
          await isLive(othersToken),
          "revokeByUser must leave another user's tokens live",
        ).toBe(true);
        expect(
          await tokenService.revokeByUser(user.id),
          "revokeByUser answers true only when it removed a live token",
        ).toBe(false);
      });

      it("keeps the user's families revoked after revokeByUser [contract:token-store/revokebyuser/keeps-users-families-revoked-after]", async () => {
        const family = makeFamilyId();
        const parent = await saveFamilyMember(family);
        const successor = await familyMember(family);

        await tokenService.revokeByUser(user.id);
        expect(
          await tokenService.rotate(parent, successor),
          "a rotation after revokeByUser must not succeed",
        ).toBe(undefined);

        expect(
          await isLive(successor),
          "a successor a rotation saves after revokeByUser must be stored " +
            "already revoked, so a refresh racing the sweep cannot outlive it",
        ).toBe(false);
      });

      it("answers false for a user with no tokens [contract:token-store/revokebyuser/answers-false-user-no-tokens]", async () => {
        expect(await tokenService.revokeByUser("no-such-user")).toBe(false);
      });
    });

    describe("revokeCode", () => {
      it("revokes every token issued under a given authorization code [contract:token-store/revokecode/revokes-every-token-issued-under]", async () => {
        const code = "shared-code";
        const accessToken1 = crypto.randomUUID();
        const accessToken2 = crypto.randomUUID();
        await tokenService.save({
          accessToken: new Secret(accessToken1),
          code: new Secret(code),
          client,
          user,
        });
        await tokenService.save({
          accessToken: new Secret(accessToken2),
          code: new Secret(code),
          client,
          user,
        });
        const ok = await tokenService.revokeCode(code);
        expect(ok).toBe(true);
        expect(await tokenService.getToken(accessToken1)).toBe(undefined);
        expect(await tokenService.getToken(accessToken2)).toBe(undefined);
      });

      it("returns false when no tokens were issued for the code [contract:token-store/revokecode/returns-false-no-tokens-were]", async () => {
        expect(await tokenService.revokeCode("never-used")).toBe(false);
      });

      if (expectCodeClientCheck) {
        async function issueFromCode(code: string): Promise<string> {
          const accessToken = crypto.randomUUID();
          await tokenService.save({
            accessToken: new Secret(accessToken),
            code: new Secret(code),
            client,
            user,
          });
          return accessToken;
        }

        it("revokes nothing for a client other than the one the code's tokens were issued to [contract:token-store/revokecode/revokes-nothing-client-other-than]", async () => {
          const other = makeClient(2);
          await options.addClient(clientService, other);
          const accessToken = await issueFromCode("replayed-code");

          expect(
            await tokenService.revokeCode("replayed-code", other),
            "a client that could never have redeemed the code must not " +
              "revoke what it issued",
          ).toBe(false);
          expect(await tokenService.getToken(accessToken)).not.toBe(undefined);
        });

        it("revokes for the client the code's tokens were issued to, after another client was refused [contract:token-store/revokecode/revokes-client-codes-tokens-were]", async () => {
          const other = makeClient(2);
          await options.addClient(clientService, other);
          const accessToken = await issueFromCode("replayed-code");
          await tokenService.revokeCode("replayed-code", other);

          expect(await tokenService.revokeCode("replayed-code", client)).toBe(
            true,
          );
          expect(await tokenService.getToken(accessToken)).toBe(undefined);
        });

        it("revokes nothing in a rotated family for a client other than the one the code's tokens were issued to [contract:token-store/revokecode/revokes-nothing-rotated-family-client]", async () => {
          const other = makeClient(2);
          await options.addClient(clientService, other);
          const family = makeFamilyId();
          const issued = {
            ...(await familyMember(family)),
            code: new Secret("rotated-replayed-code"),
          };
          await tokenService.saveRefreshToken(issued);
          const rotated = await familyMember(family);
          await rotateTo(issued, rotated);

          expect(
            await tokenService.revokeCode("rotated-replayed-code", other),
          ).toBe(false);
          expect(
            await isLive(rotated),
            "the client check comes before any family is revoked — a " +
              "client that could never have redeemed the code must not end " +
              "the session rotated from it",
          ).toBe(true);
        });
      } else {
        it.skip("revokeCode ignores the presenting client — any client that presents a spent code revokes its tokens (revokeCodeChecksClient: false) [contract:token-store/revokecode/revokecode-ignores-presenting-client-any]", () => {});
      }

      if (expectCodeVerifierCheck) {
        async function issueBoundCode(
          code: string,
          codeVerifierHash?: string,
        ): Promise<string> {
          const accessToken = crypto.randomUUID();
          await tokenService.save({
            accessToken: new Secret(accessToken),
            code: new Secret(code),
            codeVerifierHash,
            client,
            user,
          });
          return accessToken;
        }

        it("revokes nothing for a codeVerifierHash other than the one the code's tokens were saved with [contract:token-store/revokecode/revokes-nothing-codeverifierhash-other-than]", async () => {
          const accessToken = await issueBoundCode(
            "bound-code",
            randomVerifierHash(),
          );

          expect(
            await tokenService.revokeCode(
              "bound-code",
              client,
              randomVerifierHash(),
            ),
            "a replay without the verifier that redeemed the code proves " +
              "nothing, so it must not revoke what the code issued",
          ).toBe(false);
          expect(await tokenService.getToken(accessToken)).not.toBe(undefined);
        });

        it("revokes for the codeVerifierHash the code's tokens were saved with, after another was refused [contract:token-store/revokecode/revokes-codeverifierhash-codes-tokens-were]", async () => {
          const codeVerifierHash = randomVerifierHash();
          const accessToken = await issueBoundCode(
            "bound-code",
            codeVerifierHash,
          );
          await tokenService.revokeCode(
            "bound-code",
            client,
            randomVerifierHash(),
          );

          expect(
            await tokenService.revokeCode(
              "bound-code",
              client,
              codeVerifierHash,
            ),
          ).toBe(true);
          expect(await tokenService.getToken(accessToken)).toBe(undefined);
        });

        if (expectCodeClientCheck) {
          it("revokes nothing for another client that presents the codeVerifierHash the code's tokens were saved with [contract:token-store/revokecode/revokes-nothing-another-client-presents]", async () => {
            const other = makeClient(2);
            await options.addClient(clientService, other);
            const codeVerifierHash = randomVerifierHash();
            const accessToken = await issueBoundCode(
              "bound-code",
              codeVerifierHash,
            );

            expect(
              await tokenService.revokeCode(
                "bound-code",
                other,
                codeVerifierHash,
              ),
              "a matching verifier does not lift the client check",
            ).toBe(false);
            expect(await tokenService.getToken(accessToken)).not.toBe(
              undefined,
            );
          });
        }

        it("revokes nothing for a codeVerifierHash when the code's tokens were saved without one [contract:token-store/revokecode/revokes-nothing-codeverifierhash-codes-tokens]", async () => {
          const accessToken = await issueBoundCode("unbound-code");

          expect(
            await tokenService.revokeCode(
              "unbound-code",
              client,
              randomVerifierHash(),
            ),
            "a code redeemed without PKCE binds no verifier, so no verifier " +
              "a replay presents can match it",
          ).toBe(false);
          expect(await tokenService.getToken(accessToken)).not.toBe(undefined);
        });

        it("revokes a code saved with a codeVerifierHash when none is passed, for a client that authenticated [contract:token-store/revokecode/revokes-code-saved-codeverifierhash-none]", async () => {
          const accessToken = await issueBoundCode(
            "bound-code",
            randomVerifierHash(),
          );

          expect(
            await tokenService.revokeCode("bound-code", client),
            "the grant omits codeVerifierHash for a client that " +
              "authenticated with its secret, where the client check suffices",
          ).toBe(true);
          expect(await tokenService.getToken(accessToken)).toBe(undefined);
        });

        it("revokes nothing in a rotated family for a codeVerifierHash other than the one the code's tokens were saved with [contract:token-store/revokecode/revokes-nothing-rotated-family-codeverifierhash]", async () => {
          const family = makeFamilyId();
          const issued = {
            ...(await familyMember(family)),
            code: new Secret("rotated-bound-code"),
            codeVerifierHash: randomVerifierHash(),
          };
          await tokenService.saveRefreshToken(issued);
          const rotated = await familyMember(family);
          await rotateTo(issued, rotated);

          expect(
            await tokenService.revokeCode(
              "rotated-bound-code",
              client,
              randomVerifierHash(),
            ),
          ).toBe(false);
          expect(
            await isLive(rotated),
            "the verifier check comes before any family is revoked — a " +
              "replay without the redeeming verifier must not end the " +
              "session rotated from the code",
          ).toBe(true);
        });
      } else {
        it.skip("revokeCode ignores the presented verifier — a replay that names a public client, with any verifier, revokes its spent code's tokens (revokeCodeChecksVerifier: false) [contract:token-store/revokecode/revokecode-ignores-presented-verifier-replay]", () => {});
      }
    });

    describe("refresh-token rotation family", () => {
      let family: string;
      let otherFamily: string;

      beforeEach(() => {
        family = makeFamilyId();
        otherFamily = makeFamilyId();
      });

      it("keeps a rotated-out refresh token findable, with its family [contract:token-store/refresh-token-rotation/keeps-rotated-out-refresh-token]", async () => {
        const token = await saveFamilyMember(family);
        await tokenService.revoke(token.refreshToken.expose(), "refresh_token");
        expect(
          await tokenService.getRefreshToken(token.refreshToken.expose()),
          "a rotated-out token must no longer refresh",
        ).toBe(undefined);
        const revoked = await tokenService.getRevokedRefreshToken(
          token.refreshToken.expose(),
        );
        assert(
          revoked !== undefined,
          "a revoked refresh token must stay findable — deleting the row " +
            "is what turns a replay into an ordinary unknown token",
        );
        expect(revoked.familyId).toBe(family);
      });

      it("does not report a live refresh token as revoked [contract:token-store/refresh-token-rotation/does-not-report-live-refresh]", async () => {
        const token = await saveFamilyMember(family);
        expect(
          await tokenService.getRevokedRefreshToken(
            token.refreshToken.expose(),
          ),
          "reporting a live token as revoked turns every legitimate " +
            "refresh into a detected replay",
        ).toBe(undefined);
      });

      it("returns undefined for a refresh token that was never issued [contract:token-store/refresh-token-rotation/returns-undefined-refresh-token-was]", async () => {
        expect(await tokenService.getRevokedRefreshToken("never-issued")).toBe(
          undefined,
        );
      });

      it("revokes every live member of a replayed token's family [contract:token-store/refresh-token-rotation/revokes-every-live-member-replayed]", async () => {
        const first = await saveFamilyMember(family);
        const second = await saveFamilyMember(family);
        expect(await tokenService.revokeFamily(family)).toBe(true);
        expect(
          await tokenService.getRefreshToken(first.refreshToken.expose()),
        ).toBe(undefined);
        expect(
          await tokenService.getRefreshToken(second.refreshToken.expose()),
        ).toBe(undefined);
        expect(
          await tokenService.getToken(second.accessToken.expose()),
          "the family's access tokens die with it — leaving them live " +
            "keeps the thief's session alive for their remaining lifetime",
        ).toBe(undefined);
      });

      it("leaves other families untouched [contract:token-store/refresh-token-rotation/leaves-other-families-untouched]", async () => {
        const mine = await saveFamilyMember(family);
        const theirs = await saveFamilyMember(otherFamily);
        await tokenService.revokeFamily(family);
        expect(
          await tokenService.getRefreshToken(mine.refreshToken.expose()),
        ).toBe(undefined);
        assert(
          (await tokenService.getRefreshToken(theirs.refreshToken.expose())) !==
            undefined,
          "one compromised family must not sign every other session out",
        );
      });

      it("returns false when the family has no live tokens [contract:token-store/refresh-token-rotation/returns-false-family-has-no]", async () => {
        expect(await tokenService.revokeFamily(makeFamilyId())).toBe(false);
      });

      it("rotates in one call: the parent is spent and stamped, the successor live [contract:token-store/refresh-token-rotation/rotates-call-parent-spent-stamped]", async () => {
        const parent = await saveFamilyMember(family);
        const next = await familyMember(family);
        const before = clock.now();

        const rotated = await tokenService.rotate(parent, next);

        expect(rotated?.refreshToken).toBe(next.refreshToken);
        expect(
          (await tokenService.getRefreshToken(next.refreshToken.expose()))
            ?.familyId,
        ).toBe(family);
        expect(await tokenService.getToken(next.accessToken.expose())).not.toBe(
          undefined,
        );
        expect(
          await tokenService.getRefreshToken(parent.refreshToken.expose()),
        ).toBe(undefined);
        expect(
          await tokenService.getToken(parent.accessToken.expose()),
          "rotation ends the parent's access token",
        ).toBe(undefined);
        const tombstone = await tokenService.getRevokedRefreshToken(
          parent.refreshToken.expose(),
        );
        expect(tombstone?.familyId).toBe(family);
        assert(
          tombstone?.rotatedAt instanceof Date &&
            tombstone.rotatedAt.getTime() >= before - 1000 &&
            tombstone.rotatedAt.getTime() <= clock.now() + 1000,
          "rotate must stamp rotatedAt, or the " +
            "refresh grant's replayGraceSeconds and the revocation " +
            "endpoint's family revocation stop applying",
        );
      });

      it("refuses to rotate a refresh token that is no longer live, persisting nothing [contract:token-store/refresh-token-rotation/refuses-rotate-refresh-token-no]", async () => {
        const parent = await saveFamilyMember(family);
        const first = await familyMember(family);
        const second = await familyMember(family);
        const revokedParent = await saveFamilyMember(family);
        const third = await familyMember(family);
        await tokenService.revoke(
          revokedParent.refreshToken.expose(),
          "refresh_token",
        );

        expect(await tokenService.rotate(parent, first)).not.toBe(undefined);
        expect(
          await tokenService.rotate(parent, second),
          "a refresh token is claimed once",
        ).toBe(undefined);
        expect(await tokenService.rotate(revokedParent, third)).toBe(undefined);
        for (const refused of [second, third]) {
          expect(
            await tokenService.getRefreshToken(refused.refreshToken.expose()),
          ).toBe(undefined);
          expect(
            await tokenService.getToken(refused.accessToken.expose()),
          ).toBe(undefined);
          expect(
            await tokenService.getRevokedRefreshToken(
              refused.refreshToken.expose(),
            ),
          ).toBe(undefined);
        }
      });

      it("finds a rotated-out token's family, so revoking it ends the live successor [contract:token-store/refresh-token-rotation/finds-rotated-out-tokens-family]", async () => {
        const rotatedOut = await saveFamilyMember(family);
        const successor = await familyMember(family);
        await rotateTo(rotatedOut, successor);
        const unrelated = await saveFamilyMember(otherFamily);

        const tombstone = await tokenService.getRevokedRefreshToken(
          rotatedOut.refreshToken.expose(),
        );
        assert(
          tombstone?.familyId === family && tombstone.rotatedAt,
          "the revocation endpoint finds the family to end from the " +
            "rotated-out token's record; without its familyId and " +
            "rotatedAt, a sign-out racing a refresh leaves the successor live",
        );
        expect(
          tombstone.client.id.toString(),
          "the endpoint revokes the family only for the client the token " +
            "was issued to",
        ).toBe(client.id.toString());
        expect(await tokenService.revokeFamily(tombstone.familyId)).toBe(true);
        expect(
          await tokenService.getRefreshToken(successor.refreshToken.expose()),
        ).toBe(undefined);
        expect(
          await tokenService.getToken(successor.accessToken.expose()),
        ).toBe(undefined);
        assert(
          (await tokenService.getRefreshToken(
            unrelated.refreshToken.expose(),
          )) !== undefined,
        );
      });

      it("revokes the rotated successors of a replayed code's tokens, leaving other families live [contract:token-store/refresh-token-rotation/revokes-rotated-successors-replayed-codes]", async () => {
        const code = "rotated-code";
        const issued = {
          ...(await familyMember(family)),
          code: new Secret(code),
        };
        await tokenService.saveRefreshToken(issued);
        const rotated = await familyMember(family);
        await rotateTo(issued, rotated);
        const latest = await familyMember(family);
        await rotateTo(rotated, latest);
        const unrelated = await saveFamilyMember(otherFamily);
        expect(await isLive(latest)).toBe(true);

        expect(
          await tokenService.revokeCode(code, client),
          "the replay ended a live token, so the grant must report it",
        ).toBe(true);
        expect(
          await tokenService.getRefreshToken(latest.refreshToken.expose()),
          "a rotated successor carries no code, so revoking only the " +
            "rows issued with the code leaves the stolen code's session " +
            "refreshing — revoke every live member of their families",
        ).toBe(undefined);
        expect(
          await tokenService.getToken(latest.accessToken.expose()),
          "the successor's access token ends with its family",
        ).toBe(undefined);
        expect(await tokenService.hasLiveRefreshToken(family)).toBe(false);
        assert(
          (await tokenService.getRefreshToken(
            unrelated.refreshToken.expose(),
          )) !== undefined,
          "a replayed code must not end families it did not issue",
        );
      });

      it("leaves rotatedAt unset on a token revoked other than by rotation [contract:token-store/refresh-token-rotation/leaves-rotatedat-unset-token-revoked]", async () => {
        const token = await saveFamilyMember(family);
        await tokenService.revoke(token.refreshToken.expose(), "refresh_token");
        const revoked = await tokenService.getRevokedRefreshToken(
          token.refreshToken.expose(),
        );
        expect(
          revoked?.rotatedAt,
          "a revoked token that looks rotated gets the replay grace a " +
            "signed-out session must never have",
        ).toBe(undefined);
      });

      it("reports whether a family still has a live refresh token [contract:token-store/refresh-token-rotation/reports-whether-family-still-has]", async () => {
        const token = await saveFamilyMember(family);
        await saveFamilyMember(otherFamily);
        expect(await tokenService.hasLiveRefreshToken(family)).toBe(true);
        await tokenService.revoke(token.refreshToken.expose(), "refresh_token");
        expect(
          await tokenService.hasLiveRefreshToken(family),
          "a family whose last token was revoked has no successor to protect",
        ).toBe(false);
        expect(await tokenService.hasLiveRefreshToken(otherFamily)).toBe(true);
        expect(await tokenService.hasLiveRefreshToken(makeFamilyId())).toBe(
          false,
        );
      });

      it("does not count an expired refresh token as live [contract:token-store/refresh-token-rotation/does-not-count-expired-refresh]", async () => {
        await saveFamilyMember(family, new Date(clock.now() - 1000));
        expect(
          await tokenService.hasLiveRefreshToken(family),
          "an expired successor cannot be used, so a replay of its " +
            "predecessor must not be excused as a straggler",
        ).toBe(false);
      });

      async function rotateOut(): Promise<{
        tombstone: RefreshToken<App>;
        successor: RefreshToken<App>;
      }> {
        const parent = await saveFamilyMember(family);
        const successor = await familyMember(family);
        assert(await tokenService.rotate(parent, successor));
        const tombstone = await tokenService.getRevokedRefreshToken(
          parent.refreshToken.expose(),
        );
        assert(
          tombstone?.familyId === family && tombstone.rotatedAt,
          "a store that judges the replay grace must still return every " +
            "rotated-out tombstone, with its family and rotatedAt; hiding " +
            "one inside the window hides the family from a sign-out " +
            "racing the refresh, which then leaves the successor live",
        );
        return { tombstone, successor };
      }

      it("returns the tombstone of a token inside its replay grace, so revoking it ends the successor [contract:token-store/refresh-token-rotation/returns-tombstone-token-inside-replay]", async () => {
        const { tombstone, successor } = await rotateOut();

        expect(
          await tokenService.isWithinReplayGrace(tombstone, 60),
          "a token rotated out a moment ago is inside a 60-second grace",
        ).toBe(true);
        expect(await tokenService.revokeFamily(tombstone.familyId!)).toBe(true);
        expect(
          await tokenService.getRefreshToken(successor.refreshToken.expose()),
        ).toBe(undefined);
      });

      it("judges a rotated-out token inside a one-second grace, then outside it once the second has passed [contract:token-store/refresh-token-rotation/judges-rotated-out-token-inside]", async () => {
        const { tombstone } = await rotateOut();

        expect(
          await tokenService.isWithinReplayGrace(tombstone, 1),
          "a token rotated out a moment ago is inside a one-second grace",
        ).toBe(true);

        await advance(1_200);

        expect(
          await tokenService.isWithinReplayGrace(tombstone, 1),
          "a grace that answers true regardless of elapsed time excuses " +
            "every replay while the family is live, which turns reuse " +
            "detection off",
        ).toBe(false);
        expect(await tokenService.isWithinReplayGrace(tombstone, 3600)).toBe(
          true,
        );
      });
    });
  });
}
