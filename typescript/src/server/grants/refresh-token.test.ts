import { Secret } from "../../models/secret.ts";
import { describe, expect, it, vi } from "vitest";
import { FakeTime } from "../../_test_fake-time.ts";
import { rejection } from "../../_test_assert.ts";
import type { RefreshToken, Token } from "../../models/token.ts";
import { Scope } from "../../models/scope.ts";
import {
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  ServerError,
} from "../../errors.ts";
import {
  basicAuthHeader,
  exchangeToken,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
} from "../../testing/_test_fixtures.ts";
import { generateToken } from "./grant.ts";
import { RefreshTokenGrant } from "./refresh-token.ts";
import {
  type TokenPolicy,
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

/** A client-authenticated refresh-token exchange for the given token. */
function refreshRequest(refreshToken: string): Request {
  return tokenRequest(
    { grant_type: "refresh_token", refresh_token: refreshToken },
    basicAuthHeader("client-1", "secret"),
  );
}

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = { id: "client-1", confidential: true };

async function createTestGrant() {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService({ userService });
  const tokenService = new MemoryTokenStore({ clientService, userService });

  await userService.add(testUser, "password");
  await clientService.add(testClient, "secret", testUser.id);

  const grant = withServices(
    new RefreshTokenGrant<{ client: TestClient; user: TestUser }>(),
    {
      clientService,
      tokenService,
      tokenPolicy,
      tokenGenerator,
    },
  );

  return { grant, clientService, tokenService };
}

/**
 * MemoryTokenStore subclass whose replay-grace verdict is fixed by the test,
 * standing in for a store that judges the grace on a clock the application
 * does not share.
 */
class StoreJudgedGraceTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  verdict = true;
  graceChecks: Array<{ refreshToken: string; graceSeconds: number }> = [];
  override isWithinReplayGrace(
    tombstone: RefreshToken<{ client: TestClient; user: TestUser }>,
    graceSeconds: number,
  ): Promise<boolean> {
    this.graceChecks.push({
      refreshToken: tombstone.refreshToken.expose(),
      graceSeconds,
    });
    return Promise.resolve(this.verdict);
  }
}

/**
 * MemoryTokenStore subclass that counts the storage calls a refresh makes,
 * to pin rotation onto `rotate` when a service implements it.
 */
class CountingTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  calls: string[] = [];
  refuseRotation = false;
  override rotate(
    current: RefreshToken<{ client: TestClient; user: TestUser }>,
    next: RefreshToken<{ client: TestClient; user: TestUser }>,
  ): Promise<RefreshToken<{ client: TestClient; user: TestUser }> | undefined> {
    this.calls.push("rotate");
    return this.refuseRotation
      ? Promise.resolve(undefined)
      : super.rotate(current, next);
  }
  override save(
    token: RefreshToken<{ client: TestClient; user: TestUser }>,
  ): Promise<RefreshToken<{ client: TestClient; user: TestUser }>>;
  override save(
    token: Token<{ client: TestClient; user: TestUser }>,
  ): Promise<Token<{ client: TestClient; user: TestUser }>>;
  override save(
    token:
      | Token<{ client: TestClient; user: TestUser }>
      | RefreshToken<{ client: TestClient; user: TestUser }>,
  ): Promise<
    | Token<{ client: TestClient; user: TestUser }>
    | RefreshToken<{ client: TestClient; user: TestUser }>
  > {
    this.calls.push("save");
    return super.saveRefreshToken(
      token as RefreshToken<{ client: TestClient; user: TestUser }>,
    );
  }
}

describe("RefreshTokenGrant", () => {
  describe("grantType", () => {
    it("should return refresh_token", async () => {
      const { grant } = await createTestGrant();
      expect(grant.grantType).toBe("refresh_token");
    });
  });

  describe("constructor", () => {
    it("should allow refresh tokens", async () => {
      const { grant } = await createTestGrant();
      expect(grant.allowRefreshToken).toBe(true);
    });
  });

  describe("token", () => {
    it("should throw InvalidRequestError when refresh-token missing", async () => {
      const { grant } = await createTestGrant();

      const request = tokenRequest({ grant_type: "refresh_token" });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidRequestError,
        "refresh_token parameter required",
      );
    });

    it("should throw InvalidGrantError for non-existent refresh token", async () => {
      const { grant } = await createTestGrant();

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "non-existent",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "invalid refresh_token",
      );
    });

    it("should throw InvalidGrantError for expired refresh token", async () => {
      const { grant, tokenService } = await createTestGrant();

      const expiredToken: RefreshToken<{ client: TestClient; user: TestUser }> =
        {
          accessToken: new Secret("access-123"),
          accessTokenExpiresAt: new Date(Date.now() - 1000),
          refreshToken: new Secret("refresh-123"),
          refreshTokenExpiresAt: new Date(Date.now() - 1000),
          client: testClient,
          user: testUser,
        };
      await tokenService.saveRefreshToken(expiredToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "invalid refresh_token",
      );
    });

    it("refuses a refresh token at the instant it expires (spec/expiry.yaml)", async () => {
      using time = new FakeTime(Date.UTC(2030, 0, 1));
      const { grant, tokenService } = await createTestGrant();
      await tokenService.saveRefreshToken({
        accessToken: new Secret("boundary-access"),
        accessTokenExpiresAt: new Date(time.now + 60_000),
        refreshToken: new Secret("boundary-refresh"),
        refreshTokenExpiresAt: new Date(time.now),
        client: testClient,
        user: testUser,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "refresh_token",
              refresh_token: "boundary-refresh",
            }),
            testClient,
          ),
        InvalidGrantError,
        "invalid refresh_token",
      );
    });

    it("should throw InvalidGrantError when refresh token belongs to different client", async () => {
      const { grant, tokenService, clientService } = await createTestGrant();

      const otherClient: TestClient = { id: "other-client" };
      await clientService.add(otherClient);

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: otherClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "refresh_token was issued to another client",
      );
      expect(
        await tokenService.getRefreshToken("refresh-123"),
        "another client's presentation must not spend the token",
      ).toBeDefined();
    });

    it("should issue new token for valid refresh token", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      const newToken = await exchangeToken(grant, request, testClient);

      expect(newToken.accessToken.expose() !== "old-access").toBe(true);
      expect(newToken.client.id).toBe(testClient.id);
      expect(newToken.user?.id).toBe(testUser.id);
    });

    it("refreshes from a stored record that carries no access token", async () => {
      const { grant, tokenService } = await createTestGrant();
      await tokenService.saveRefreshToken({
        accessToken: new Secret("old-access"),
        refreshToken: new Secret("refresh-123"),
        client: testClient,
        user: testUser,
      });
      expect(
        (
          await tokenService.getRefreshToken("refresh-123")
        )?.accessToken?.expose(),
      ).toBe("");

      const next = await exchangeToken(
        grant,
        tokenRequest({
          grant_type: "refresh_token",
          refresh_token: "refresh-123",
        }),
        testClient,
      );

      expect(next.accessToken.expose()).not.toBe("");
      expect(await tokenService.getToken("old-access")).toBeUndefined();
      expect(
        (await tokenService.getToken(next.accessToken.expose()))?.client.id,
      ).toBe(testClient.id);
    });

    it("should preserve scope from original token", async () => {
      const { grant, tokenService } = await createTestGrant();

      const scope = new Scope("read write");
      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
        scope,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      const newToken = await exchangeToken(grant, request, testClient);

      expect(newToken.scope?.toString()).toBe("read write");
    });

    it("narrows scope to the requested subset (RFC 6749 Section 6)", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write delete"),
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
        scope: "read write",
      });

      const newToken = await exchangeToken(grant, request, testClient);

      expect(newToken.scope?.toString()).toBe("read write");
    });

    it("rejects a requested scope outside the original grant", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
        scope: "read write",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidScopeError,
        "requested scope exceeds the scope of the original grant",
      );
    });

    it("keeps the original scope when no scope parameter is sent", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write"),
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      const newToken = await exchangeToken(grant, request, testClient);

      expect(newToken.scope?.toString()).toBe("read write");
    });

    it("should revoke old token", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      await exchangeToken(grant, request, testClient);

      const oldRefresh = await tokenService.getRefreshToken("refresh-123");
      expect(oldRefresh).toBe(undefined);
    });

    it("should save new token", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      const newToken = await exchangeToken(grant, request, testClient);

      const savedToken = await tokenService.getToken(
        newToken.accessToken.expose(),
      );
      expect(savedToken?.accessToken).toStrictEqual(newToken.accessToken);
    });

    it("should work with token that has no expiration", async () => {
      const { grant, tokenService } = await createTestGrant();

      const existingToken: RefreshToken<{
        client: TestClient;
        user: TestUser;
      }> = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        client: testClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest({
        grant_type: "refresh_token",
        refresh_token: "refresh-123",
      });

      const newToken = await exchangeToken(grant, request, testClient);

      expect(typeof newToken.accessToken.expose()).toBe("string");
      expect(newToken.accessToken.expose() !== "old-access").toBe(true);
    });
  });

  describe("atomic rotation", () => {
    async function seed(
      userService: MemoryUserService<TestUser>,
      clientService: MemoryClientService<{
        client: TestClient;
        user: TestUser;
      }>,
    ) {
      await userService.add(testUser, "password");
      await clientService.add(testClient, "secret", testUser.id);
      const client = (await clientService.get("client-1"))!;
      const parent: RefreshToken<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret(crypto.randomUUID()),
        accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
        refreshToken: new Secret(crypto.randomUUID()),
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
        client,
        user: testUser,
        familyId: crypto.randomUUID(),
      };
      return { client, parent };
    }

    async function countingGrant() {
      const userService = new MemoryUserService<TestUser>();
      const clientService = new MemoryClientService<{
        client: TestClient;
        user: TestUser;
      }>({
        userService,
      });
      const tokenService = new CountingTokenService({
        clientService,
        userService,
      });
      const { client, parent } = await seed(userService, clientService);
      await tokenService.save(parent);
      tokenService.calls = [];
      const grant = withServices(
        new RefreshTokenGrant<{ client: TestClient; user: TestUser }>(),
        {
          clientService,
          tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );
      return { grant, tokenService, client, parent };
    }

    it("rotates through rotate when the store implements it, never a claim and a save", async () => {
      const { grant, tokenService, client, parent } = await countingGrant();

      const rotated = await exchangeToken(
        grant,
        refreshRequest(parent.refreshToken.expose()),
        client,
      );

      expect(tokenService.calls).toStrictEqual(["rotate"]);
      expect(rotated.familyId).toBe(parent.familyId);
      expect(
        (await tokenService.getRefreshToken(rotated.refreshToken.expose()))
          ?.familyId,
      ).toBe(parent.familyId);
      expect(
        await tokenService.getRefreshToken(parent.refreshToken.expose()),
      ).toBe(undefined);
    });

    it("answers invalid_grant when rotate refuses the claim", async () => {
      const { grant, tokenService, client, parent } = await countingGrant();
      tokenService.refuseRotation = true;

      await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(parent.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
        "refresh_token was already consumed",
      );
      expect(tokenService.calls).toStrictEqual(["rotate"]);
    });
  });

  describe("reuse detection", () => {
    async function seedRefreshToken(
      tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
      clientService: MemoryClientService<{
        client: TestClient;
        user: TestUser;
      }>,
    ): Promise<RefreshToken<{ client: TestClient; user: TestUser }>> {
      const client = (await clientService.get("client-1"))!;
      const token: RefreshToken<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret(crypto.randomUUID()),
        accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
        refreshToken: new Secret(crypto.randomUUID()),
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
        client,
        user: testUser,
        familyId: crypto.randomUUID(),
      };
      await tokenService.saveRefreshToken(token);
      return token;
    }

    it("refuses a revoked refresh token whose stored client id is not a string, since reuse detection compares ids with ===", async () => {
      const { grant, clientService, tokenService } = await createTestGrant();
      const original = await seedRefreshToken(tokenService, clientService);
      const client = (await clientService.get("client-1"))!;
      using _ = vi
        .spyOn(tokenService, "getRevokedRefreshToken")
        .mockResolvedValue({
          ...original,
          client: { ...client, id: 1 as unknown as string },
        });

      const error = await rejection(
        () => exchangeToken(grant, refreshRequest("rotated-out"), client),
        ServerError,
      );
      expect(error.message).toBe(
        "the token store returned a revoked refresh token whose client id is not a string",
      );
    });

    it("rotations inherit the ancestor's familyId", async () => {
      const { grant, clientService, tokenService } = await createTestGrant();
      const original = await seedRefreshToken(tokenService, clientService);

      const rotated = await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        (await clientService.get("client-1"))!,
      );
      expect(rotated.familyId).toBe(original.familyId);

      const stored = await tokenService.getRefreshToken(
        rotated.refreshToken.expose(),
      );
      expect(stored?.familyId).toBe(original.familyId);
    });

    it("replaying a rotated-out token revokes the family and reports the event", async () => {
      const reuseEvents: Array<{ familyId: string; familyRevoked: boolean }> =
        [];
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const tokenService = new MemoryTokenStore({
        clientService,
        userService,
      });
      await userService.add(testUser, "password");
      await clientService.add(testClient, "secret", testUser.id);
      const grant = withServices(
        new RefreshTokenGrant<{ client: TestClient; user: TestUser }>({
          onTokenReuse: (event) => {
            reuseEvents.push({
              familyId: event.familyId,
              familyRevoked: event.familyRevoked,
            });
          },
        }),
        {
          clientService,
          tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const original = await seedRefreshToken(tokenService, clientService);
      const client = (await clientService.get("client-1"))!;
      const rotated = await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      );

      await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(original.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
      );
      expect(reuseEvents.length).toBe(1);
      expect(reuseEvents[0].familyId).toBe(original.familyId);
      expect(reuseEvents[0].familyRevoked).toBe(true);

      expect(
        await tokenService.getRefreshToken(rotated.refreshToken.expose()),
      ).toBe(undefined);
      await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(rotated.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
      );
    });

    it("keeps invalid_grant when onTokenReuse throws (fire-and-forget)", async () => {
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const tokenService = new MemoryTokenStore({
        clientService,
        userService,
      });
      await userService.add(testUser, "password");
      await clientService.add(testClient, "secret", testUser.id);
      const grant = withServices(
        new RefreshTokenGrant<{ client: TestClient; user: TestUser }>({
          onTokenReuse: () => {
            throw new Error("audit sink down");
          },
        }),
        {
          clientService,
          tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const original = await seedRefreshToken(tokenService, clientService);
      const client = (await clientService.get("client-1"))!;
      await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      );

      const error = await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(original.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
      );
      expect(error.status).toBe(400);
    });
  });

  describe("replay grace", () => {
    describe("judged by the token service's isWithinReplayGrace", () => {
      async function graceGrant(replayGraceSeconds?: number) {
        const userService = new MemoryUserService();
        const clientService = new MemoryClientService({ userService });
        const tokenService = new MemoryTokenStore<{
          client: TestClient;
          user: TestUser;
        }>({
          clientService,
          userService,
        });
        await userService.add(testUser, "password");
        await clientService.add(testClient, "secret", testUser.id);
        const reuseEvents: string[] = [];
        const grant = withServices(
          new RefreshTokenGrant<{ client: TestClient; user: TestUser }>({
            onTokenReuse: (event) => {
              reuseEvents.push(event.familyId);
            },
            ...(replayGraceSeconds === undefined ? {} : { replayGraceSeconds }),
          }),
          {
            clientService,
            tokenService,
            tokenPolicy,
            tokenGenerator,
          },
        );
        const client = (await clientService.get("client-1"))!;
        const original: RefreshToken<{ client: TestClient; user: TestUser }> = {
          accessToken: new Secret(crypto.randomUUID()),
          accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
          refreshToken: new Secret(crypto.randomUUID()),
          refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
          client,
          user: testUser,
          familyId: crypto.randomUUID(),
        };
        await tokenService.saveRefreshToken(original);
        const rotated = await exchangeToken(
          grant,
          refreshRequest(original.refreshToken.expose()),
          client,
        );
        return {
          grant,
          tokenService,
          client,
          original,
          rotated,
          reuseEvents,
        };
      }

      it("answers invalid_grant without revoking the family for a replay inside the window", async () => {
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await graceGrant(30);

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
          "the successor must survive a replay inside the grace",
        ).not.toBe(undefined);
        const next = await exchangeToken(
          grant,
          refreshRequest(rotated.refreshToken.expose()),
          client,
        );
        expect(next.familyId).toBe(original.familyId);
      });

      it("revokes the family as before once the window has passed", async () => {
        using time = new FakeTime();
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await graceGrant(30);
        time.tick(30_001);

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
        ).toBe(undefined);
      });

      it("revokes the family two minutes after rotation, a whole number of minutes past", async () => {
        using time = new FakeTime();
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await graceGrant(30);
        time.tick(120_000);

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
        ).toBe(undefined);
      });

      it("treats a replay inside the window as reuse when no successor is live", async () => {
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await graceGrant(30);
        await tokenService.revoke(
          rotated.refreshToken.expose(),
          "refresh_token",
        );

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
      });

      it("treats a token revoked other than by rotation as reuse inside the window", async () => {
        const { grant, tokenService, client, rotated, reuseEvents } =
          await graceGrant(30);
        const sibling: RefreshToken<{ client: TestClient; user: TestUser }> = {
          ...rotated,
          accessToken: new Secret(crypto.randomUUID()),
          refreshToken: new Secret(crypto.randomUUID()),
        };
        await tokenService.saveRefreshToken(sibling);
        await tokenService.revoke(
          sibling.refreshToken.expose(),
          "refresh_token",
        );

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(sibling.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([rotated.familyId]);
      });

      it("is off by default, so a replay right after rotation revokes the family", async () => {
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await graceGrant();

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
        ).toBe(undefined);
      });

      it("keeps the family of a thief who rotated first when the client replays inside the window", async () => {
        const { grant, tokenService, client, rotated, reuseEvents } =
          await graceGrant(30);
        const stolen = rotated.refreshToken;
        const thiefToken = await exchangeToken(
          grant,
          refreshRequest(stolen.expose()),
          client,
        );

        await rejection(
          () => exchangeToken(grant, refreshRequest(stolen.expose()), client),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([]);
        const thiefNext = await exchangeToken(
          grant,
          refreshRequest(thiefToken.refreshToken.expose()),
          client,
        );
        expect(thiefNext.familyId).toBe(rotated.familyId);
        expect(
          await tokenService.getRefreshToken(thiefNext.refreshToken.expose()),
        ).not.toBe(undefined);
      });
    });

    describe("with a token service that judges the window", () => {
      async function storeJudgedGrant(replayGraceSeconds?: number) {
        const userService = new MemoryUserService();
        const clientService = new MemoryClientService({ userService });
        const tokenService = new StoreJudgedGraceTokenService({
          clientService,
          userService,
        });
        await userService.add(testUser, "password");
        await clientService.add(testClient, "secret", testUser.id);
        const reuseEvents: string[] = [];
        const grant = withServices(
          new RefreshTokenGrant<{ client: TestClient; user: TestUser }>({
            onTokenReuse: (event) => {
              reuseEvents.push(event.familyId);
            },
            ...(replayGraceSeconds === undefined ? {} : { replayGraceSeconds }),
          }),
          {
            clientService,
            tokenService,
            tokenPolicy,
            tokenGenerator,
          },
        );
        const client = (await clientService.get("client-1"))!;
        const original: RefreshToken<{ client: TestClient; user: TestUser }> = {
          accessToken: new Secret(crypto.randomUUID()),
          accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
          refreshToken: new Secret(crypto.randomUUID()),
          refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
          client,
          user: testUser,
          familyId: crypto.randomUUID(),
        };
        await tokenService.saveRefreshToken(original);
        const rotated = await exchangeToken(
          grant,
          refreshRequest(original.refreshToken.expose()),
          client,
        );
        return { grant, tokenService, client, original, rotated, reuseEvents };
      }

      it("excuses a replay the store places inside the window after the application clock has left it", async () => {
        using time = new FakeTime();
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await storeJudgedGrant(30);
        time.tick(60_000);

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(tokenService.graceChecks).toStrictEqual([
          { refreshToken: original.refreshToken.expose(), graceSeconds: 30 },
        ]);
        expect(reuseEvents).toStrictEqual([]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
          "the store's clock decides the window, not the application's",
        ).not.toBe(undefined);
      });

      it("treats a replay as reuse once the application clock is past the grace by more than the clock tolerance, whatever the store says", async () => {
        using time = new FakeTime();
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await storeJudgedGrant(30);
        time.tick((30 + 300 + 1) * 1000);

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
          "a store check that ignores elapsed time must not keep excusing " +
            "replays while the family lives",
        ).toBe(undefined);
      });

      it("treats a replay as reuse when the rotation is further in the future than the clock tolerance, whatever the store says", async () => {
        using time = new FakeTime();
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await storeJudgedGrant(30);
        vi.setSystemTime(time.now - (300 + 1) * 1000);

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
        ).toBe(undefined);
      });

      it("treats a replay as reuse when the store places it outside the window, however recent by the application clock", async () => {
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await storeJudgedGrant(30);
        tokenService.verdict = false;

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
        expect(
          await tokenService.getRefreshToken(rotated.refreshToken.expose()),
        ).toBe(undefined);
      });

      it("still requires a live successor when the store places the replay inside the window", async () => {
        const { grant, tokenService, client, original, rotated, reuseEvents } =
          await storeJudgedGrant(30);
        await tokenService.revoke(
          rotated.refreshToken.expose(),
          "refresh_token",
        );

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(reuseEvents).toStrictEqual([original.familyId]);
      });

      it("does not ask the store when the grace is off", async () => {
        const { grant, tokenService, client, original, reuseEvents } =
          await storeJudgedGrant();

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(original.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(tokenService.graceChecks).toStrictEqual([]);
        expect(reuseEvents).toStrictEqual([original.familyId]);
      });

      it("does not excuse a token revoked other than by rotation, whatever the store says", async () => {
        const { grant, tokenService, client, rotated, reuseEvents } =
          await storeJudgedGrant(30);
        const sibling: RefreshToken<{ client: TestClient; user: TestUser }> = {
          ...rotated,
          accessToken: new Secret(crypto.randomUUID()),
          refreshToken: new Secret(crypto.randomUUID()),
        };
        await tokenService.saveRefreshToken(sibling);
        await tokenService.revoke(
          sibling.refreshToken.expose(),
          "refresh_token",
        );

        await rejection(
          () =>
            exchangeToken(
              grant,
              refreshRequest(sibling.refreshToken.expose()),
              client,
            ),
          InvalidGrantError,
        );

        expect(tokenService.graceChecks).toStrictEqual([]);
        expect(reuseEvents).toStrictEqual([rotated.familyId]);
      });
    });

    it("refuses a grace that is not a non-negative number of seconds", () => {
      for (const replayGraceSeconds of [-1, Number.NaN, Infinity]) {
        expect(
          () =>
            new RefreshTokenGrant({
              replayGraceSeconds,
            }),
        ).toThrow(RangeError);
      }
    });
  });

  describe("family lifetime cap", () => {
    const START = new Date("2026-01-01T00:00:00.000Z");
    const DAY = 24 * 60 * 60 * 1000;

    async function createCappedGrant(
      options: {
        refreshTokenMaxLifetime?: number;
        client?: TestClient;
      } = {},
    ) {
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const tokenService = new MemoryTokenStore<{
        client: TestClient;
        user: TestUser;
      }>({
        clientService,
        userService,
      });
      const defaults = defaultTokenPolicy<{
        client: TestClient;
        user: TestUser;
      }>({
        refreshTokenLifetime: Math.min(
          7 * 24 * 60 * 60,
          options.refreshTokenMaxLifetime ?? Infinity,
        ),
        refreshTokenMaxLifetime: options.refreshTokenMaxLifetime,
      });
      const tokenPolicy: TokenPolicy<{ client: TestClient; user: TestUser }> = {
        ...defaults,
        refreshTokenFamilyExpiresAt: (client, user, familyCreatedAt, scope) =>
          client.refreshTokenMaxLifetime === undefined
            ? defaults.refreshTokenFamilyExpiresAt(
                client,
                user,
                familyCreatedAt,
                scope,
              )
            : Promise.resolve(
                new Date(
                  familyCreatedAt.getTime() +
                    client.refreshTokenMaxLifetime * 1000,
                ),
              ),
      };
      const services = { tokenPolicy, tokenGenerator };
      await userService.add(testUser, "password");
      await clientService.add(
        options.client ?? testClient,
        "secret",
        testUser.id,
      );
      const grant = withServices(
        new RefreshTokenGrant<{ client: TestClient; user: TestUser }>(),
        { clientService, tokenService, ...services },
      );
      const client = (await clientService.get("client-1"))!;
      return { grant, client, clientService, tokenService, services };
    }

    async function seedFamily(
      tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
      client: TestClient,
      familyCreatedAt: Date | undefined,
    ): Promise<RefreshToken<{ client: TestClient; user: TestUser }>> {
      const token: RefreshToken<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret(crypto.randomUUID()),
        accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
        refreshToken: new Secret(crypto.randomUUID()),
        refreshTokenExpiresAt: new Date(Date.now() + 7 * DAY),
        client,
        user: testUser,
        familyId: crypto.randomUUID(),
        familyCreatedAt,
      };
      await tokenService.saveRefreshToken(token);
      return token;
    }

    it("keeps the sliding expiry while the cap is further out", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      const original = await seedFamily(tokenService, client, new Date());

      const rotated = (await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(rotated.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 7 * DAY,
      );
    });

    it("truncates the sliding expiry to the family's absolute cap", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      const original = await seedFamily(
        tokenService,
        client,
        new Date(START.getTime() - 29 * DAY),
      );

      const rotated = (await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(rotated.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + DAY,
      );
    });

    it("rejects the exchange once the family's absolute cap is spent", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      const original = await seedFamily(
        tokenService,
        client,
        new Date(START.getTime() - 30 * DAY),
      );

      await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(original.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
        "refresh_token family expired",
      );
    });

    it("anchors the cap at the family's creation, not the last rotation", async () => {
      using time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      let current = await seedFamily(tokenService, client, new Date());

      for (let rotation = 0; rotation < 5; rotation++) {
        time.tick(5 * DAY);
        current = (await exchangeToken(
          grant,
          refreshRequest(current.refreshToken.expose()),
          client,
        )) as RefreshToken<{ client: TestClient; user: TestUser }>;
        expect(current.familyCreatedAt?.getTime()).toBe(START.getTime());
      }

      expect(current.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 30 * DAY,
      );

      time.tick(6 * DAY);
      await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(current.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
        "invalid refresh_token",
      );
    });

    it("renews the full sliding lifetime when no cap is configured", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant();
      const original = await seedFamily(
        tokenService,
        client,
        new Date(START.getTime() - 60 * DAY),
      );

      const rotated = (await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(rotated.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 7 * DAY,
      );
    });

    it("leaves a record without a family anchor uncapped", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      const original = await seedFamily(tokenService, client, undefined);

      const rotated = (await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(rotated.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 7 * DAY,
      );
    });

    it("clamps the rotated access token to the family ceiling", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      const familyCreatedAt = new Date(START.getTime() - 30 * DAY + 600_000);
      const original = await seedFamily(tokenService, client, familyCreatedAt);

      const rotated = await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      );

      expect(
        rotated.accessTokenExpiresAt?.getTime(),
        "an access token minted just under the ceiling must not outlive it",
      ).toBe(familyCreatedAt.getTime() + 30 * DAY);
    });

    it("clamps a new family's access token when the cap is shorter than the access lifetime", async () => {
      using _time = new FakeTime(START);
      const { grant, client, services } = await createCappedGrant({
        refreshTokenMaxLifetime: 600,
      });

      const issued = (await generateToken(grant, services, {
        client,
        user: testUser,
      })) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(issued.accessTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 600_000,
      );
      expect(issued.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 600_000,
      );
    });

    it("anchors an anchorless record's rotation, capping the family from there", async () => {
      using time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
      });
      const original = await seedFamily(tokenService, client, undefined);

      const rotated = (await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(rotated.familyCreatedAt?.getTime()).toBe(START.getTime());
      const stored = await tokenService.getRefreshToken(
        rotated.refreshToken.expose(),
      );
      expect(stored?.familyCreatedAt?.getTime()).toBe(START.getTime());

      time.tick(31 * DAY);
      await rejection(
        () =>
          exchangeToken(
            grant,
            refreshRequest(rotated.refreshToken.expose()),
            client,
          ),
        InvalidGrantError,
      );
    });

    it("caps per client when the client declares its own maximum", async () => {
      using _time = new FakeTime(START);
      const { grant, client, tokenService } = await createCappedGrant({
        refreshTokenMaxLifetime: 30 * 24 * 60 * 60,
        client: { id: "client-1", refreshTokenMaxLifetime: 10 * 24 * 60 * 60 },
      });
      const original = await seedFamily(
        tokenService,
        client,
        new Date(START.getTime() - 5 * DAY),
      );

      const rotated = (await exchangeToken(
        grant,
        refreshRequest(original.refreshToken.expose()),
        client,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect(rotated.refreshTokenExpiresAt?.getTime()).toBe(
        START.getTime() + 5 * DAY,
      );
    });
  });
});
