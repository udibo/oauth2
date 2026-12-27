import { describe, expect, it } from "vitest";
import { thrown } from "../../_test_assert.ts";
import { Scope } from "../../models/scope.ts";
import { ManualClock } from "../../testing/clock.ts";
import type { TestClient, TestUser } from "../../testing/_test_fixtures.ts";
import { authorizationCodeServiceDefaults } from "./authorization-code.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "./token.ts";

const testClient: TestClient = { id: "client-1" };
const testUser: TestUser = { id: "user-1", username: "testuser" };
const START = Date.parse("2026-01-01T00:00:00.000Z");

describe("opaqueTokenGenerator", () => {
  it("generates a distinct opaque access and refresh token each call", async () => {
    const generator = opaqueTokenGenerator<{
      client: TestClient;
      user: TestUser;
    }>();
    const request = { client: testClient, user: testUser };
    const tokens = [
      await generator.generateAccessToken(request),
      await generator.generateAccessToken(request),
      await generator.generateRefreshToken(request),
    ];
    expect(new Set(tokens).size).toBe(3);
  });
});

describe("defaultTokenPolicy", () => {
  it("accepts the requested scope unchanged", async () => {
    const scope = new Scope("read");
    const defaults = defaultTokenPolicy<{
      client: TestClient;
      user: TestUser;
    }>();
    expect(
      await defaults.acceptedScope(testClient, testUser, scope),
    ).toStrictEqual({ kind: "accept" });
    expect(
      await defaults.acceptedScope(testClient, testUser, undefined),
    ).toStrictEqual({ kind: "accept" });
  });

  it("expires access tokens after an hour and refresh tokens after 14 days by default", async () => {
    const defaults = defaultTokenPolicy<{ client: TestClient; user: TestUser }>(
      {
        clock: new ManualClock(START),
      },
    );
    expect(
      (await defaults.accessTokenExpiresAt(testClient, testUser))?.getTime(),
    ).toBe(START + 3600 * 1000);
    expect(
      (await defaults.refreshTokenExpiresAt(testClient, testUser))?.getTime(),
    ).toBe(START + 1209600 * 1000);
  });

  it("reads the configured lifetimes from the clock at each call", async () => {
    const clock = new ManualClock(START);
    const defaults = defaultTokenPolicy<{ client: TestClient; user: TestUser }>(
      {
        accessTokenLifetimeSeconds: 60,
        refreshTokenLifetimeSeconds: 120,
        clock,
      },
    );
    clock.advance(5000);
    expect(
      (await defaults.accessTokenExpiresAt(testClient, testUser))?.getTime(),
    ).toBe(START + 5000 + 60 * 1000);
    expect(
      (await defaults.refreshTokenExpiresAt(testClient, testUser))?.getTime(),
    ).toBe(START + 5000 + 120 * 1000);
  });

  describe("refreshTokenMaxLifetime", () => {
    it("rejects a sliding lifetime longer than the absolute cap", () => {
      thrown(
        () =>
          defaultTokenPolicy({
            refreshTokenLifetimeSeconds: 1209600,
            refreshTokenMaxLifetimeSeconds: 86400,
          }),
        TypeError,
        "refreshTokenLifetime must not exceed refreshTokenMaxLifetime",
      );
    });

    it("rejects the default sliding lifetime against a shorter cap", () => {
      thrown(
        () => defaultTokenPolicy({ refreshTokenMaxLifetimeSeconds: 86400 }),
        TypeError,
      );
    });

    it("accepts a sliding lifetime equal to the cap", async () => {
      const defaults = defaultTokenPolicy<{
        client: TestClient;
        user: TestUser;
      }>({
        refreshTokenLifetimeSeconds: 86400,
        refreshTokenMaxLifetimeSeconds: 86400,
      });
      const familyCreatedAt = new Date(START);
      expect(
        (
          await defaults.refreshTokenFamilyExpiresAt(
            testClient,
            testUser,
            familyCreatedAt,
          )
        )?.getTime(),
      ).toBe(START + 86400 * 1000);
    });
  });

  describe("refreshTokenFamilyExpiresAt", () => {
    it("caps the family at its anchor plus the maximum lifetime", async () => {
      const defaults = defaultTokenPolicy<{
        client: TestClient;
        user: TestUser;
      }>({
        refreshTokenLifetimeSeconds: 86400,
        refreshTokenMaxLifetimeSeconds: 2592000,
      });
      const familyCreatedAt = new Date(START);

      const expiresAt = await defaults.refreshTokenFamilyExpiresAt(
        testClient,
        testUser,
        familyCreatedAt,
      );

      expect(expiresAt?.getTime()).toBe(START + 2592000 * 1000);
    });

    it("leaves the family uncapped when no maximum is configured", async () => {
      const defaults = defaultTokenPolicy<{
        client: TestClient;
        user: TestUser;
      }>();
      expect(
        await defaults.refreshTokenFamilyExpiresAt(
          testClient,
          testUser,
          new Date(),
        ),
      ).toBe(undefined);
    });
  });
});

describe("authorizationCodeServiceDefaults", () => {
  it("expires a code ten minutes from now by default", async () => {
    const defaults = authorizationCodeServiceDefaults<{
      client: TestClient;
      user: TestUser;
    }>({
      clock: new ManualClock(START),
    });
    expect((await defaults.expiresAt(testClient, testUser)).getTime()).toBe(
      START + 600 * 1000,
    );
  });

  it("expires a code after the configured lifetime on the clock's time", async () => {
    const clock = new ManualClock(START);
    const defaults = authorizationCodeServiceDefaults<{
      client: TestClient;
      user: TestUser;
    }>({
      lifetimeSeconds: 30,
      clock,
    });
    clock.advance(1000);
    expect((await defaults.expiresAt(testClient, testUser)).getTime()).toBe(
      START + 1000 + 30 * 1000,
    );
  });

  it("generates a distinct opaque code each call", async () => {
    const defaults = authorizationCodeServiceDefaults<{
      client: TestClient;
      user: TestUser;
    }>();
    const codes = new Set([
      await defaults.generateCode(testClient, testUser),
      await defaults.generateCode(testClient, testUser),
    ]);
    expect(codes.size).toBe(2);
  });
});

it("diagnoses old lifetime settings even on a spread", () => {
  const policy = { clock: new ManualClock(START), refreshTokenLifetime: 4 };
  expect(() => defaultTokenPolicy(policy)).toThrow(
    "refreshTokenLifetimeSeconds",
  );
  const code = { clock: new ManualClock(START), lifetime: 3 };
  expect(() => authorizationCodeServiceDefaults(code)).toThrow(
    "lifetimeSeconds",
  );
});
