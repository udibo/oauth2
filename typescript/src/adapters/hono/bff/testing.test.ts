import { Secret } from "../../../models/secret.ts";
import { describe, expect, it } from "vitest";
import { Hono } from "hono";

import { DirectClient } from "../../../client/mod.ts";
import { HonoResourceServer } from "../resource-server.ts";
import { createMemoryAuthorizationServer } from "../../../testing/server.ts";
import type { TestClient, TestUser } from "../../../testing/_test_fixtures.ts";
import { runSuiteInChild } from "../../../testing/contract/_test_child.ts";

import { LeaselessLockStore } from "./_test_leaseless_lock_store.ts";
import { MemoryAuthRequestStorageFactory } from "./auth-request-store.ts";
import { HonoBff } from "./bff.ts";
import {
  EncryptedCookieSessionStore,
  MemorySessionStore,
} from "./session-store.ts";
import {
  createAuthenticatedTestSession,
  createTestSession,
  forceTokenExpiry,
  readTestSession,
  runSessionStoreContractTests,
} from "./testing.ts";

const ISSUER = "http://localhost";

async function buildBff(
  options: {
    sessionStore?: ConstructorParameters<typeof HonoBff>[0]["sessionStore"];
  } = {},
) {
  const oauth = await createMemoryAuthorizationServer<{
    client: TestClient;
    user: TestUser;
  }>({
    issuer: ISSUER,
    users: [{ user: { id: "u1", username: "alice" }, password: "pw" }],
    clients: [
      {
        client: {
          id: "spa",
          grants: ["authorization_code", "refresh_token"],
          redirectUris: [`${ISSUER}/auth/callback`],
        },
        secret: "shh",
        ownerUserId: "u1",
      },
    ],
  });
  const oauthClient = new DirectClient({
    clientId: "spa",
    clientSecret: "shh",
    redirectUri: `${ISSUER}/auth/callback`,
    endpoints: {
      authorization: `${ISSUER}/oauth2/authorize`,
      token: `${ISSUER}/oauth2/token`,
    },
    idTokenKeys: { keys: [] },
    expectedIssuer: "https://auth.example.com",
    fetch: oauth.fetch,
  });
  const resourceServer = new HonoResourceServer<{
    client: TestClient;
    user: TestUser;
  }>({
    resolve: () => ({
      services: { tokenService: oauth.services.tokenService },
    }),
  });
  const bff = new HonoBff({
    client: oauthClient,
    cookie: { secure: false },
    defaultReturnTo: "/",
    resourceServer,
    sessionStore: options.sessionStore ?? new MemorySessionStore(),
    authRequestStorage: new MemoryAuthRequestStorageFactory(),
  });
  return { oauth, bff, oauthClient, resourceServer };
}

describe("createTestSession", () => {
  it("seeds a session that drives a protected route without the login flow", async () => {
    const { oauth, bff } = await buildBff();
    const accessToken = await oauth.services.tokenGenerator.generateAccessToken(
      {
        client: (await oauth.services.clientService.get("spa"))!,
        user: (await oauth.services.userService.get("u1"))!,
      },
    );
    await oauth.services.tokenService.save({
      accessToken: Secret.from(accessToken),
      client: (await oauth.services.clientService.get("spa"))!,
      user: (await oauth.services.userService.get("u1"))!,
    });

    const cookie = await createTestSession(bff, {
      tokens: { accessToken: new Secret(Secret.from(accessToken).expose()) },
      user: { sub: "u1", name: "Alice" },
    });

    const app = new Hono();
    app.use("/api/*", bff.protect());
    app.get("/api/me", (c) => c.json({ ok: true, sub: "u1" }));

    const res = await app.request("/api/me", {
      headers: { cookie, [bff.csrfHeaderName!]: "1" },
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toStrictEqual({ ok: true, sub: "u1" });
  });

  it("readTestSession returns the data we just stored", async () => {
    const { bff } = await buildBff();
    const cookie = await createTestSession(bff, {
      tokens: { accessToken: new Secret("tok-1") },
      refreshToken: "ref-1",
      user: { sub: "u9" },
    });
    const data = await readTestSession(bff, cookie);
    expect(data?.tokens.accessToken?.expose()).toStrictEqual("tok-1");
    expect(data?.refreshToken?.expose()).toStrictEqual("ref-1");
    expect(data?.user).toStrictEqual({ sub: "u9" });
  });
});

describe("createAuthenticatedTestSession", () => {
  it("mints+registers a token and seeds a session for a protected route in one call", async () => {
    const { oauth, bff } = await buildBff();
    const client = (await oauth.services.clientService.get("spa"))!;
    const user = (await oauth.services.userService.get("u1"))!;

    const cookie = await createAuthenticatedTestSession(bff, {
      tokenService: oauth.services.tokenService,
      client,
      user,
      claims: { sub: "u1", name: "Alice" },
    });

    const app = new Hono();
    app.use("/api/*", bff.protect());
    app.get("/api/me", (c) => c.json({ ok: true, sub: "u1" }));

    const res = await app.request("/api/me", {
      headers: { cookie, [bff.csrfHeaderName!]: "1" },
    });
    expect(res.status).toBe(200);
    expect(await res.json()).toStrictEqual({ ok: true, sub: "u1" });
  });
});

describe("forceTokenExpiry", () => {
  it("ages the token so attachToken triggers a refresh", async () => {
    const { oauth, bff } = await buildBff();
    const client = (await oauth.services.clientService.get("spa"))!;
    const user = (await oauth.services.userService.get("u1"))!;
    const accessToken = await oauth.services.tokenGenerator.generateAccessToken(
      { client, user },
    );
    const refreshToken =
      await oauth.services.tokenGenerator.generateRefreshToken({
        client,
        user,
      });
    await oauth.services.tokenService.saveRefreshToken({
      accessToken: Secret.from(accessToken),
      accessTokenExpiresAt: new Date(Date.now() + 60_000),
      refreshToken: Secret.from(refreshToken),
      refreshTokenExpiresAt: new Date(Date.now() + 600_000),
      client,
      user,
    });

    const cookie = await createTestSession(bff, {
      tokens: { accessToken: new Secret(Secret.from(accessToken).expose()) },
      refreshToken: Secret.from(refreshToken).expose(),
    });

    const aged = await forceTokenExpiry(bff, cookie);
    const sessionAfterAging = await readTestSession(bff, aged);
    expect(
      sessionAfterAging!.tokens.accessTokenExpiresAtMs! < Date.now(),
    ).toStrictEqual(true);

    const app = new Hono();
    const inboundTokensSeen: string[] = [];
    app.use("/api/*", bff.attachToken(), async (c, next) => {
      inboundTokensSeen.push(c.req.raw.headers.get("Authorization") ?? "");
      await next();
    });
    app.get("/api/probe", (c) => c.text("ok"));

    const res = await app.request("/api/probe", {
      headers: { cookie: aged, [bff.csrfHeaderName!]: "1" },
    });
    expect(res.status).toBe(200);
    expect(inboundTokensSeen.length).toBe(1);
    const authHeader = inboundTokensSeen[0];
    expect(authHeader.startsWith("Bearer ")).toStrictEqual(true);
    expect(
      authHeader === `Bearer ${Secret.from(accessToken).expose()}`,
      "expected attachToken to swap the expired token for the refreshed one",
    ).toStrictEqual(false);
  });
});

runSessionStoreContractTests({
  describeName: "MemorySessionStore satisfies SessionStore contract",
  makeStore: () => new MemorySessionStore(),
});

runSessionStoreContractTests({
  describeName:
    "MemorySessionStore with an expiring refresh lease satisfies SessionStore contract",
  makeStore: () =>
    new MemorySessionStore({ refreshLeaseMs: 1000, refreshLockWaitMs: 5000 }),
});

runSessionStoreContractTests({
  describeName: "EncryptedCookieSessionStore satisfies SessionStore contract",
  makeStore: () =>
    new EncryptedCookieSessionStore({
      secret: crypto.getRandomValues(new Uint8Array(32)),
    }),
  destroyClearsRead: false,
  makeBoundedStore: (maxAgeMs) =>
    new EncryptedCookieSessionStore({
      secret: crypto.getRandomValues(new Uint8Array(32)),
      maxAgeMs,
    }),
});

runSessionStoreContractTests({
  describeName:
    "a store whose lock never expires satisfies SessionStore contract without a lease",
  makeStore: () => new LeaselessLockStore(),
  refreshLockNeverExpires: true,
});

describe("runSessionStoreContractTests with default options", () => {
  it("fails every lease case for a store whose expiring lock passes no lease", async () => {
    const run = await runSuiteInChild(
      "src/adapters/hono/bff/_test_leaseless_lock_suite.ts",
    );
    const failed = run.tests.filter((test) => test.status === "failed");
    const leaseCases = [
      "withRefreshLock passes a lease that writes the session while the lock is held",
      "withRefreshLock's lease refuses to write or destroy once its call has settled",
      "withRefreshLock's lease cannot act while a later call holds the lock",
      "withRefreshLock's lease destroys the session only while it stores the given refresh token",
      "withRefreshLock's lease never restores a destroyed session",
    ];

    expect(
      run.exitCode,
      `the suite must fail this store:\n${run.output}`,
    ).not.toBe(0);
    expect(
      failed.map((test) =>
        leaseCases.find((name) => test.fullName.endsWith(name)),
      ),
    ).toStrictEqual(leaseCases);
    for (const test of failed) {
      expect(test.failureMessages.join("\n")).toContain(
        "withRefreshLock passed the refresh no lease",
      );
    }
    expect(
      run.tests.filter((test) => test.status === "skipped"),
      "a lease case must fail, never skip, when the store does not declare " +
        "that its lock never expires",
    ).toStrictEqual([]);
  });
});
