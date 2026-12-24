import { Secret } from "../../../models/secret.ts";
import { assert, beforeEach, describe, expect, it, vi } from "vitest";
import { rejection, thrown } from "../../../_test_assert.ts";
import { Hono } from "hono";

import { AuthorizationCodeGrant } from "../../../server/grants/authorization-code.ts";
import {
  AuthorizationServer,
  localAuthServerFetch,
} from "../../../server/authorization-server.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
} from "../../../testing/_test_fixtures.ts";
import {
  type AuthRequestRecord,
  restoreAuthRequestRecord,
  type StoredAuthRequestRecord,
  storedAuthRequestRecord,
} from "../../../client/mod.ts";
import { DirectClient } from "../../../client/mod.ts";

import {
  EncryptedCookieAuthRequestStorage,
  encryptedCookieAuthRequestStorage,
  type EncryptedCookieAuthRequestStorageOptions,
  MemoryAuthRequestStorageFactory,
} from "./auth-request-store.ts";
import { HonoBff } from "./bff.ts";
import { EncryptedCookieSessionStore } from "./session-store.ts";
import { sealJson, unsealJson } from "../../../utils/crypto.ts";
import { FakeTime } from "../../../_test_fake-time.ts";
import {
  AUTH_REQUEST_COOKIE_KEY_INFO,
  deriveCookieKey,
  SESSION_COOKIE_KEY_INFO,
} from "./_cookie-keys.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../../../server/services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const SECRET = "test-secret-at-least-32-bytes-long!!";
const OTHER_SECRET = "another-secret-at-least-32-bytes-long";
const COOKIE_NAME = "oauth2_auth_request";

const ISSUER = "http://localhost";
const TOKEN_URL = `${ISSUER}/token`;
const AUTHORIZE_URL = `${ISSUER}/authorize`;
const REDIRECT_URI = `${ISSUER}/auth/callback`;

function record(overrides: Partial<AuthRequestRecord> = {}): AuthRequestRecord {
  return {
    codeVerifier: new Secret("verifier"),
    returnTo: "/home",
    createdAt: Date.now(),
    ...overrides,
  };
}

function cookieHeader(response: Response, name: string): string | undefined {
  const setCookie = response.headers.get("set-cookie");
  if (!setCookie) return undefined;
  const match = new RegExp(`${name}=([^;]*)`).exec(setCookie);
  if (!match || match[1] === "") return undefined;
  return `${name}=${match[1]}`;
}

/** An app exposing the storage's operations, driven over real cookies. */
function storageApp(options: EncryptedCookieAuthRequestStorageOptions) {
  const store = new EncryptedCookieAuthRequestStorage(options);
  const app = new Hono();
  app.post("/set", async (c) => {
    const body = await c.req.json<{
      state: string;
      value: StoredAuthRequestRecord;
    }>();
    await store
      .forRequest(c)
      .set(body.state, restoreAuthRequestRecord(body.value));
    return c.body(null, 204);
  });
  app.get("/get", async (c) => {
    const found = await store.forRequest(c).get(c.req.query("state")!);
    return c.json(found ? storedAuthRequestRecord(found) : null);
  });
  app.post("/take", async (c) => {
    const found = await store.forRequest(c).take(c.req.query("state")!);
    return c.json(found ? storedAuthRequestRecord(found) : null);
  });
  app.post("/delete", async (c) => {
    await store.forRequest(c).delete(c.req.query("state")!);
    return c.body(null, 204);
  });
  app.post("/clear", async (c) => {
    await store.forRequest(c).clear();
    return c.body(null, 204);
  });
  return app;
}

async function seal(
  app: Hono,
  entries: Array<[string, AuthRequestRecord]>,
): Promise<string | undefined> {
  let cookie: string | undefined;
  for (const [state, value] of entries) {
    const response = await app.request("/set", {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(cookie ? { cookie } : {}),
      },
      body: JSON.stringify({ state, value: storedAuthRequestRecord(value) }),
    });
    expect(response.status).toBe(204);
    cookie = cookieHeader(response, COOKIE_NAME) ?? cookie;
  }
  return cookie;
}

async function readBack(
  app: Hono,
  cookie: string | undefined,
  state: string,
): Promise<AuthRequestRecord | null> {
  const response = await app.request(`/get?state=${state}`, {
    headers: cookie ? { cookie } : {},
  });
  const stored: StoredAuthRequestRecord | null = await response.json();
  return stored ? restoreAuthRequestRecord(stored) : null;
}

describe("encryptedCookieAuthRequestStorage", () => {
  it("builds the same storage as the class constructor", () => {
    const storage = encryptedCookieAuthRequestStorage({ secret: SECRET });
    assert(storage instanceof EncryptedCookieAuthRequestStorage);
  });
});

describe("EncryptedCookieAuthRequestStorage", () => {
  const app = storageApp({ secret: SECRET, cookie: { secure: false } });

  it("round-trips a record through the cookie", async () => {
    const value = record();
    const cookie = await seal(app, [["state-1", value]]);
    expect(await readBack(app, cookie, "state-1")).toStrictEqual(value);
  });

  it("takes a record once, leaving the other pending sign-ins", async () => {
    const value = record();
    const other = record();
    const cookie = await seal(app, [
      ["state-1", value],
      ["state-2", other],
    ]);
    const take = (sent: string | undefined) =>
      app.request("/take?state=state-1", {
        method: "POST",
        headers: sent ? { cookie: sent } : {},
      });

    const taken = await take(cookie);
    expect(restoreAuthRequestRecord(await taken.json())).toStrictEqual(value);
    const remaining = cookieHeader(taken, COOKIE_NAME);
    expect(await readBack(app, remaining, "state-1")).toBe(null);
    expect(await readBack(app, remaining, "state-2")).toStrictEqual(other);
    expect(await (await take(remaining)).json()).toBe(null);
  });

  it("round-trips the max_age and scope source recorded at login, null included", async () => {
    const pinned = record({ maxAge: 300, scopeForwarded: true });
    const unpinned = record({ maxAge: null, scopeForwarded: false });
    const cookie = await seal(app, [
      ["state-1", pinned],
      ["state-2", unpinned],
    ]);
    expect(await readBack(app, cookie, "state-1")).toStrictEqual(pinned);
    expect(await readBack(app, cookie, "state-2")).toStrictEqual(unpinned);
  });

  it("marks the cookie HttpOnly and SameSite=Lax so it survives the IdP redirect", async () => {
    const response = await app.request("/set", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        state: "state-1",
        value: storedAuthRequestRecord(record()),
      }),
    });
    const setCookie = response.headers.get("set-cookie") ?? "";
    expect(/HttpOnly/i.test(setCookie)).toBe(true);
    expect(/SameSite=Lax/i.test(setCookie)).toBe(true);
  });

  it("reads nothing from a cookie sealed with a different secret", async () => {
    const cookie = await seal(app, [["state-1", record()]]);
    const other = storageApp({
      secret: OTHER_SECRET,
      cookie: { secure: false },
    });
    expect(await readBack(other, cookie, "state-1")).toStrictEqual(null);
  });

  it("opens a cookie sealed before keyContext existed when none is set", async () => {
    using _time = new FakeTime(1_800_000_000_000 + 1_000);
    const sealedBeforeKeyContextExisted =
      "__Host-oauth2_auth_request=fY5oCRKT_zrn4R8qV-JBziRa63cQgxzV6_TnnhDkaXYRqIOMAQXTacYjKeph5EknAmYqXLfJ4kwklEXWFi8NHEY7SrLen4JxukXhXw5afNNJATebFOz-ymezkgs8CFPFi5a4Ml_2ee2ezNEjFKlfLw";
    const unbound = storageApp({
      secret: "fixture-secret-at-least-32-bytes-long!!",
    });
    expect(
      await readBack(unbound, sealedBeforeKeyContextExisted, "state-1"),
    ).toStrictEqual({
      codeVerifier: new Secret("verifier"),
      returnTo: "/home",
      createdAt: 1_800_000_000_000,
    });
  });

  it("round-trips under a keyContext", async () => {
    const bound = storageApp({
      secret: SECRET,
      keyContext: "client-a",
      cookie: { secure: false },
    });
    const value = record();
    const cookie = await seal(bound, [["state-1", value]]);
    expect(await readBack(bound, cookie, "state-1")).toStrictEqual(value);
  });

  it("opens nothing sealed under the same secret and another keyContext", async () => {
    const appA = storageApp({
      secret: SECRET,
      keyContext: "client-a",
      cookie: { secure: false },
    });
    const appB = storageApp({
      secret: SECRET,
      keyContext: "client-b",
      cookie: { secure: false },
    });
    const fromA = await seal(appA, [["state-1", record()]]);
    const fromB = await seal(appB, [["state-1", record()]]);
    expect(await readBack(appB, fromA, "state-1")).toStrictEqual(null);
    expect(await readBack(appA, fromB, "state-1")).toStrictEqual(null);
  });

  it("keeps a storage with a keyContext and one without apart, in both directions", async () => {
    const bound = storageApp({
      secret: SECRET,
      keyContext: "client-a",
      cookie: { secure: false },
    });
    const fromBound = await seal(bound, [["state-1", record()]]);
    const fromUnbound = await seal(app, [["state-1", record()]]);
    expect(await readBack(app, fromBound, "state-1")).toStrictEqual(null);
    expect(await readBack(bound, fromUnbound, "state-1")).toStrictEqual(null);
  });

  it("refuses at construction a keyContext too long for the key derivation", async () => {
    const longest = "a".repeat(
      1024 - `${AUTH_REQUEST_COOKIE_KEY_INFO}:context:`.length,
    );
    const bound = storageApp({
      secret: SECRET,
      keyContext: longest,
      cookie: { secure: false },
    });
    const value = record();
    const cookie = await seal(bound, [["state-1", value]]);
    expect(await readBack(bound, cookie, "state-1")).toStrictEqual(value);
    expect(
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            keyContext: `${longest}a`,
          }),
      ).message,
    ).toContain("keyContext is too long");
  });

  it("refuses a keyContext containing a lone surrogate", () => {
    expect(
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            keyContext: "app-\ud800",
          }),
      ).message,
    ).toContain("keyContext must be well-formed Unicode");
  });

  it("refuses an empty keyContext", () => {
    expect(
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            keyContext: "",
          }),
      ).message,
    ).toContain("keyContext must not be empty");
  });

  it("reads no pending sign-in from an authentic cookie of another shape", async () => {
    const key = await deriveCookieKey(SECRET, AUTH_REQUEST_COOKIE_KEY_INFO);
    const payloads: unknown[] = [
      { "state-1": null },
      { "state-1": "record" },
      { "state-1": { codeVerifier: "verifier", returnTo: "/home" } },
      { "state-1": { ...record(), createdAt: String(Date.now()) } },
      [record()],
      "state-1",
      42,
      null,
    ];
    for (const payload of payloads) {
      const cookie = `${COOKIE_NAME}=${await sealJson(key, payload)}`;
      const response = await app.request("/get?state=state-1", {
        headers: { cookie },
      });
      expect(response.status, JSON.stringify(payload)).toBe(200);
      expect(await response.json(), JSON.stringify(payload)).toBe(null);
    }
  });

  it("reads no pending sign-in from a malformed cookie", async () => {
    for (const value of [
      "not-a-real-cookie",
      "%E0%A4%A",
      "!!!",
      "AAAAAAAAAAAAAAAAAA",
      "x".repeat(4000),
    ]) {
      const response = await app.request("/get?state=state-1", {
        headers: { cookie: `${COOKIE_NAME}=${value}` },
      });
      expect(response.status, value).toBe(200);
      expect(await response.json(), value).toBe(null);
    }
  });

  it("reads no pending sign-in under a key an object inherits", async () => {
    const store = new EncryptedCookieAuthRequestStorage({
      secret: SECRET,
      cookie: { secure: false },
    });
    async function get(
      cookie: string | undefined,
      state: string,
    ): Promise<AuthRequestRecord | null> {
      let found: AuthRequestRecord | null = null;
      const direct = new Hono();
      direct.get("/", async (c) => {
        found = await store.forRequest(c).get(state);
        return c.body(null, 204);
      });
      await direct.request("/", { headers: cookie ? { cookie } : {} });
      return found;
    }

    const cookie = await seal(app, [["state-1", record()]]);
    for (const state of [
      "constructor",
      "__proto__",
      "toString",
      "hasOwnProperty",
    ]) {
      expect(await get(undefined, state), state).toBe(null);
      expect(await get(cookie, state), state).toBe(null);
    }
    expect((await get(cookie, "state-1"))?.returnTo).toBe("/home");
  });

  it("rejects a secret shorter than 16 bytes on first use", async () => {
    const store = new EncryptedCookieAuthRequestStorage({
      secret: "x".repeat(15),
      cookie: { secure: false },
    });
    let failure: unknown;
    const app = new Hono();
    app.get("/", async (c) => {
      failure = await rejection(() =>
        store.forRequest(c).set("state-1", record()),
      );
      return c.body(null, 204);
    });
    await app.request("/");
    assert(failure instanceof Error);
    expect(failure.message).toMatch(/at least 16 bytes/);
  });

  it("drops records older than the ttl", async () => {
    const cookie = await seal(app, [
      ["state-1", record({ createdAt: Date.now() - 11 * 60 * 1000 })],
    ]);
    expect(await readBack(app, cookie, "state-1")).toStrictEqual(null);
  });

  it("keeps concurrent sign-ins up to maxPending, evicting the oldest", async () => {
    const now = Date.now();
    const cookie = await seal(app, [
      ["oldest", record({ createdAt: now - 3000 })],
      ["older", record({ createdAt: now - 2000 })],
      ["newer", record({ createdAt: now - 1000 })],
      ["newest", record({ createdAt: now })],
    ]);

    expect(await readBack(app, cookie, "oldest")).toStrictEqual(null);
    expect((await readBack(app, cookie, "older"))?.createdAt).toBe(now - 2000);
    expect((await readBack(app, cookie, "newest"))?.createdAt).toBe(now);
  });

  it("drops the oldest pending records rather than emit a cookie past the browser's 4096-byte limit", async () => {
    const now = Date.now();
    const longReturnTo = `/${"a".repeat(2047)}`;
    const cookie = await seal(app, [
      ["oldest", record({ returnTo: longReturnTo, createdAt: now - 2000 })],
      ["older", record({ returnTo: longReturnTo, createdAt: now - 1000 })],
      ["newest", record({ returnTo: longReturnTo, createdAt: now })],
    ]);

    expect(cookie!.length).toBeLessThanOrEqual(4096);
    expect(await readBack(app, cookie, "oldest")).toStrictEqual(null);
    expect((await readBack(app, cookie, "newest"))?.returnTo).toBe(
      longReturnTo,
    );
  });

  it("never drops the record being written, even when another instance's clock stamped an existing one later", async () => {
    const now = Date.now();
    const longReturnTo = `/${"a".repeat(2047)}`;
    const cookie = await seal(app, [
      ["skewed", record({ returnTo: longReturnTo, createdAt: now + 60_000 })],
      ["current", record({ returnTo: longReturnTo, createdAt: now })],
    ]);

    expect((await readBack(app, cookie, "current"))?.returnTo).toBe(
      longReturnTo,
    );
    expect(await readBack(app, cookie, "skewed")).toStrictEqual(null);

    const single = storageApp({
      secret: SECRET,
      cookie: { secure: false },
      maxPending: 1,
    });
    const singleCookie = await seal(single, [
      ["skewed", record({ createdAt: now + 60_000 })],
      ["current", record({ createdAt: now })],
    ]);
    expect((await readBack(single, singleCookie, "current"))?.createdAt).toBe(
      now,
    );
  });

  it("refuses a maxPending that is not a positive integer", () => {
    for (const maxPending of [0, -1, 1.5, Number.NaN]) {
      expect(
        () =>
          new EncryptedCookieAuthRequestStorage({ secret: SECRET, maxPending }),
        `maxPending ${maxPending}`,
      ).toThrow(RangeError);
    }
  });

  it("starts no key derivation until a request touches the storage", async () => {
    using deriveKey = vi.spyOn(crypto.subtle, "deriveKey");
    const lazy = storageApp({ secret: SECRET, cookie: { secure: false } });
    expect(deriveKey).toHaveBeenCalledTimes(0);

    await seal(lazy, [["state-1", record()]]);
    expect(deriveKey).toHaveBeenCalledTimes(1);
  });

  it("forgets a record after delete", async () => {
    const cookie = await seal(app, [["state-1", record()]]);
    const response = await app.request("/delete?state=state-1", {
      method: "POST",
      headers: cookie ? { cookie } : {},
    });
    expect(response.status).toBe(204);
    expect(
      await readBack(app, cookieHeader(response, COOKIE_NAME), "state-1"),
    ).toStrictEqual(null);
  });

  it("clears every pending record at once", async () => {
    const cookie = await seal(app, [
      ["state-1", record()],
      ["state-2", record()],
    ]);
    const response = await app.request("/clear", {
      method: "POST",
      headers: cookie ? { cookie } : {},
    });
    expect(
      await readBack(app, cookieHeader(response, COOKIE_NAME), "state-1"),
    ).toStrictEqual(null);
  });

  describe("cookie name", () => {
    async function setCookieHeader(
      options: EncryptedCookieAuthRequestStorageOptions,
    ): Promise<string> {
      const response = await storageApp(options).request("/set", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          state: "state-1",
          value: storedAuthRequestRecord(record()),
        }),
      });
      return response.headers.get("set-cookie") ?? "";
    }

    it("defaults to __Host- + Secure + Path=/ with no Domain", async () => {
      const setCookie = await setCookieHeader({ secret: SECRET });
      expect(setCookie.includes("__Host-oauth2_auth_request=")).toBe(true);
      expect(setCookie.includes("Secure")).toBe(true);
      expect(setCookie.includes("Path=/")).toBe(true);
      expect(setCookie.includes("Domain=")).toBe(false);
    });

    it("drops the __Host- prefix when Secure is disabled (local HTTP)", async () => {
      const setCookie = await setCookieHeader({
        secret: SECRET,
        cookie: { secure: false },
      });
      expect(setCookie.includes("__Host-")).toBe(false);
      expect(/(^|[^-])oauth2_auth_request=/.test(setCookie)).toBe(true);
    });

    it("drops the __Host- prefix when a domain is set", async () => {
      const setCookie = await setCookieHeader({
        secret: SECRET,
        cookie: { domain: "example.com" },
      });
      expect(setCookie.includes("__Host-")).toBe(false);
      expect(setCookie.includes("Domain=example.com")).toBe(true);
    });

    it("drops the __Host- prefix when the path is not /", async () => {
      const setCookie = await setCookieHeader({
        secret: SECRET,
        cookie: { path: "/auth" },
      });
      expect(setCookie.includes("__Host-")).toBe(false);
      expect(setCookie.includes("Path=/auth")).toBe(true);
    });

    it("round-trips under the prefixed default name", async () => {
      const secureApp = storageApp({ secret: SECRET });
      const value = record();
      const response = await secureApp.request("/set", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          state: "state-1",
          value: storedAuthRequestRecord(value),
        }),
      });
      const cookie = cookieHeader(response, "__Host-oauth2_auth_request");
      expect(await readBack(secureApp, cookie, "state-1")).toStrictEqual(value);
    });

    it("honors an explicit unprefixed name alongside a domain", async () => {
      const setCookie = await setCookieHeader({
        secret: SECRET,
        cookie: { name: "pending", domain: "example.com" },
      });
      expect(setCookie.includes("pending=")).toBe(true);
      expect(setCookie.includes("__Host-")).toBe(false);
    });

    it("throws when an explicit __Host- name is combined with secure: false", () => {
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { name: "__Host-pending", secure: false },
          }),
        Error,
        "cookie.secure is false",
      );
    });

    it("throws when an explicit __Host- name is combined with a domain", () => {
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { name: "__Host-pending", domain: "example.com" },
          }),
        Error,
        'cookie.domain is "example.com"',
      );
    });

    it("throws when an explicit __Host- name is combined with a non-/ path", () => {
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { name: "__Host-pending", path: "/auth" },
          }),
        Error,
        'cookie.path is "/auth"',
      );
    });

    it("throws when an explicit __Secure- name is combined with secure: false", () => {
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { name: "__Secure-pending", secure: false },
          }),
        Error,
        '"__Secure-" prefix',
      );
    });

    it("matches the prefixes case-insensitively, as browsers do", () => {
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { name: "__host-pending", domain: "example.com" },
          }),
        Error,
        '"__Host-" prefix',
      );
    });

    it("names the lost pending request in the error", () => {
      thrown(
        () =>
          new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { name: "__Host-pending", secure: false },
          }),
        Error,
        "unknown state parameter",
      );
    });
  });
});

const testUser: TestUser = { id: "user-1", username: "demo" };
const testClient: TestClient = {
  id: "bff-client",
  confidential: true,
  grants: ["authorization_code"],
  redirectUris: [REDIRECT_URI],
};
const CLIENT_SECRET = "shh";

/**
 * Builds an authorization server plus a factory for independent BFF instances
 * over it — one instance per simulated isolate, sharing nothing in process.
 */
async function buildFixture() {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService({ userService });
  const authorizationCodeService = new MemoryAuthorizationCodeService({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore({
    clientService,
    userService,
    authorizationCodeService,
  });

  await userService.add(testUser, "password");
  await clientService.add(testClient, CLIENT_SECRET, testUser.id);

  const authServer = new AuthorizationServer({
    resolve: () => ({
      services: {
        clientService,
        tokenService,
        authorizationCodeService,
        tokenPolicy,
        tokenGenerator,
      },
      issuer: ISSUER,
      tokenEndpoint: TOKEN_URL,
      authorizationEndpoint: AUTHORIZE_URL,
    }),
    grants: {
      authorizationCode: new AuthorizationCodeGrant(),
    },
  });

  function isolate(options: { statelessAuthRequests: boolean }) {
    const client = new DirectClient({
      clientId: testClient.id,
      clientSecret: CLIENT_SECRET,
      redirectUri: REDIRECT_URI,
      endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      fetch: localAuthServerFetch(authServer),
    });
    const bff = new HonoBff({
      client,
      defaultReturnTo: "/home",
      cookie: { secure: false },
      csrf: { enabled: false },
      sessionStore: new EncryptedCookieSessionStore({ secret: SECRET }),
      authRequestStorage: options.statelessAuthRequests
        ? new EncryptedCookieAuthRequestStorage({
            secret: SECRET,
            cookie: { secure: false },
          })
        : new MemoryAuthRequestStorageFactory(),
    });
    const app = new Hono();
    app.route("/auth", bff.routes());
    return app;
  }

  return { authServer, isolate };
}

async function followAuthorize(
  authServer: AuthorizationServer<{ client: TestClient; user: TestUser }>,
  authorizeUrl: string,
): Promise<string> {
  const response = await authServer.handleAuthorizeRequest(
    new Request(authorizeUrl),
    () => Promise.resolve({ user: testUser }),
  );
  expect(response.status).toBe(302);
  return response.headers.get("Location")!;
}

describe("BFF sign-in across isolates", () => {
  let fixture: Awaited<ReturnType<typeof buildFixture>>;

  beforeEach(async () => {
    fixture = await buildFixture();
  });

  async function signIn(statelessAuthRequests: boolean): Promise<Response> {
    const login = await fixture
      .isolate({ statelessAuthRequests })
      .request("/auth/login");
    expect(login.status).toBe(302);
    await login.body?.cancel();

    const callbackUrl = await followAuthorize(
      fixture.authServer,
      login.headers.get("location")!,
    );
    const browser = login.headers
      .getSetCookie()
      .map((cookie) => cookie.split(";")[0])
      .filter((pair) => !pair.endsWith("="));

    // A different instance than the one that started the flow.
    return await fixture
      .isolate({ statelessAuthRequests })
      .request(new URL(callbackUrl).pathname + new URL(callbackUrl).search, {
        headers: { cookie: browser.join("; ") },
      });
  }

  it("completes when the pending request rides in a cookie", async () => {
    const response = await signIn(true);
    expect(response.status).toBe(302);
    expect(response.headers.get("location")).toBe("/home");
    await response.body?.cancel();
  });

  it("fails when the pending request lives in the starting isolate's memory", async () => {
    const response = await signIn(false);
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_grant");
  });
});

const SESSION_COOKIE_NAME = "oauth2_session";

function cookieValue(response: Response, name: string): string {
  const value = cookieHeader(response, name)?.slice(name.length + 1);
  assert(value, `expected the response to set ${name}`);
  return value;
}

describe("one secret given to both encrypted-cookie stores", () => {
  let fixture: Awaited<ReturnType<typeof buildFixture>>;

  beforeEach(async () => {
    fixture = await buildFixture();
  });

  async function pendingSignInCookie(): Promise<string> {
    const login = await fixture
      .isolate({ statelessAuthRequests: true })
      .request("/auth/login");
    expect(login.status).toBe(302);
    await login.body?.cancel();
    return cookieValue(login, COOKIE_NAME);
  }

  function sessionCookie(): Promise<string> {
    return new EncryptedCookieSessionStore({ secret: SECRET }).create({
      tokens: { accessToken: new Secret("access"), tokenType: "Bearer" },
      refreshToken: new Secret("refresh"),
      user: { sub: testUser.id },
      createdAt: Date.now(),
      updatedAt: Date.now(),
    });
  }

  it("opens no session from a pending sign-in cookie", async () => {
    const sessions = new EncryptedCookieSessionStore({ secret: SECRET });
    expect(await sessions.read(await pendingSignInCookie())).toBe(null);
  });

  it("opens no pending sign-in from a session cookie", async () => {
    const pending = storageApp({ secret: SECRET, cookie: { secure: false } });
    const cookie = `${COOKIE_NAME}=${await sessionCookie()}`;
    expect(await readBack(pending, cookie, "data")).toStrictEqual(null);
    expect(await readBack(pending, cookie, "issuedAt")).toStrictEqual(null);
  });

  it("answers the session probe signed out when the session cookie carries a pending sign-in", async () => {
    const response = await fixture
      .isolate({ statelessAuthRequests: true })
      .request("/auth/session", {
        headers: {
          cookie: `${SESSION_COOKIE_NAME}=${await pendingSignInCookie()}`,
        },
      });
    expect(response.status).toBe(200);
    expect(await response.json()).toStrictEqual({
      isAuthenticated: false,
      user: null,
    });
  });

  it("refuses a callback whose pending sign-in cookie carries a session", async () => {
    const isolate = fixture.isolate({ statelessAuthRequests: true });
    const login = await isolate.request("/auth/login");
    expect(login.status).toBe(302);
    await login.body?.cancel();
    const callbackUrl = new URL(
      await followAuthorize(fixture.authServer, login.headers.get("location")!),
    );
    const session = await sessionCookie();
    const cookie = login.headers
      .getSetCookie()
      .map((cookie) => cookie.split(";")[0])
      .filter((pair) => !pair.endsWith("="))
      .map((pair) =>
        pair.startsWith(`${COOKIE_NAME}=`) ? `${COOKIE_NAME}=${session}` : pair,
      )
      .join("; ");
    expect(cookie).toContain(`${COOKIE_NAME}=${session}`);

    const response = await isolate.request(
      callbackUrl.pathname + callbackUrl.search,
      { headers: { cookie } },
    );
    expect(response.status).toBe(400);
    expect((await response.json()).error).toBe("invalid_grant");
  });
});

describe("one secret and one keyContext given to both encrypted-cookie stores", () => {
  const KEY_CONTEXT = "client-a";

  it("opens no session from a pending sign-in cookie", async () => {
    const pending = storageApp({
      secret: SECRET,
      keyContext: KEY_CONTEXT,
      cookie: { secure: false },
    });
    const cookie = await seal(pending, [["data", record()]]);
    assert(cookie);
    const sessions = new EncryptedCookieSessionStore({
      secret: SECRET,
      keyContext: KEY_CONTEXT,
    });
    expect(await sessions.read(cookie.slice(COOKIE_NAME.length + 1))).toBe(
      null,
    );
  });

  it("opens no pending sign-in from a session cookie", async () => {
    const pending = storageApp({
      secret: SECRET,
      keyContext: KEY_CONTEXT,
      cookie: { secure: false },
    });
    const session = await new EncryptedCookieSessionStore({
      secret: SECRET,
      keyContext: KEY_CONTEXT,
    }).create({
      tokens: { accessToken: new Secret("access"), tokenType: "Bearer" },
      refreshToken: new Secret("refresh"),
      user: { sub: "u1" },
      createdAt: Date.now(),
      updatedAt: Date.now(),
    });
    const cookie = `${COOKIE_NAME}=${session}`;
    expect(await readBack(pending, cookie, "data")).toStrictEqual(null);
    expect(await readBack(pending, cookie, "issuedAt")).toStrictEqual(null);
  });

  it("derives different keys for the two stores under a shared keyContext", async () => {
    const data = { issuedAt: Date.now(), data: { createdAt: Date.now() } };
    const sealedForSessions = await sealJson(
      await deriveCookieKey(SECRET, SESSION_COOKIE_KEY_INFO, KEY_CONTEXT),
      data,
    );
    expect(
      await unsealJson(
        await deriveCookieKey(
          SECRET,
          AUTH_REQUEST_COOKIE_KEY_INFO,
          KEY_CONTEXT,
        ),
        sealedForSessions,
      ),
    ).toBe(null);
  });
});

describe("BFF routes given a malformed encrypted cookie", () => {
  const malformed = [
    "not-a-real-cookie",
    "%E0%A4%A",
    "!!!",
    "AAAAAAAAAAAAAAAAAA",
    "x".repeat(4000),
  ];
  let fixture: Awaited<ReturnType<typeof buildFixture>>;

  beforeEach(async () => {
    fixture = await buildFixture();
  });

  it("answers the session probe signed out", async () => {
    const app = fixture.isolate({ statelessAuthRequests: true });
    for (const value of malformed) {
      const response = await app.request("/auth/session", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${value}` },
      });
      expect(response.status, value).toBe(200);
      expect(await response.json(), value).toStrictEqual({
        isAuthenticated: false,
        user: null,
      });
    }
  });

  it("signs out and clears the session cookie", async () => {
    const app = fixture.isolate({ statelessAuthRequests: true });
    for (const value of malformed) {
      const response = await app.request("/auth/logout", {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${value}` },
      });
      expect(response.status, value).toBe(302);
      expect(cookieHeader(response, SESSION_COOKIE_NAME), value).toBe(
        undefined,
      );
      expect(response.headers.get("set-cookie"), value).toContain(
        `${SESSION_COOKIE_NAME}=;`,
      );
    }
  });

  it("refuses the callback with invalid_grant", async () => {
    const app = fixture.isolate({ statelessAuthRequests: true });
    for (const value of malformed) {
      const login = await app.request("/auth/login");
      expect(login.status).toBe(302);
      await login.body?.cancel();
      const callbackUrl = new URL(
        await followAuthorize(
          fixture.authServer,
          login.headers.get("location")!,
        ),
      );
      const cookie = login.headers
        .getSetCookie()
        .map((cookie) => cookie.split(";")[0])
        .filter((pair) => !pair.endsWith("="))
        .map((pair) =>
          pair.startsWith(`${COOKIE_NAME}=`) ? `${COOKIE_NAME}=${value}` : pair,
        )
        .join("; ");

      const response = await app.request(
        callbackUrl.pathname + callbackUrl.search,
        { headers: { cookie } },
      );
      expect(response.status, value).toBe(400);
      expect((await response.json()).error, value).toBe("invalid_grant");
    }
  });
});
