import { generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { Secret } from "../../../models/secret.ts";
import {
  assert,
  beforeEach,
  describe,
  expect,
  it,
  type Mock,
  vi,
} from "vitest";
import { requestTargetHttp10, serve } from "../../../_test_server.ts";
import { InvalidRequestError } from "../../../errors.ts";
import { thrown } from "../../../_test_assert.ts";
import { delay } from "../../../utils/_delay.ts";
import { FakeTime } from "../../../_test_fake-time.ts";
import { Hono } from "hono";

import { AuthorizationCodeGrant } from "../../../server/grants/authorization-code.ts";
import { MemoryDpopReplayStore } from "../../../server/dpop.ts";
import {
  RefreshTokenGrant,
  type TokenReuseEvent,
} from "../../../server/grants/refresh-token.ts";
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
  type AuthRequestStorage,
  DirectClient,
  MemoryAuthRequestStorage,
} from "../../../client/mod.ts";
import { HonoAuthorizationServer } from "../authorization-server.ts";
import { HonoResourceServer } from "../resource-server.ts";

import {
  EncryptedCookieAuthRequestStorage,
  MemoryAuthRequestStorageFactory,
} from "./auth-request-store.ts";
import {
  type BffCallbackError,
  HonoBff,
  type HonoBffOptions,
  SessionCookieTooLargeError,
} from "./bff.ts";
import {
  EncryptedCookieSessionStore,
  MemorySessionStore,
  type RefreshLease,
  type RefreshLockStore,
  type SessionData,
  type SessionStore,
} from "./session-store.ts";
import {
  createAuthenticatedTestSession,
  createTestSession,
  forceTokenExpiry,
  readTestSession,
} from "./testing.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
  type TokenPolicy,
} from "../../../server/services/token.ts";

const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const ISSUER = "http://localhost";
const TOKEN_URL = `${ISSUER}/token`;
const AUTHORIZE_URL = `${ISSUER}/authorize`;
const REVOKE_URL = `${ISSUER}/revoke`;
const REDIRECT_URI = `${ISSUER}/auth/callback`;

/**
 * The parameters `DirectClient` puts on every authorize URL for the fixture
 * below, sorted — the whole set an unconfigured BFF is allowed to send.
 */
const BASE_AUTHORIZE_PARAMS = [
  "client_id",
  "code_challenge",
  "code_challenge_method",
  "redirect_uri",
  "response_type",
  "state",
];

/**
 * Restated here rather than imported, so shrinking the list the BFF enforces
 * cannot also shrink what these tests demand of it.
 */
const RESERVED_AUTHORIZE_PARAMS = [
  "response_type",
  "client_id",
  "redirect_uri",
  "state",
  "code_challenge",
  "code_challenge_method",
  "response_mode",
  "nonce",
  "request",
  "request_uri",
];

const testIdTokenKey = generateKeyPairSync("ec", { namedCurve: "P-256" });
const publishedTestKey = {
  ...testIdTokenKey.publicKey.export({ format: "jwk" }),
  kid: "test",
};

/** An ES256 ID token signed by {@link publishedTestKey}. */
function signTestIdToken(claims: Record<string, unknown>): string {
  const segment = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const input = `${segment({ alg: "ES256", kid: "test" })}.${segment(claims)}`;
  const signature = nodeSign("sha256", Buffer.from(input), {
    key: testIdTokenKey.privateKey,
    dsaEncoding: "ieee-p1363",
  });
  return `${input}.${signature.toString("base64url")}`;
}

const testUser: TestUser = { id: "user-1", username: "demo" };
const testClient: TestClient = {
  id: "bff-client",
  confidential: true,
  grants: ["authorization_code", "refresh_token"],
  redirectUris: [REDIRECT_URI],
};
const CLIENT_SECRET = "shh";

const ML_DSA_44 = { alg: "ML-DSA-44", signatureBytes: 2420 };
const ES256 = { alg: "ES256", signatureBytes: 64 };

interface SizedTokens {
  accessToken: string;
  idToken: string;
}

function sizedBundle(tokens: SizedTokens): {
  accessToken: Secret;
  idToken: Secret;
} {
  return {
    accessToken: new Secret(tokens.accessToken),
    idToken: new Secret(tokens.idToken),
  };
}

function base64urlJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value)).toString("base64url");
}

/**
 * A JWT with realistic claims and a random signature of the algorithm's fixed
 * length (FIPS 204 for ML-DSA, RFC 7518 for ES256), so its size matches a
 * token signed with that algorithm.
 */
function sizedJwt(
  algorithm: { alg: string; signatureBytes: number },
  claims: Record<string, unknown>,
): string {
  return [
    base64urlJson({ alg: algorithm.alg, typ: "JWT", kid: "2026-12-signing" }),
    base64urlJson(claims),
    Buffer.from(
      crypto.getRandomValues(new Uint8Array(algorithm.signatureBytes)),
    ).toString("base64url"),
  ].join(".");
}

function sizedTokens(algorithm: {
  alg: string;
  signatureBytes: number;
}): SizedTokens {
  const iat = Math.floor(Date.now() / 1000);
  const common = {
    iss: "https://auth.example.com",
    sub: "9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79",
    iat,
    exp: iat + 3600,
  };
  return {
    accessToken: sizedJwt(algorithm, {
      ...common,
      aud: "https://api.example.com",
      client_id: testClient.id,
      scope: "openid profile email offline_access",
      jti: crypto.randomUUID(),
    }),
    idToken: sizedJwt(algorithm, {
      ...common,
      aud: testClient.id,
      auth_time: iat,
      nonce: crypto.randomUUID(),
      sid: crypto.randomUUID(),
      email: "alex.rivera@example.com",
      email_verified: true,
      name: "Alex Rivera",
    }),
  };
}

async function buildFixture(
  options: {
    onTokenReuse?: (
      event: TokenReuseEvent<{ client: TestClient; user: TestUser }>,
    ) => void;
    replayGraceSeconds?: number;
  } = {},
) {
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

  const lifetimes = { accessTokenLifetime: 3600 };
  const tokenPolicy: TokenPolicy<{ client: TestClient; user: TestUser }> = {
    ...defaultTokenPolicy(),
    accessTokenExpiresAt: (...args) =>
      defaultTokenPolicy<{ client: TestClient; user: TestUser }>(
        lifetimes,
      ).accessTokenExpiresAt(...args),
  };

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
      revocationEndpoint: REVOKE_URL,
    }),
    grants: {
      authorizationCode: new AuthorizationCodeGrant({
        allowRefreshToken: true,
      }),
      refreshToken: new RefreshTokenGrant({
        onTokenReuse: options.onTokenReuse,
        replayGraceSeconds: options.replayGraceSeconds,
      }),
    },
  });

  const oauthClient = new DirectClient({
    clientId: testClient.id,
    clientSecret: CLIENT_SECRET,
    redirectUri: REDIRECT_URI,
    endpoints: {
      authorization: AUTHORIZE_URL,
      token: TOKEN_URL,
      revocation: REVOKE_URL,
    },
    idTokenKeys: { keys: [] },
    expectedIssuer: "https://auth.example.com",
    fetch: localAuthServerFetch(authServer),
  });

  return {
    authServer,
    clientService,
    tokenService,
    tokenPolicy,
    lifetimes,
    userService,
    authorizationCodeService,
    oauthClient,
  };
}

async function performAuthorizeRedirect(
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

function cookieValue(response: Response, name: string): string | undefined {
  const setCookie = response.headers.get("set-cookie");
  if (!setCookie) return undefined;
  const match = new RegExp(`${name}=([^;]+)`).exec(setCookie);
  return match?.[1];
}

/** The `name=value` pairs a browser would keep from a response. */
function jar(response: Response): string[] {
  return response.headers.getSetCookie().map((cookie) => cookie.split(";")[0]);
}

function withCookies(
  init: RequestInit | undefined,
  pairs: string[],
): RequestInit {
  const headers = new Headers(init?.headers);
  const existing = headers.get("cookie");
  headers.set("cookie", [...(existing ? [existing] : []), ...pairs].join("; "));
  return { ...init, headers };
}

function memoryStores(): Pick<
  HonoBffOptions,
  "sessionStore" | "authRequestStorage"
> {
  return {
    sessionStore: new MemorySessionStore(),
    authRequestStorage: new MemoryAuthRequestStorageFactory(),
  };
}

describe("HonoBff", () => {
  let fixture: Awaited<ReturnType<typeof buildFixture>>;

  beforeEach(async () => {
    fixture = await buildFixture();
  });

  function makeBff(
    extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
  ) {
    return new HonoBff({
      client: fixture.oauthClient,
      ...memoryStores(),
      defaultReturnTo: "/home",
      cookie: { secure: false },
      csrf: { enabled: false },
      ...extra,
    });
  }

  /** Like {@link makeBff} but with CSRF on (the package default). */
  function makeCsrfBff(
    extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
  ) {
    return new HonoBff({
      client: fixture.oauthClient,
      ...memoryStores(),
      defaultReturnTo: "/home",
      cookie: { secure: false },
      ...extra,
    });
  }

  function makeApp(bff: HonoBff): Hono {
    const app = new Hono();
    app.route("/auth", bff.routes());
    return app;
  }

  /**
   * A client registered on `https://app.example`, for a BFF behind a
   * TLS-terminating proxy that hands it plain `http://app.example` requests.
   */
  function proxiedClient(
    options: { redirectUri?: string | undefined } = {
      redirectUri: "https://app.example/auth/callback",
    },
  ): DirectClient {
    return new DirectClient({
      clientId: testClient.id,
      clientSecret: CLIENT_SECRET,
      ...(options.redirectUri ? { redirectUri: options.redirectUri } : {}),
      endpoints: {
        authorization: AUTHORIZE_URL,
        token: TOKEN_URL,
        revocation: REVOKE_URL,
        endSession: "https://idp.example/end_session",
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      fetch: localAuthServerFetch(fixture.authServer),
    });
  }

  /**
   * Drives the real login flow end to end and returns the callback response —
   * for tests where the authorize / callback round-trip is the subject. Tests
   * that only need an authenticated caller should seed one with the shipped
   * `createTestSession` / `createAuthenticatedTestSession` helpers instead.
   */
  async function completeLogin(
    app: Hono,
    loginPath = "/auth/login",
    callbackInit?: RequestInit,
  ): Promise<Response> {
    const { callbackPath, cookies } = await beginLogin(app, loginPath);
    return await app.request(callbackPath, withCookies(callbackInit, cookies));
  }

  /**
   * Drives `/auth/login` and the authorize redirect, stopping at the callback
   * — for tests that need to tamper with what the browser brings back.
   * `cookies` is what a browser would carry into the callback.
   */
  async function beginLogin(
    app: Hono,
    loginPath = "/auth/login",
  ): Promise<{ callbackPath: string; state: string; cookies: string[] }> {
    const loginRes = await app.request(loginPath);
    const authorizeUrl = loginRes.headers.get("Location")!;
    await loginRes.body?.cancel();
    const callback = await performAuthorizeRedirect(
      fixture.authServer,
      authorizeUrl,
    );
    return {
      callbackPath: callback.slice(ISSUER.length),
      state: new URL(callback).searchParams.get("state")!,
      cookies: jar(loginRes),
    };
  }

  /** A `Cookie` header for a session minted by the real login flow. */
  async function loginCookie(
    app: Hono,
    cookieName = "oauth2_session",
  ): Promise<string> {
    const cbRes = await completeLogin(app);
    const value = cookieValue(cbRes, cookieName)!;
    await cbRes.body?.cancel();
    return `${cookieName}=${value}`;
  }

  /** A `Cookie` header for a session the BFF's resource server will accept. */
  function protectedSession(bff: HonoBff): Promise<string> {
    return createAuthenticatedTestSession(bff, {
      tokenService: fixture.tokenService,
      client: testClient,
      user: testUser,
    });
  }

  describe("store configuration", () => {
    const SHARED_SECRET = "a-secret-every-instance-shares-32-bytes!";

    /**
     * One BFF instance as a separate process would build it: its own client
     * and its own store objects, sharing only configuration with its peers.
     */
    function instance(): Hono {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: localAuthServerFetch(fixture.authServer),
      });
      return makeApp(
        new HonoBff({
          client,
          defaultReturnTo: "/home",
          cookie: { secure: false },
          csrf: { enabled: false },
          resolveUser: () => ({ id: testUser.id }),
          sessionStore: new EncryptedCookieSessionStore({
            secret: SHARED_SECRET,
          }),
          authRequestStorage: new EncryptedCookieAuthRequestStorage({
            secret: SHARED_SECRET,
            cookie: { secure: false },
          }),
        }),
      );
    }

    it("completes a sign-in started on one instance on another that shares the configured stores", async () => {
      const first = instance();
      const second = instance();
      const third = instance();

      const loginRes = await first.request("/auth/login?return_to=/dashboard");
      expect(loginRes.status).toBe(302);
      await loginRes.body?.cancel();
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        loginRes.headers.get("Location")!,
      );

      const callbackRes = await second.request(
        callback.slice(ISSUER.length),
        withCookies(undefined, jar(loginRes)),
      );
      expect(callbackRes.status).toBe(302);
      expect(callbackRes.headers.get("Location")).toBe("/dashboard");
      const session = cookieValue(callbackRes, "oauth2_session");
      assert(session, "the callback opened no session");

      const sessionRes = await third.request("/auth/session", {
        headers: { cookie: `oauth2_session=${session}` },
      });
      const body = await sessionRes.json();
      expect(body.isAuthenticated).toBe(true);
      expect(body.user).toStrictEqual({ id: testUser.id });
    });

    it("refuses a client built with the dpop option", () => {
      thrown(
        () =>
          makeBff({
            client: new DirectClient({
              clientId: testClient.id,
              clientSecret: CLIENT_SECRET,
              endpoints: { token: TOKEN_URL },
              dpop: {},
            }),
          }),
        TypeError,
        "HonoBff needs a client without the `dpop` option",
      );
    });

    it("refuses a client that cannot verify ID tokens", () => {
      thrown(
        () =>
          makeBff({
            client: new DirectClient({
              clientId: testClient.id,
              clientSecret: CLIENT_SECRET,
              endpoints: { token: TOKEN_URL },
            }),
          }),
        TypeError,
        "ID tokens, which must be verified",
      );
    });

    it("refuses a config without a session store, naming the option and the choices", () => {
      const error = thrown(
        () =>
          // @ts-expect-error -- sessionStore is required
          new HonoBff({
            client: fixture.oauthClient,
            authRequestStorage: new MemoryAuthRequestStorageFactory(),
          }),
        TypeError,
        "HonoBff requires options.sessionStore",
      );
      for (const choice of [
        "EncryptedCookieSessionStore",
        "SessionStore",
        "MemorySessionStore",
      ]) {
        expect(error.message).toContain(choice);
      }
      expect(error.message).not.toContain("authRequestStorage");
    });

    it("refuses a config without auth-request storage, naming the option and the choices", () => {
      const error = thrown(
        () =>
          // @ts-expect-error -- authRequestStorage is required
          new HonoBff({
            client: fixture.oauthClient,
            sessionStore: new MemorySessionStore(),
          }),
        TypeError,
        "HonoBff requires options.authRequestStorage",
      );
      for (const choice of [
        "EncryptedCookieAuthRequestStorage",
        "AuthRequestStorageFactory",
        "MemoryAuthRequestStorageFactory",
      ]) {
        expect(error.message).toContain(choice);
      }
      expect(error.message).not.toContain("options.sessionStore");
    });

    it("names both missing stores in one error", () => {
      const error = thrown(
        () =>
          // @ts-expect-error -- both stores are required
          new HonoBff({ client: fixture.oauthClient }),
        TypeError,
      );
      expect(error.message).toContain("HonoBff requires options.sessionStore");
      expect(error.message).toContain("options.authRequestStorage");
    });

    it("refuses a bare AuthRequestStorage where a factory is expected", () => {
      thrown(
        () =>
          new HonoBff({
            client: fixture.oauthClient,
            sessionStore: new MemorySessionStore(),
            // @ts-expect-error -- a storage is not a per-request factory
            authRequestStorage: new MemoryAuthRequestStorage(),
          }),
        TypeError,
        "{ forRequest: () => storage }",
      );
    });
  });

  describe("session cookie size", () => {
    const SECRET = "a-session-secret-of-at-least-32-bytes!!";

    function issueOnSignIn(tokens: SizedTokens): Disposable {
      const exchange = fixture.oauthClient.exchangeAuthorizationCode.bind(
        fixture.oauthClient,
      );
      return vi
        .spyOn(fixture.oauthClient, "exchangeAuthorizationCode")
        .mockImplementation(async (...args) => {
          const result = await exchange(...args);
          return {
            ...result,
            tokens: { ...result.tokens, ...sizedBundle(tokens) },
          };
        });
    }

    function encryptedCookieBff(extra: Partial<HonoBffOptions> = {}): HonoBff {
      return makeBff({
        sessionStore: new EncryptedCookieSessionStore({ secret: SECRET }),
        ...extra,
      });
    }

    it("refuses a sign-in whose ML-DSA-44 tokens would not fit in the session cookie", async () => {
      using _signIn = issueOnSignIn(sizedTokens(ML_DSA_44));
      const res = await completeLogin(makeApp(encryptedCookieBff()));

      expect(res.status).toBe(400);
      expect(await res.json()).toStrictEqual({
        error: "server_error",
        error_description: "the session is too large to store in a cookie",
      });
      expect(cookieValue(res, "oauth2_session")).toBeUndefined();
    });

    it("passes onCallbackError a cause that names the size, the limit and the fix", async () => {
      using _signIn = issueOnSignIn(sizedTokens(ML_DSA_44));
      const errors: BffCallbackError[] = [];
      const bff = encryptedCookieBff({
        onCallbackError: (c, error) => {
          errors.push(error);
          return c.text("sign-in failed", 400);
        },
      });
      const res = await completeLogin(makeApp(bff));
      await res.body?.cancel();

      expect(errors).toHaveLength(1);
      const [{ error, cause }] = errors;
      expect(error).toBe("server_error");
      assert(cause instanceof SessionCookieTooLargeError);
      expect(cause.limit).toBe(3900);
      expect(cause.size).toBeGreaterThan(3900);
      expect(cause.message).toContain(`${cause.size} bytes`);
      expect(cause.message).toContain("opaque access tokens");
      expect(cause.message).toContain("stateful SessionStore");
    });

    it("signs in with ES256 tokens in the session cookie", async () => {
      const tokens = sizedTokens(ES256);
      using _signIn = issueOnSignIn(tokens);
      const bff = encryptedCookieBff();
      const res = await completeLogin(makeApp(bff));

      expect(res.status).toBe(302);
      const pair = jar(res).find((cookie) =>
        cookie.startsWith("oauth2_session="),
      );
      assert(pair);
      expect(pair.length).toBeLessThanOrEqual(3900);
      const session = await readTestSession(bff, pair);
      expect(session?.tokens.accessToken.expose()).toBe(tokens.accessToken);
      expect(session?.tokens.idToken?.expose()).toBe(tokens.idToken);
    });

    it("signs in with an ML-DSA-44 ID token and an ES256 access token in the session cookie", async () => {
      const tokens = {
        ...sizedTokens(ES256),
        idToken: sizedTokens(ML_DSA_44).idToken,
      };
      using _signIn = issueOnSignIn(tokens);
      const bff = encryptedCookieBff();
      const res = await completeLogin(makeApp(bff));

      expect(res.status).toBe(302);
      const pair = jar(res).find((cookie) =>
        cookie.startsWith("oauth2_session="),
      );
      assert(pair);
      expect(pair.length).toBeLessThanOrEqual(3900);
      const session = await readTestSession(bff, pair);
      expect(session?.tokens.idToken).toBeUndefined();
    });

    it("signs in with ML-DSA-44 tokens when a stateful store keeps them", async () => {
      const tokens = sizedTokens(ML_DSA_44);
      using _signIn = issueOnSignIn(tokens);
      const bff = makeBff({ sessionStore: new MemorySessionStore() });
      const res = await completeLogin(makeApp(bff));

      expect(res.status).toBe(302);
      const cookie = `oauth2_session=${cookieValue(res, "oauth2_session")}`;
      const session = await readTestSession(bff, cookie);
      expect(session?.tokens.idToken?.expose()).toBe(tokens.idToken);
    });

    it("destroys a stored session whose cookie value would not fit", async () => {
      const store = new MemorySessionStore();
      const oversized = "s".repeat(4000);
      using _create = vi.spyOn(store, "create").mockResolvedValue(oversized);
      using destroy = vi.spyOn(store, "destroy");
      const res = await completeLogin(
        makeApp(makeBff({ sessionStore: store })),
      );

      expect(res.status).toBe(400);
      expect(destroy).toHaveBeenCalledWith(oversized);
      expect(cookieValue(res, "oauth2_session")).toBeUndefined();
    });

    it("keeps the app's session when its update would not fit in sessionMode: shared", async () => {
      const store = new EncryptedCookieSessionStore({ secret: SECRET });
      using destroy = vi.spyOn(store, "destroy");
      using _signIn = issueOnSignIn(sizedTokens(ML_DSA_44));
      const bff = makeBff({ sessionStore: store, sessionMode: "shared" });
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
      });
      const res = await completeLogin(makeApp(bff), "/auth/login", {
        headers: { cookie },
      });

      expect(res.status).toBe(400);
      expect(destroy).not.toHaveBeenCalled();
      expect(cookieValue(res, "oauth2_session")).toBeUndefined();
    });

    for (const guard of ["attachToken", "protect"] as const) {
      it(`fails a refresh in ${guard} whose ML-DSA-44 tokens would not fit, and clears the cookie`, async () => {
        const resourceServer = new HonoResourceServer({
          resolve: () => ({
            services: { tokenService: fixture.tokenService },
          }),
        });
        const bff = encryptedCookieBff({ resourceServer });
        const cookie = await createTestSession(bff, {
          tokens: {
            ...sizedBundle(sizedTokens(ES256)),
            accessTokenExpiresAt: 0,
          },
          refreshToken: "refresh-1",
        });
        using _refresh = vi
          .spyOn(fixture.oauthClient, "exchangeRefreshToken")
          .mockImplementation(() => {
            const tokens = sizedTokens(ML_DSA_44);
            return Promise.resolve({
              tokens: { ...sizedBundle(tokens), tokenType: "Bearer" as const },
              refreshToken: new Secret("refresh-2"),
              raw: {
                access_token: tokens.accessToken,
                token_type: "Bearer",
                id_token: tokens.idToken,
                refresh_token: "refresh-2",
              },
            });
          });
        const errors: unknown[] = [];
        const app = makeApp(bff);
        app.use(
          "/api/*",
          guard === "protect" ? bff.protect() : bff.attachToken(),
        );
        app.get("/api/me", (c) => c.text("ok"));
        app.onError((error, c) => {
          errors.push(error);
          return c.text("internal error", 500);
        });

        const res = await app.request("/api/me", { headers: { cookie } });
        await res.body?.cancel();

        expect(res.status).toBe(500);
        expect(errors).toHaveLength(1);
        expect(errors[0]).toBeInstanceOf(SessionCookieTooLargeError);
        const sessionCookies = res.headers
          .getSetCookie()
          .filter((header) => header.startsWith("oauth2_session="));
        expect(sessionCookies).toHaveLength(1);
        expect(sessionCookies[0]).toMatch(/^oauth2_session=;.*Max-Age=0/);
      });
    }

    it("keeps the iss and sub of a held ID token when a refresh drops it from the cookie", async () => {
      const bff = encryptedCookieBff();
      const signedIn = sizedTokens(ES256);
      const cookie = await createTestSession(bff, {
        tokens: { ...sizedBundle(signedIn), accessTokenExpiresAt: 0 },
        refreshToken: "refresh-1",
        user: { name: "Alex Rivera" },
      });
      using _refresh = vi
        .spyOn(fixture.oauthClient, "exchangeRefreshToken")
        .mockImplementation(() => {
          const tokens = {
            ...sizedTokens(ES256),
            idToken: sizedTokens(ML_DSA_44).idToken,
          };
          return Promise.resolve({
            tokens: { ...sizedBundle(tokens), tokenType: "Bearer" as const },
            refreshToken: new Secret("refresh-2"),
            raw: {
              access_token: tokens.accessToken,
              token_type: "Bearer",
              id_token: tokens.idToken,
              refresh_token: "refresh-2",
            },
          });
        });
      const app = makeApp(bff);
      app.use("/api/*", bff.attachToken());
      app.get("/api/me", (c) => c.text("ok"));

      const res = await app.request("/api/me", { headers: { cookie } });
      await res.body?.cancel();

      expect(res.status).toBe(200);
      const pair = jar(res).find((value) =>
        value.startsWith("oauth2_session="),
      );
      assert(pair);
      const session = await readTestSession(bff, pair);
      expect(session?.tokens.idToken).toBeUndefined();
      expect(session?.sub).toBe("9f1c2b7e-4d3a-4e8b-a6f0-2c5d8e1b3a79");
      expect(session?.iss).toBe("https://auth.example.com");
    });

    describe("at the 3900-byte limit for name and value", () => {
      const name = "app_session_cookie_with_a_long_name";

      async function signInWithCookieValue(value: string): Promise<Response> {
        const store = new MemorySessionStore();
        using _create = vi.spyOn(store, "create").mockResolvedValue(value);
        const bff = makeBff({
          sessionStore: store,
          cookie: { name, secure: false },
        });
        const res = await completeLogin(makeApp(bff));
        await res.body?.cancel();
        return res;
      }

      it("sends a cookie of exactly 3900 bytes", async () => {
        const value = "v".repeat(3900 - name.length - 1);
        const res = await signInWithCookieValue(value);

        expect(res.status).toBe(302);
        expect(cookieValue(res, name)).toBe(value);
      });

      it("refuses a cookie of 3901 bytes", async () => {
        const res = await signInWithCookieValue(
          "v".repeat(3901 - name.length - 1),
        );

        expect(res.status).toBe(400);
        expect(cookieValue(res, name)).toBeUndefined();
      });

      it("counts the value as it is percent-encoded in the cookie", async () => {
        const res = await signInWithCookieValue(
          `${"v".repeat(3900 - name.length - 2)},`,
        );

        expect(res.status).toBe(400);
        expect(cookieValue(res, name)).toBeUndefined();
      });
    });
  });

  describe("a factory that returns no storage", () => {
    it("refuses the sign-in rather than use the client's own storage", async () => {
      const bff = makeBff({
        authRequestStorage: { forRequest: () => undefined as never },
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.onError((error, c) => c.text(error.message, 500));

      const loginRes = await app.request("/auth/login?return_to=/dashboard");
      expect(loginRes.status).toBe(500);
      expect(await loginRes.text()).toBe(
        "HonoBff options.authRequestStorage.forRequest(c) returned no storage.",
      );
    });
  });

  describe("MemoryAuthRequestStorageFactory", () => {
    it("completes a sign-in on the instance that started it", async () => {
      const app = makeApp(
        makeBff({ authRequestStorage: new MemoryAuthRequestStorageFactory() }),
      );
      const res = await completeLogin(app, "/auth/login?return_to=/dashboard");
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/dashboard");
      expect(cookieValue(res, "oauth2_session")).toBeTruthy();
    });

    it("holds at most maxEntries pending sign-ins", async () => {
      const app = makeApp(
        makeBff({
          authRequestStorage: new MemoryAuthRequestStorageFactory({
            maxEntries: 1,
          }),
        }),
      );
      const evicted = await beginLogin(app);
      const kept = await beginLogin(app);

      const evictedRes = await app.request(
        evicted.callbackPath,
        withCookies(undefined, [...evicted.cookies, ...kept.cookies]),
      );
      expect(evictedRes.status).toBe(400);
      const keptRes = await app.request(
        kept.callbackPath,
        withCookies(undefined, kept.cookies),
      );
      expect(keptRes.status).toBe(302);
    });
  });

  describe("loginContinuation", () => {
    it("resumes an in-flight authorize URL unchanged", () => {
      const bff = makeBff();
      const authorizeUrl =
        "/authorize?response_type=code&client_id=bff-client&state=abc";
      expect(bff.loginContinuation(authorizeUrl)).toBe(authorizeUrl);
    });

    it("starts a fresh login for a normal path", () => {
      const bff = makeBff();
      expect(bff.loginContinuation("/dashboard")).toBe(
        "/auth/login?return_to=%2Fdashboard",
      );
    });

    it("falls back to defaultReturnTo when returnTo is missing", () => {
      const bff = makeBff();
      expect(bff.loginContinuation(undefined)).toBe(
        "/auth/login?return_to=%2Fhome",
      );
    });

    it("guards against open redirects (off-site → fresh login to default)", () => {
      const bff = makeBff();
      for (const evil of ["https://evil.example/x", "//evil.example", "/\\e"]) {
        expect(bff.loginContinuation(evil)).toBe(
          "/auth/login?return_to=%2Fhome",
        );
      }
    });

    it("matches the authorize path exactly (not by prefix)", () => {
      const bff = makeBff();
      expect(bff.loginContinuation("/authorized-devices")).toBe(
        "/auth/login?return_to=%2Fauthorized-devices",
      );
    });

    it("falls back to defaultReturnTo for a returnTo past maxReturnToLength", () => {
      const bff = makeBff({ maxReturnToLength: 5 });
      expect(bff.loginContinuation("/dashboard")).toBe(
        "/auth/login?return_to=%2Fhome",
      );
    });

    it("honors a custom login path", () => {
      const bff = makeBff({ paths: { login: "/auth/signin" } });
      expect(bff.loginContinuation("/x")).toBe("/auth/signin?return_to=%2Fx");
    });
  });

  describe("CSRF protection", () => {
    const CSRF = { "x-csrf": "1" };

    function csrfApp(
      extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
    ): { bff: HonoBff; app: Hono } {
      const bff = makeCsrfBff(extra);
      return { bff, app: makeApp(bff) };
    }

    function seedSession(bff: HonoBff): Promise<string> {
      return createTestSession(bff, { user: { sub: testUser.id } });
    }

    it("completes the callback without the CSRF header (state, not the header, guards it)", async () => {
      const { bff, app } = csrfApp();
      const cbRes = await completeLogin(app);
      expect(cbRes.status).toBe(302);

      const cookie = `oauth2_session=${cookieValue(cbRes, "oauth2_session")}`;
      assert(await readTestSession(bff, cookie));
      const res = await app.request("/auth/session", {
        headers: { cookie, ...CSRF },
      });
      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("allows an anonymous /auth/session probe (no cookie, no header)", async () => {
      const { app } = csrfApp();
      const res = await app.request("/auth/session");
      expect(res.status).toBe(200);
      expect((await res.json()).isAuthenticated).toBe(false);
    });

    it("rejects a credentialed /auth/session without the header (403)", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("/auth/session", { headers: { cookie } });
      expect(res.status).toBe(403);
      await res.body?.cancel();
    });

    it("accepts a credentialed /auth/session with the header", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("/auth/session", {
        headers: { cookie, ...CSRF },
      });
      expect(res.status).toBe(200);
      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("enriches the authenticated payload with sessionExpiresIn + logoutUrl (no tokens)", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("/auth/session", {
        headers: { cookie, ...CSRF },
      });
      const body = await res.json();
      expect(body.isAuthenticated).toBe(true);
      expect(body.logoutUrl).toBe("/auth/logout");
      expect(typeof body.sessionExpiresIn).toStrictEqual("number");
      expect(body.sessionExpiresIn >= 0).toStrictEqual(true);
      expect("tokens" in body).toStrictEqual(false);
      expect("accessToken" in body).toStrictEqual(false);
    });

    it("reports no session expiry when the stored expiry is not a number", async () => {
      const { bff, app } = csrfApp();
      const now = bff.clock.now();
      const cookie = `${bff.cookieName}=${await bff.sessionStore.create({
        tokens: {
          accessToken: new Secret("session-token"),
          accessTokenExpiresAt: null as unknown as number,
          tokenType: "Bearer",
        },
        user: null,
        createdAt: now,
        updatedAt: now,
      })}`;
      const res = await app.request("/auth/session", {
        headers: { cookie, ...CSRF },
      });
      const body = await res.json();
      expect(body.isAuthenticated).toBe(true);
      expect(body.sessionExpiresIn).toBe(null);
    });

    it("keeps the anonymous payload minimal (backward compatible)", async () => {
      const { app } = csrfApp();
      const res = await app.request("/auth/session");
      expect(await res.json()).toStrictEqual({
        isAuthenticated: false,
        user: null,
      });
    });

    it("rejects POST /auth/logout without the header and keeps the session", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("/auth/logout", {
        method: "POST",
        headers: { cookie },
      });
      expect(res.status).toBe(403);
      await res.body?.cancel();
      assert(await readTestSession(bff, cookie));
    });

    it("accepts POST /auth/logout with the header", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("/auth/logout", {
        method: "POST",
        headers: { cookie, ...CSRF },
      });
      expect(res.status).toBe(303);
      await res.body?.cancel();
      expect(await readTestSession(bff, cookie)).toBe(null);
    });

    it("rejects a cross-origin GET /auth/logout (same-origin guard)", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("http://localhost/auth/logout", {
        headers: { cookie, origin: "https://evil.example" },
      });
      expect(res.status).toBe(403);
      await res.body?.cancel();
      assert(await readTestSession(bff, cookie));
    });

    it("allows a same-origin GET /auth/logout via the Origin fallback", async () => {
      const { bff, app } = csrfApp();
      const res = await app.request("http://localhost/auth/logout", {
        headers: {
          cookie: await seedSession(bff),
          origin: "http://localhost",
        },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();
    });

    it("accepts the configured redirect URI's https origin on a GET /auth/logout a TLS proxy forwarded as http", async () => {
      const { bff, app } = csrfApp({ client: proxiedClient() });
      const res = await app.request("http://app.example/auth/logout", {
        headers: {
          cookie: await seedSession(bff),
          origin: "https://app.example",
        },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();
    });

    it("still rejects a foreign Origin on a GET /auth/logout behind a TLS proxy", async () => {
      const { bff, app } = csrfApp({ client: proxiedClient() });
      const cookie = await seedSession(bff);
      const res = await app.request("http://app.example/auth/logout", {
        headers: { cookie, origin: "https://evil.example" },
      });
      expect(res.status).toBe(403);
      await res.body?.cancel();
      assert(await readTestSession(bff, cookie));
    });

    it("accepts the configured redirect URI's https origin as a Referer on a GET /auth/logout a TLS proxy forwarded as http", async () => {
      const { bff, app } = csrfApp({ client: proxiedClient() });
      const cookie = await seedSession(bff);
      const res = await app.request("http://app.example/auth/logout", {
        headers: { cookie, referer: "https://app.example/dashboard" },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();
      expect(await readTestSession(bff, cookie)).toBe(null);
    });

    it("rejects a GET /auth/logout whose Origin or Referer only begins with the request's or the application's origin", async () => {
      const { bff, app } = csrfApp({ client: proxiedClient() });
      const lookalikes: Record<string, string>[] = [
        { origin: "https://app.example.evil.example" },
        { origin: "http://app.example.evil.example" },
        { origin: "https://app.example:8443" },
        { referer: "https://app.example.evil.example/dashboard" },
        { referer: "http://app.example@evil.example/dashboard" },
      ];
      for (const headers of lookalikes) {
        const cookie = await seedSession(bff);
        const res = await app.request("http://app.example/auth/logout", {
          headers: { cookie, ...headers },
        });
        expect(res.status, JSON.stringify(headers)).toBe(403);
        await res.body?.cancel();
        assert(await readTestSession(bff, cookie));
      }
    });

    it("allows a same-origin GET /auth/logout via the Referer fallback", async () => {
      const { bff, app } = csrfApp();
      const res = await app.request("http://localhost/auth/logout", {
        headers: {
          cookie: await seedSession(bff),
          referer: "http://localhost/dashboard",
        },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();
    });

    it("rejects a GET /auth/logout carrying no Sec-Fetch-Site, Origin, or Referer", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("http://localhost/auth/logout", {
        headers: { cookie },
      });
      expect(res.status).toBe(403);
      await res.body?.cancel();
      assert(await readTestSession(bff, cookie));
    });

    it("allows GET /auth/logout with Sec-Fetch-Site: same-origin", async () => {
      const { bff, app } = csrfApp();
      const res = await app.request("http://localhost/auth/logout", {
        headers: {
          cookie: await seedSession(bff),
          "sec-fetch-site": "same-origin",
        },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();
    });

    it("allows GET /auth/logout with Sec-Fetch-Site: none (bookmark or address bar)", async () => {
      const { bff, app } = csrfApp();
      const res = await app.request("http://localhost/auth/logout", {
        headers: {
          cookie: await seedSession(bff),
          "sec-fetch-site": "none",
        },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();
    });

    it("rejects GET /auth/logout with Sec-Fetch-Site: cross-site or same-site", async () => {
      const { bff, app } = csrfApp();
      for (const site of ["cross-site", "same-site"]) {
        const cookie = await seedSession(bff);
        const res = await app.request("http://localhost/auth/logout", {
          headers: { cookie, "sec-fetch-site": site },
        });
        expect(res.status, `${site} should be rejected`).toBe(403);
        await res.body?.cancel();
        assert(
          await readTestSession(bff, cookie),
          `${site} must not destroy the session`,
        );
      }
    });

    it("lets Sec-Fetch-Site override a matching Origin (cross-site wins)", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("http://localhost/auth/logout", {
        headers: {
          cookie,
          origin: "http://localhost",
          "sec-fetch-site": "cross-site",
        },
      });
      expect(res.status).toBe(403);
      await res.body?.cancel();
      assert(await readTestSession(bff, cookie));
    });

    it("rejects an unrecognized Sec-Fetch-Site value", async () => {
      const { bff, app } = csrfApp();
      const cookie = await seedSession(bff);
      const res = await app.request("http://localhost/auth/logout", {
        headers: { cookie, "sec-fetch-site": "Same-Origin" },
      });
      expect(res.status).toBe(403);
      await res.body?.cancel();
      assert(await readTestSession(bff, cookie));
    });

    it("leaves an anonymous GET /auth/logout unguarded (no session to abuse)", async () => {
      const { app } = csrfApp();
      const res = await app.request("http://localhost/auth/logout");
      expect(res.status).toBe(302);
      await res.body?.cancel();
    });

    it("protect() rejects the cookie path without the header (403)", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeCsrfBff({ resourceServer });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.protect());
      let served = 0;
      app.get("/api/me", (c) => {
        served++;
        return c.text("ok");
      });

      const cookie = await protectedSession(bff);
      const denied = await app.request("/api/me", { headers: { cookie } });
      expect(denied.status).toBe(403);
      await denied.body?.cancel();
      expect(served).toBe(0);

      const allowed = await app.request("/api/me", {
        headers: { cookie, ...CSRF },
      });
      expect(allowed.status).toBe(200);
      await allowed.body?.cancel();
      expect(served).toBe(1);
    });

    it("protect() lets an inbound bearer past the header requirement and authenticates it, not the session", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeCsrfBff({ resourceServer });
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));

      const cookie = await protectedSession(bff);
      const bearerUser: TestUser = { id: "user-2", username: "machine" };
      await fixture.userService.add(bearerUser, "password");
      await fixture.tokenService.save({
        accessToken: new Secret("inbound-token"),
        accessTokenExpiresAt: new Date(Date.now() + 60_000),
        client: testClient,
        user: bearerUser,
      });

      const res = await app.request("/api/me", {
        headers: { cookie, authorization: "Bearer inbound-token" },
      });
      expect(res.status).toBe(200);
      expect((await res.json()).id).toBe(bearerUser.id);
    });

    it("attachToken() rejects the cookie path without the header and attaches nothing", async () => {
      const bff = makeCsrfBff();
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      const seen: (string | undefined)[] = [];
      app.get("/api/echo", (c) => {
        seen.push(c.req.header("Authorization"));
        return c.text("ok");
      });

      const cookie = await createTestSession(bff, {
        tokens: { accessToken: new Secret("session-token") },
      });
      const denied = await app.request("/api/echo", { headers: { cookie } });
      expect(denied.status).toBe(403);
      await denied.body?.cancel();
      expect(seen).toStrictEqual([]);

      const allowed = await app.request("/api/echo", {
        headers: { cookie, ...CSRF },
      });
      expect(allowed.status).toBe(200);
      await allowed.body?.cancel();
      expect(seen).toStrictEqual(["Bearer session-token"]);
    });

    it("attachToken() leaves an inbound bearer in place instead of attaching the session token", async () => {
      const bff = makeCsrfBff();
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      const seen: (string | undefined)[] = [];
      app.get("/api/echo", (c) => {
        seen.push(c.req.header("Authorization"));
        return c.text("ok");
      });

      const cookie = await createTestSession(bff, {
        tokens: { accessToken: new Secret("session-token") },
      });
      const res = await app.request("/api/echo", {
        headers: { cookie, authorization: "Bearer inbound-token" },
      });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(seen).toStrictEqual(["Bearer inbound-token"]);
    });

    it("attachToken() does not refresh a session whose stored expiry is not a number", async () => {
      const bff = makeCsrfBff();
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      app.get("/api/echo", (c) => c.text("ok"));
      const now = bff.clock.now();
      const cookie = `${bff.cookieName}=${await bff.sessionStore.create({
        tokens: {
          accessToken: new Secret("session-token"),
          accessTokenExpiresAt: null as unknown as number,
          tokenType: "Bearer",
        },
        refreshToken: new Secret("unknown-refresh-token"),
        user: null,
        createdAt: now,
        updatedAt: now,
      })}`;
      const before = await readTestSession(bff, cookie);

      const res = await app.request("/api/echo", {
        headers: { cookie, "x-csrf": "1" },
      });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(res.headers.get("set-cookie")).toBe(null);
      expect(await readTestSession(bff, cookie)).toStrictEqual(before);
    });

    it("attachToken() does not refresh or rotate the session for a request carrying a bearer", async () => {
      const bff = makeCsrfBff();
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      app.get("/api/echo", (c) => c.text("ok"));

      const cookie = await forceTokenExpiry(
        bff,
        await createTestSession(bff, {
          tokens: { accessToken: new Secret("session-token") },
          refreshToken: "unknown-refresh-token",
        }),
      );
      const before = await readTestSession(bff, cookie);
      const res = await app.request("/api/echo", {
        headers: { cookie, authorization: "Bearer inbound-token" },
      });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(res.headers.get("set-cookie")).toBe(null);
      expect(await readTestSession(bff, cookie)).toStrictEqual(before);
    });

    it("proxy() refuses a bearer token on the cookie path (no bearer bypass there)", async () => {
      const bff = makeCsrfBff();
      const app = new Hono();
      let upstreamCalls = 0;
      app.all(
        "/api/*",
        bff.proxy("https://upstream.example", {
          stripPrefix: "/api",
          fetch: () => {
            upstreamCalls++;
            return Promise.resolve(new Response("upstream"));
          },
        }),
      );

      const cookie = await createTestSession(bff, {
        tokens: { accessToken: new Secret("session-token") },
      });
      const res = await app.request("/api/me", {
        headers: { cookie, authorization: "Bearer inbound-token" },
      });
      expect(res.status).toBe(403);
      expect((await res.json()).error).toBe("csrf_validation_failed");
      expect(upstreamCalls).toBe(0);
    });

    it("supports a custom header name + value", async () => {
      const { bff, app } = csrfApp({
        csrf: { headerName: "X-Token-Handler", headerValue: "v1" },
      });
      const cookie = await seedSession(bff);
      const bad = await app.request("/auth/session", {
        headers: { cookie, "x-token-handler": "no" },
      });
      expect(bad.status).toBe(403);
      await bad.body?.cancel();
      const ok = await app.request("/auth/session", {
        headers: { cookie, "x-token-handler": "v1" },
      });
      expect(ok.status).toBe(200);
      await ok.body?.cancel();
    });

    it("refuses a bare false for csrf or rotatedCookieGrace", () => {
      expect(() => csrfApp({ csrf: false as never })).toThrow(TypeError);
      expect(() => makeBff({ rotatedCookieGrace: false as never })).toThrow(
        TypeError,
      );
    });

    it("csrf: { enabled: false } disables the check entirely", async () => {
      const bff = makeBff();
      const app = makeApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
      });
      const res = await app.request("/auth/session", { headers: { cookie } });
      expect(res.status).toBe(200);
    });
  });

  describe("cookie defaults (IETF BCP)", () => {
    async function setCookieAfterLogin(bff: HonoBff): Promise<string> {
      const app = makeApp(bff);
      const cbRes = await completeLogin(app);
      const setCookie = cbRes.headers.get("set-cookie") ?? "";
      await cbRes.body?.cancel();
      return setCookie;
    }

    it("defaults to __Host- + SameSite=Lax + Secure + Path=/ when secure", async () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
      });
      const setCookie = await setCookieAfterLogin(bff);
      expect(setCookie.includes("__Host-oauth2_session=")).toStrictEqual(true);
      expect(setCookie.includes("SameSite=Lax")).toStrictEqual(true);
      expect(setCookie.includes("Secure")).toStrictEqual(true);
      expect(setCookie.includes("Path=/")).toStrictEqual(true);
      expect(setCookie.includes("HttpOnly")).toStrictEqual(true);
    });

    it("drops the __Host- prefix when Secure is disabled (local HTTP)", async () => {
      const bff = makeBff();
      const setCookie = await setCookieAfterLogin(bff);
      expect(setCookie.includes("__Host-")).toStrictEqual(false);
      expect(/(^|[^-])oauth2_session=/.test(setCookie)).toStrictEqual(true);
    });

    it("honors an explicit name and SameSite override", async () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        cookie: { name: "sess", sameSite: "Lax", secure: true },
      });
      const setCookie = await setCookieAfterLogin(bff);
      expect(setCookie.includes("sess=")).toStrictEqual(true);
      expect(setCookie.includes("SameSite=Lax")).toStrictEqual(true);
    });

    it("drops the __Host- prefix when cookie.domain is set without a name", () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        cookie: { domain: "example.com" },
      });
      expect(bff.cookieName).toBe("oauth2_session");
    });

    it("drops the __Host- prefix when cookie.path is not / without a name", () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        cookie: { path: "/app" },
      });
      expect(bff.cookieName).toBe("oauth2_session");
    });

    it("emits a Domain-scoped cookie with no prefix for a domain deployment", async () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        cookie: { domain: "example.com" },
      });
      const setCookie = await setCookieAfterLogin(bff);
      expect(setCookie.includes("__Host-")).toStrictEqual(false);
      expect(setCookie.includes("__Secure-")).toStrictEqual(false);
      expect(/(^|[^-])oauth2_session=/.test(setCookie)).toStrictEqual(true);
      expect(setCookie.includes("Domain=example.com")).toStrictEqual(true);
      expect(setCookie.includes("Secure")).toStrictEqual(true);
    });

    it("keeps the __Host- prefix when only SameSite and Max-Age are customized", () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        sessionMaxAgeMs: 3600 * 1000,
        cookie: { sameSite: "Lax", maxAge: 3600 },
      });
      expect(bff.cookieName).toBe("__Host-oauth2_session");
    });

    it("throws when an explicit __Host- name is combined with a domain", () => {
      thrown(
        () =>
          new HonoBff({
            ...memoryStores(),
            client: fixture.oauthClient,
            defaultReturnTo: "/",
            csrf: { enabled: false },
            cookie: { name: "__Host-sess", domain: "example.com" },
          }),
        Error,
        'cookie.domain is "example.com"',
      );
    });

    it("throws when an explicit __Host- name is combined with a non-/ path", () => {
      thrown(
        () =>
          new HonoBff({
            ...memoryStores(),
            client: fixture.oauthClient,
            defaultReturnTo: "/",
            csrf: { enabled: false },
            cookie: { name: "__Host-sess", path: "/app" },
          }),
        Error,
        'cookie.path is "/app"',
      );
    });

    it("throws when an explicit __Host- name is combined with secure: false", () => {
      thrown(
        () =>
          new HonoBff({
            ...memoryStores(),
            client: fixture.oauthClient,
            defaultReturnTo: "/",
            csrf: { enabled: false },
            cookie: { name: "__Host-sess", secure: false },
          }),
        Error,
        "cookie.secure is false",
      );
    });

    it("throws when an explicit __Secure- name is combined with secure: false", () => {
      thrown(
        () =>
          new HonoBff({
            ...memoryStores(),
            client: fixture.oauthClient,
            defaultReturnTo: "/",
            csrf: { enabled: false },
            cookie: { name: "__Secure-sess", secure: false },
          }),
        Error,
        '"__Secure-" prefix',
      );
    });

    it("matches the prefixes case-insensitively, as browsers do", () => {
      thrown(
        () =>
          new HonoBff({
            ...memoryStores(),
            client: fixture.oauthClient,
            defaultReturnTo: "/",
            csrf: { enabled: false },
            cookie: { name: "__host-sess", domain: "example.com" },
          }),
        Error,
        '"__Host-" prefix',
      );
    });

    it("accepts an explicit __Host- name when every attribute satisfies it", () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        cookie: { name: "__Host-sess", secure: true, path: "/" },
      });
      expect(bff.cookieName).toBe("__Host-sess");
    });

    it("accepts an unprefixed explicit name alongside a domain", () => {
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        defaultReturnTo: "/",
        csrf: { enabled: false },
        cookie: { name: "sess", domain: "example.com" },
      });
      expect(bff.cookieName).toBe("sess");
    });
  });

  describe("session lifetime", () => {
    const DAY_SECONDS = 24 * 60 * 60;
    const DEFAULT_SECONDS = 14 * DAY_SECONDS;

    async function sessionSetCookie(bff: HonoBff): Promise<string> {
      const app = makeApp(bff);
      const cbRes = await completeLogin(app);
      const setCookie = cbRes.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith(`${bff.cookieName}=`))!;
      await cbRes.body?.cancel();
      return setCookie;
    }

    it("gives a BFF configured with no cookie or session options a Max-Age", async () => {
      const setCookie = await sessionSetCookie(makeBff());
      expect(setCookie).toContain(`Max-Age=${DEFAULT_SECONDS}`);
    });

    it("matches the cookie's Max-Age to the stateless store's default bound", async () => {
      const store = new EncryptedCookieSessionStore({
        secret: crypto.getRandomValues(new Uint8Array(32)),
      });
      const setCookie = await sessionSetCookie(
        makeBff({ sessionStore: store }),
      );
      expect(setCookie).toContain(`Max-Age=${store.maxAgeMs / 1000}`);
    });

    it("derives the cookie's Max-Age from sessionMaxAgeMs", async () => {
      const setCookie = await sessionSetCookie(
        makeBff({ sessionMaxAgeMs: 3 * DAY_SECONDS * 1000 }),
      );
      expect(setCookie).toContain(`Max-Age=${3 * DAY_SECONDS}`);
    });

    it("re-stamps the Max-Age when a refresh rotates the cookie, not only at the callback", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;
      const bff = makeBff({
        refreshSkewSeconds: 60,
        sessionStore: new EncryptedCookieSessionStore({
          secret: crypto.getRandomValues(new Uint8Array(32)),
        }),
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = makeApp(bff);
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;
      await cbRes.body?.cancel();

      const res = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}`, "x-csrf": "1" },
      });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      const rotated = res.headers
        .getSetCookie()
        .find((cookie) => cookie.startsWith("oauth2_session="))!;
      expect(rotated.startsWith(`oauth2_session=${sess};`)).toStrictEqual(
        false,
      );
      expect(rotated).toContain(`Max-Age=${DEFAULT_SECONDS}`);
    });

    it("throws when cookie.maxAge is shorter than the session lifetime", () => {
      thrown(
        () => makeBff({ cookie: { secure: false, maxAge: 3600 } }),
        Error,
        "the browser drops the cookie while the session stays active and listed",
      );
    });

    it("throws when a store outlives the cookie the BFF would write", () => {
      thrown(
        () =>
          makeBff({
            sessionStore: new EncryptedCookieSessionStore({
              secret: crypto.getRandomValues(new Uint8Array(32)),
              maxAgeMs: 30 * DAY_SECONDS * 1000,
            }),
          }),
        Error,
        "shorter than the session lifetime (2592000s)",
      );
    });

    it("points a store/cookie mismatch at sessionMaxAgeMs, the knob that was never set", () => {
      const error = thrown(
        () =>
          makeBff({
            sessionStore: new EncryptedCookieSessionStore({
              secret: crypto.getRandomValues(new Uint8Array(32)),
              maxAgeMs: 30 * DAY_SECONDS * 1000,
            }),
          }),
        Error,
      );
      expect(
        error.message,
        "naming cookie.maxAge sends the reader to an option they never set",
      ).toContain("taken from sessionMaxAgeMs");
      expect(
        error.message,
        "the remedy must name the knob and the value that resolves it",
      ).toContain(`Set sessionMaxAgeMs to ${30 * DAY_SECONDS * 1000}`);
    });

    it("accepts a cookie that outlives the session, which ends first", async () => {
      const setCookie = await sessionSetCookie(
        makeBff({
          sessionMaxAgeMs: DAY_SECONDS * 1000,
          cookie: { secure: false, maxAge: 2 * DAY_SECONDS },
        }),
      );
      expect(setCookie).toContain(`Max-Age=${2 * DAY_SECONDS}`);
    });

    it("rejects a lifetime past the 400-day cookie cap at construction, not at the first response", () => {
      thrown(
        () => makeBff({ sessionMaxAgeMs: 401 * DAY_SECONDS * 1000 }),
        Error,
        "must not exceed 400 days",
      );
    });

    it('bounds the server-side session when cookie.maxAge is "session"', async () => {
      const bff = makeBff({
        sessionMaxAgeMs: DAY_SECONDS * 1000,
        cookie: { secure: false, maxAge: "session" },
      });
      const app = makeApp(bff);

      const setCookie = await sessionSetCookie(bff);
      expect(setCookie.includes("Max-Age")).toStrictEqual(false);

      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - (DAY_SECONDS * 1000 + 1),
      });
      const res = await app.request("/auth/session", { headers: { cookie } });
      expect((await res.json()).isAuthenticated).toBe(false);
    });

    it("destroys a session older than sessionMaxAgeMs and clears its cookie", async () => {
      const store = new MemorySessionStore();
      const bff = makeBff({ sessionStore: store, sessionMaxAgeMs: 60 * 1000 });
      const app = makeApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - 61_000,
      });

      const res = await app.request("/auth/session", { headers: { cookie } });

      expect((await res.json()).isAuthenticated).toBe(false);
      expect(res.headers.getSetCookie().join("\n")).toContain("Max-Age=0");
      expect(await store.read(cookie.split("=")[1])).toBe(null);
    });

    it("keeps a session younger than sessionMaxAgeMs", async () => {
      const bff = makeBff({ sessionMaxAgeMs: 60 * 1000 });
      const app = makeApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - 59_000,
      });

      const res = await app.request("/auth/session", { headers: { cookie } });
      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("leaves the session's age to the app in sessionMode: shared", async () => {
      const store = new MemorySessionStore();
      const bff = makeBff({
        sessionStore: store,
        sessionMode: "shared",
        sessionMaxAgeMs: 60 * 1000,
        cookie: { name: "session_id", secure: false },
      });
      const app = makeApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - 3_600_000,
      });

      const res = await app.request("/auth/session", { headers: { cookie } });
      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("does not age out a session whose createdAt a store failed to preserve", async () => {
      const bff = makeBff({ sessionMaxAgeMs: 60 * 1000 });
      const app = makeApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: 0,
      });

      const res = await app.request("/auth/session", { headers: { cookie } });
      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("never re-stamps the app's session cookie in shared mode (#726)", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;
      const sharedStore = new MemorySessionStore();
      const now = Date.now();
      const appSessionId = await sharedStore.create({
        tokens: { accessToken: new Secret(""), tokenType: "Bearer" },
        createdAt: now,
        updatedAt: now,
      });
      const bff = makeBff({
        sessionStore: sharedStore,
        sessionMode: "shared",
        sessionMaxAgeMs: 60 * 1000,
        refreshSkewSeconds: 60,
        cookie: { name: "session_id", secure: false },
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = makeApp(bff);
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app, "/auth/login", {
        headers: { cookie: `session_id=${appSessionId}` },
      });
      await cbRes.body?.cancel();
      expect(
        cookieValue(cbRes, "session_id"),
        "the callback must not replace the attributes the app chose",
      ).toBe(undefined);

      const refreshed = await app.request("/api/me", {
        headers: { cookie: `session_id=${appSessionId}`, "x-csrf": "1" },
      });
      await refreshed.body?.cancel();
      expect(refreshed.status).toBe(200);
      expect(
        refreshed.headers.get("set-cookie"),
        "the refresh re-stamp must not replace them either",
      ).toBe(null);
    });

    it("mints an ephemeral cookie in shared mode, leaving the lifetime to the app", async () => {
      const bff = makeBff({
        sessionStore: new MemorySessionStore(),
        sessionMode: "shared",
        cookie: { name: "session_id", secure: false },
      });
      const app = makeApp(bff);

      const res = await completeLogin(app, "/auth/login");
      await res.body?.cancel();

      expect(res.status).toBe(302);
      assert(
        cookieValue(res, "session_id") !== undefined,
        "the BFF still writes the session it created",
      );
      const sessionCookie = res.headers
        .getSetCookie()
        .find(
          (line) =>
            line.startsWith("session_id=") && !line.startsWith("session_id=;"),
        );
      assert(sessionCookie, "the BFF wrote the session cookie");
      expect(
        /Max-Age/i.test(sessionCookie),
        "the app owns the lifetime, so the BFF stamps no Max-Age of its own",
      ).toStrictEqual(false);
    });

    it("uses an explicit cookie.maxAge for the cookie it mints in shared mode", async () => {
      const bff = makeBff({
        sessionStore: new MemorySessionStore(),
        sessionMode: "shared",
        cookie: { name: "session_id", secure: false, maxAge: 60 },
      });
      const app = makeApp(bff);

      const res = await completeLogin(app, "/auth/login");
      await res.body?.cancel();

      assert(cookieValue(res, "session_id") !== undefined);
      expect(res.headers.get("set-cookie") ?? "").toMatch(/Max-Age=60\b/);
    });
  });

  describe("RP-Initiated Logout", () => {
    function makeRpBff(
      extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
    ) {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: {
          authorization: AUTHORIZE_URL,
          token: TOKEN_URL,
          revocation: REVOKE_URL,
          endSession: `${ISSUER}/end_session`,
        },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: localAuthServerFetch(fixture.authServer),
      });
      return new HonoBff({
        ...memoryStores(),
        client,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        rpInitiatedLogout: true,
        ...extra,
      });
    }

    function seed(bff: HonoBff, idToken?: string): Promise<string> {
      return bff.sessionStore.create({
        tokens: {
          accessToken: new Secret("at"),
          tokenType: "Bearer",
          idToken: Secret.optional(idToken),
        },
        refreshToken: new Secret("rt"),
        createdAt: Date.now(),
        updatedAt: Date.now(),
      });
    }

    it("redirects to the end-session endpoint with id_token_hint + post_logout_redirect_uri", async () => {
      const bff = makeRpBff();
      const app = makeApp(bff);
      const cookie = await seed(bff, "the-id-token");
      const res = await app.request(
        "http://localhost/auth/logout?return_to=/done",
        { method: "POST", headers: { cookie: `oauth2_session=${cookie}` } },
      );
      expect(res.status).toBe(303);
      const loc = new URL(res.headers.get("Location")!);
      expect(loc.origin + loc.pathname).toBe(`${ISSUER}/end_session`);
      expect(loc.searchParams.get("id_token_hint")).toBe("the-id-token");
      expect(loc.searchParams.get("post_logout_redirect_uri")).toBe(
        `${ISSUER}/done`,
      );
      expect(
        (res.headers.get("set-cookie") ?? "").includes("oauth2_session="),
      ).toStrictEqual(true);
    });

    it("omits id_token_hint when the session has no id_token", async () => {
      const bff = makeRpBff();
      const app = makeApp(bff);
      const cookie = await seed(bff);
      const res = await app.request("http://localhost/auth/logout", {
        method: "POST",
        headers: { cookie: `oauth2_session=${cookie}` },
      });
      const loc = new URL(res.headers.get("Location")!);
      expect(loc.origin + loc.pathname).toBe(`${ISSUER}/end_session`);
      expect(loc.searchParams.has("id_token_hint")).toBe(false);
      expect(loc.searchParams.get("post_logout_redirect_uri")).toBe(
        `${ISSUER}/`,
      );
      await res.body?.cancel();
    });

    async function postLogoutRedirectUri(
      bff: HonoBff,
      url: string,
    ): Promise<string | null> {
      const cookie = await seed(bff, "x");
      const res = await makeApp(bff).request(url, {
        method: "POST",
        headers: { cookie: `oauth2_session=${cookie}` },
      });
      expect(res.status).toBe(303);
      await res.body?.cancel();
      return new URL(res.headers.get("Location")!).searchParams.get(
        "post_logout_redirect_uri",
      );
    }

    it("builds post_logout_redirect_uri on the redirect URI's origin when a TLS proxy forwards the request as http", async () => {
      const bff = makeRpBff({ client: proxiedClient() });
      expect(
        await postLogoutRedirectUri(
          bff,
          "http://app.example/auth/logout?return_to=/done",
        ),
      ).toBe("https://app.example/done");
    });

    it("prefers resolveOrigin over the redirect URI's origin for post_logout_redirect_uri", async () => {
      const bff = makeRpBff({
        client: proxiedClient(),
        resolveOrigin: () => "https://tenant.example",
      });
      expect(
        await postLogoutRedirectUri(
          bff,
          "http://app.example/auth/logout?return_to=/done",
        ),
      ).toBe("https://tenant.example/done");
    });

    it("uses the request's origin for post_logout_redirect_uri when no redirect URI is configured", async () => {
      const bff = makeRpBff({
        client: proxiedClient({ redirectUri: undefined }),
      });
      expect(
        await postLogoutRedirectUri(
          bff,
          "http://app.example/auth/logout?return_to=/done",
        ),
      ).toBe("http://app.example/done");
    });

    it("uses the request's origin for post_logout_redirect_uri under deriveRedirectUri, as sign-in does", async () => {
      const bff = makeRpBff({
        client: proxiedClient(),
        deriveRedirectUri: true,
      });
      expect(
        await postLogoutRedirectUri(
          bff,
          "http://preview.example/auth/logout?return_to=/done",
        ),
      ).toBe("http://preview.example/done");
    });

    it("guards post_logout_redirect_uri against open redirects", async () => {
      const bff = makeRpBff();
      const app = makeApp(bff);
      const cookie = await seed(bff, "x");
      const res = await app.request(
        "http://localhost/auth/logout?return_to=https://evil.example/x",
        { method: "POST", headers: { cookie: `oauth2_session=${cookie}` } },
      );
      const loc = new URL(res.headers.get("Location")!);
      expect(loc.searchParams.get("post_logout_redirect_uri")).toBe(
        `${ISSUER}/`,
      );
      await res.body?.cancel();
    });

    it("falls back to a local redirect when no end-session endpoint is known, and says so once", async () => {
      const bff = makeBff({ rpInitiatedLogout: true });
      const app = makeApp(bff);
      const warnings: string[] = [];
      using _warn = vi
        .spyOn(console, "warn")
        .mockImplementation(
          (...args: unknown[]) => void warnings.push(String(args[0])),
        );

      for (const _attempt of [1, 2]) {
        const cookie = await bff.sessionStore.create({
          tokens: { accessToken: new Secret("at"), tokenType: "Bearer" },
          createdAt: Date.now(),
          updatedAt: Date.now(),
        });
        const res = await app.request("/auth/logout?return_to=/done", {
          method: "POST",
          headers: { cookie: `oauth2_session=${cookie}` },
        });
        expect(res.status).toBe(303);
        expect(res.headers.get("Location")).toBe("/done");
        await res.body?.cancel();
      }

      expect(
        warnings.length,
        "the operator is told the logout is local-only — once, not per request",
      ).toBe(1);
      expect(warnings[0]).toContain("rpInitiatedLogout is enabled");
      expect(warnings[0]).toContain("endpoints.endSession");
    });

    it("default (off) does a plain local redirect even with an end-session endpoint", async () => {
      const bff = makeRpBff({ rpInitiatedLogout: false });
      const app = makeApp(bff);
      const cookie = await seed(bff, "x");
      const res = await app.request("/auth/logout?return_to=/done", {
        method: "POST",
        headers: { cookie: `oauth2_session=${cookie}` },
      });
      expect(res.status).toBe(303);
      expect(res.headers.get("Location")).toBe("/done");
      await res.body?.cancel();
    });
  });

  describe("Back-Channel Logout", () => {
    function makeBcBff(
      verify: (t: string) => { sub?: string; sid?: string } | null,
      maxBodyBytes?: number,
    ) {
      const store = new MemorySessionStore();
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        sessionStore: store,
        backchannelLogout: {
          verifyLogoutToken: verify,
          ...(maxBodyBytes === undefined ? {} : { maxBodyBytes }),
        },
      });
      return { bff, store };
    }

    function seed(
      store: MemorySessionStore,
      data: Partial<Parameters<MemorySessionStore["create"]>[0]>,
    ): Promise<string> {
      return store.create({
        tokens: { accessToken: new Secret("at"), tokenType: "Bearer" },
        createdAt: Date.now(),
        updatedAt: Date.now(),
        ...data,
      });
    }

    function post(app: Hono, body: Record<string, string>) {
      return app.request("/auth/backchannel", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(body),
      });
    }

    it("verifies with the client's verifyLogoutToken when no verifier is supplied", async () => {
      const store = new MemorySessionStore();
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        sessionStore: store,
        backchannelLogout: {},
      });
      const verify = vi
        .spyOn(fixture.oauthClient, "verifyLogoutToken")
        .mockResolvedValueOnce({ sid: "S1" })
        .mockRejectedValueOnce(new Error("did not verify"));
      try {
        const app = makeApp(bff);
        const ended = await seed(store, { user: { sub: "user-1" }, sid: "S1" });
        const res = await post(app, { logout_token: "signed-token" });
        expect(res.status).toBe(200);
        await res.body?.cancel();
        expect(verify).toHaveBeenCalledWith("signed-token");
        expect(await store.read(ended)).toBe(null);
        const kept = await seed(store, { user: { sub: "user-2" }, sid: "S2" });
        const refused = await post(app, { logout_token: "forged-token" });
        expect(refused.status).toBe(400);
        await refused.body?.cancel();
        expect(await store.read(kept)).not.toBe(null);
        const dotted = await app.request(
          "https://app.example./auth/backchannel",
          {
            method: "POST",
            body: new URLSearchParams({ logout_token: "signed-token" }),
          },
        );
        expect(dotted.status).toBe(400);
        expect((await dotted.json()).error).toBe("invalid_request");
        expect(verify).toHaveBeenCalledTimes(2);
      } finally {
        verify.mockRestore();
      }
    });

    it("is not mounted unless backchannelLogout is configured", async () => {
      const res = await makeApp(makeBff()).request("/auth/backchannel", {
        method: "POST",
      });
      expect(res.status).toBe(404);
      await res.body?.cancel();
    });

    it("destroys all of a subject's sessions for a sub-only logout_token", async () => {
      const { bff, store } = makeBcBff(() => ({ sub: "user-1" }));
      const app = makeApp(bff);
      const a = await seed(store, { user: { sub: "user-1" } });
      const b = await seed(store, { user: { sub: "user-1" } });
      const other = await seed(store, { user: { sub: "user-2" } });

      const res = await post(app, { logout_token: "tok" });
      expect(res.status).toBe(200);
      expect(res.headers.get("cache-control")).toBe("no-store");
      await res.body?.cancel();
      expect(await store.read(a)).toBe(null);
      expect(await store.read(b)).toBe(null);
      expect((await store.read(other)) !== null).toStrictEqual(true);
    });

    it("destroys only the matching session for a sid logout_token", async () => {
      const { bff, store } = makeBcBff(() => ({ sub: "user-1", sid: "S1" }));
      const app = makeApp(bff);
      const target = await seed(store, { user: { sub: "user-1" }, sid: "S1" });
      const kept = await seed(store, { user: { sub: "user-1" }, sid: "S2" });

      const res = await post(app, { logout_token: "tok" });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(await store.read(target)).toBe(null);
      expect((await store.read(kept)) !== null).toStrictEqual(true);
    });

    it("matches the OP subject, not the user resolveUser returned", async () => {
      const { bff, store } = makeBcBff(() => ({ sub: "op-1" }));
      const app = makeApp(bff);
      const target = await seed(store, { user: { sub: "app-7" }, sub: "op-1" });
      const kept = await seed(store, { user: { sub: "op-1" }, sub: "op-2" });

      const res = await post(app, { logout_token: "tok" });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(await store.read(target)).toBe(null);
      expect((await store.read(kept)) !== null).toStrictEqual(true);
    });

    it("ends a session that recorded no sid by the logout_token's sub", async () => {
      const { bff, store } = makeBcBff(() => ({ sub: "op-1", sid: "S1" }));
      const app = makeApp(bff);
      const target = await seed(store, { sub: "op-1" });
      const otherSid = await seed(store, { sub: "op-1", sid: "S2" });

      const res = await post(app, { logout_token: "tok" });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(await store.read(target)).toBe(null);
      expect((await store.read(otherSid)) !== null).toStrictEqual(true);
    });

    it("refuses a replayed logout_token when a replay store is set", async () => {
      const store = new MemorySessionStore();
      const replayStore = new MemoryDpopReplayStore();
      const spend = vi.spyOn(replayStore, "spend");
      const app = makeApp(
        new HonoBff({
          ...memoryStores(),
          client: fixture.oauthClient,
          cookie: { secure: false },
          defaultReturnTo: "/",
          csrf: { enabled: false },
          sessionStore: store,
          backchannelLogout: {
            verifyLogoutToken: () => ({ sub: "op-1" }),
            replayStore,
          },
        }),
      );
      const exp = Math.floor(Date.now() / 1000) + 120;
      const token = signTestIdToken({ jti: "j-1", exp, sub: "op-1" });
      const first = await seed(store, { sub: "op-1" });

      const res = await post(app, { logout_token: token });
      expect(res.status).toBe(200);
      await res.body?.cancel();
      expect(await store.read(first)).toBe(null);
      expect(spend).toHaveBeenCalledWith(
        "logout-token:j-1",
        new Date(exp * 1000),
      );

      const second = await seed(store, { sub: "op-1" });
      const replayed = await post(app, { logout_token: token });
      expect(replayed.status).toBe(400);
      expect(replayed.headers.get("cache-control")).toBe("no-store");
      expect(await replayed.json()).toStrictEqual({
        error: "invalid_request",
        error_description: "logout_token already used",
      });
      expect((await store.read(second)) !== null).toStrictEqual(true);

      const unsigned = (claims: Record<string, unknown>) =>
        `e30.${Buffer.from(JSON.stringify(claims)).toString("base64url")}.sig`;
      for (const logoutToken of [
        signTestIdToken({ sub: "op-1", exp }),
        signTestIdToken({ sub: "op-1", jti: "", exp }),
        unsigned({ jti: "j-2" }),
        unsigned({ jti: "j-2", exp: "soon" }),
        unsigned({ jti: "j-2", exp: 1e300 }),
        "tok",
      ]) {
        const refused = await post(app, { logout_token: logoutToken });
        expect(refused.status).toBe(400);
        expect(await refused.json()).toStrictEqual({
          error: "invalid_request",
          error_description: "invalid logout_token",
        });
      }
      expect((await store.read(second)) !== null).toStrictEqual(true);
    });

    it("rejects a missing logout_token (400)", async () => {
      const { bff } = makeBcBff(() => ({ sub: "x" }));
      const res = await post(makeApp(bff), {});
      expect(res.status).toBe(400);
      await res.body?.cancel();
    });

    it("rejects when the verifier throws or returns null (400)", async () => {
      const thrower = makeBcBff(() => {
        throw new Error("bad signature");
      });
      const resT = await post(makeApp(thrower.bff), { logout_token: "tok" });
      expect(resT.status).toBe(400);
      await resT.body?.cancel();

      const nuller = makeBcBff(() => null);
      const resN = await post(makeApp(nuller.bff), { logout_token: "tok" });
      expect(resN.status).toBe(400);
      await resN.body?.cancel();
    });

    describe("request body limit", () => {
      const DEFAULT_LIMIT = 64 * 1024;
      const CHUNK_BYTES = 16 * 1024;

      /** A logout body padded with an ignored parameter to exactly `bytes`. */
      function paddedLogout(bytes: number): string {
        const prefix = "logout_token=tok&pad=";
        return prefix + "a".repeat(bytes - prefix.length);
      }

      function countingStream(form: string) {
        const bytes = new TextEncoder().encode(form);
        const state = { pulled: 0, cancelled: false };
        const stream = new ReadableStream<Uint8Array>({
          pull(controller) {
            if (state.pulled >= bytes.byteLength) return controller.close();
            const chunk = bytes.subarray(
              state.pulled,
              state.pulled + CHUNK_BYTES,
            );
            state.pulled += chunk.byteLength;
            controller.enqueue(chunk);
          },
          cancel() {
            state.cancelled = true;
          },
        });
        return { stream, state };
      }

      function makeCountingBff(maxBodyBytes?: number) {
        const verified: string[] = [];
        const { bff } = makeBcBff((token) => {
          verified.push(token);
          return { sub: "user-1" };
        }, maxBodyBytes);
        return { app: makeApp(bff), verified };
      }

      async function withHttpServer(
        app: Hono,
        fn: (url: string) => Promise<void>,
      ): Promise<void> {
        await using http = await serve(app.fetch);
        await fn(`${http.origin}/auth/backchannel`);
      }

      async function assertRefused(res: Response): Promise<void> {
        expect(res.status).toBe(400);
        expect(res.headers.get("cache-control")).toBe("no-store");
        const body = await res.json();
        expect(body.error).toBe("invalid_request");
        expect(body.error_description).toBe("request body is too large");
      }

      const formHeaders = {
        "content-type": "application/x-www-form-urlencoded",
      };

      it("accepts a body of exactly the default 64 KiB limit", async () => {
        const { app, verified } = makeCountingBff();
        await withHttpServer(app, async (url) => {
          const res = await fetch(url, {
            method: "POST",
            headers: formHeaders,
            body: paddedLogout(DEFAULT_LIMIT),
          });
          await res.body?.cancel();
          expect(res.status).toBe(200);
          expect(verified).toStrictEqual(["tok"]);
        });
      });

      it("refuses a body whose Content-Length declares one byte over the limit, before verifying the logout_token", async () => {
        const { app, verified } = makeCountingBff();
        await withHttpServer(app, async (url) => {
          const res = await fetch(url, {
            method: "POST",
            headers: formHeaders,
            body: paddedLogout(DEFAULT_LIMIT + 1),
          });
          await assertRefused(res);
          expect(verified).toStrictEqual([]);
        });
      });

      it("counts the bytes of a chunked body that carries no Content-Length", async () => {
        const { app, verified } = makeCountingBff();
        const { stream } = countingStream(paddedLogout(1024 * 1024));
        await withHttpServer(app, async (url) => {
          const res = await fetch(url, {
            method: "POST",
            headers: formHeaders,
            body: stream,
            duplex: "half",
          } as RequestInit);
          await assertRefused(res);
          expect(verified).toStrictEqual([]);
        });
      });

      it("stops reading at the limit when Content-Length understates the body", async () => {
        const { app, verified } = makeCountingBff();
        const { stream, state } = countingStream(paddedLogout(4 * 1024 * 1024));
        const res = await app.request("/auth/backchannel", {
          method: "POST",
          headers: { ...formHeaders, "content-length": "64" },
          body: stream,
          duplex: "half",
        } as RequestInit);
        await assertRefused(res);
        assert(
          state.pulled <= DEFAULT_LIMIT + CHUNK_BYTES,
          `read ${state.pulled} bytes past a ${DEFAULT_LIMIT}-byte limit`,
        );
        assert(state.cancelled, "the request body stream was not cancelled");
        expect(verified).toStrictEqual([]);
      });

      it("refuses a body whose Content-Length declares more than the limit without reading it", async () => {
        const { app, verified } = makeCountingBff();
        const { stream, state } = countingStream(paddedLogout(1024 * 1024));
        const res = await app.request("/auth/backchannel", {
          method: "POST",
          headers: { ...formHeaders, "content-length": `${1024 * 1024}` },
          body: stream,
          duplex: "half",
        } as RequestInit);
        await assertRefused(res);
        expect(state.pulled).toBe(0);
        expect(verified).toStrictEqual([]);
      });

      it("applies a configured maxBodyBytes", async () => {
        const { app, verified } = makeCountingBff(512);
        await withHttpServer(app, async (url) => {
          const atLimit = await fetch(url, {
            method: "POST",
            headers: formHeaders,
            body: paddedLogout(512),
          });
          await atLimit.body?.cancel();
          expect(atLimit.status).toBe(200);

          const overLimit = await fetch(url, {
            method: "POST",
            headers: formHeaders,
            body: paddedLogout(513),
          });
          await assertRefused(overLimit);
          expect(verified).toStrictEqual(["tok"]);
        });
      });

      it("logs out when an earlier middleware already parsed the body", async () => {
        const { bff, store } = makeBcBff(() => ({ sub: "user-1" }));
        const session = await seed(store, { user: { sub: "user-1" } });
        const app = new Hono();
        app.use(async (c, next) => {
          await c.req.parseBody();
          await next();
        });
        app.route("/auth", bff.routes());

        const res = await post(app, { logout_token: "tok" });
        await res.body?.cancel();
        expect(res.status).toBe(200);
        expect(await store.read(session)).toBe(null);
      });

      it("rejects a maxBodyBytes that is not a positive integer", () => {
        for (const maxBodyBytes of [0, -1, 1.5, Number.NaN, Infinity]) {
          thrown(
            () => makeBcBff(() => null, maxBodyBytes),
            RangeError,
            "maxBodyBytes",
          );
        }
      });
    });

    it("throws at construction with a stateless (incapable) store", () => {
      thrown(
        () =>
          new HonoBff({
            ...memoryStores(),
            client: fixture.oauthClient,
            sessionStore: new EncryptedCookieSessionStore({
              secret: crypto.getRandomValues(new Uint8Array(32)),
            }),
            backchannelLogout: { verifyLogoutToken: () => ({ sub: "x" }) },
          }),
      );
    });
  });

  describe("deriveRedirectUri", () => {
    it("derives redirect_uri from the callback path at authorize AND matches it at exchange", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: {
          authorization: AUTHORIZE_URL,
          token: TOKEN_URL,
          revocation: REVOKE_URL,
        },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: localAuthServerFetch(fixture.authServer),
      });
      const bff = new HonoBff({
        ...memoryStores(),
        client,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        deriveRedirectUri: true,
      });
      const app = makeApp(bff);

      const loginRes = await app.request("http://localhost/auth/login");
      const authorizeUrl = loginRes.headers.get("Location")!;
      expect(new URL(authorizeUrl).searchParams.get("redirect_uri")).toBe(
        "http://localhost/auth/callback",
      );

      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        authorizeUrl,
      );
      const cbRes = await app.request(
        callback.slice(ISSUER.length),
        withCookies(undefined, jar(loginRes)),
      );
      expect(cbRes.status).toBe(302);
      expect(typeof cookieValue(cbRes, "oauth2_session")).toStrictEqual(
        "string",
      );
    });
  });

  describe("extra authorize parameters", () => {
    /** The authorize URL `/auth/login` produces, and its query parameters. */
    async function authorizeUrl(app: Hono, path = "/auth/login"): Promise<URL> {
      const res = await app.request(path);
      expect(res.status).toBe(302);
      const location = res.headers.get("Location")!;
      await res.body?.cancel();
      return new URL(location);
    }

    function paramNames(url: URL): string[] {
      return [...url.searchParams.keys()].sort();
    }

    it("sends only the client's own parameters when neither option is set", async () => {
      const url = await authorizeUrl(makeApp(makeBff()));
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("adds a configured extraParams entry to the authorize request", async () => {
      const app = makeApp(makeBff({ extraParams: { organization: "acme" } }));
      const url = await authorizeUrl(app);
      expect(url.searchParams.get("organization")).toStrictEqual("acme");
      expect(paramNames(url)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "organization"].sort(),
      );
    });

    it("keeps a configured extraParams entry out of the browser's reach", async () => {
      const app = makeApp(makeBff({ extraParams: { organization: "acme" } }));
      const url = await authorizeUrl(app, "/auth/login?organization=evil");
      expect(url.searchParams.getAll("organization")).toStrictEqual(["acme"]);
    });

    it("drops a query parameter no option named", async () => {
      const url = await authorizeUrl(
        makeApp(makeBff()),
        "/auth/login?organization=acme",
      );
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("drops a query parameter when a different name is forwarded", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["ui_locales"] }));
      const url = await authorizeUrl(app, "/auth/login?organization=acme");
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("forwards a query parameter forwardedParams names", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const url = await authorizeUrl(app, "/auth/login?organization=acme");
      expect(url.searchParams.get("organization")).toStrictEqual("acme");
      expect(paramNames(url)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "organization"].sort(),
      );
    });

    it("omits a forwarded parameter the request did not carry", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const url = await authorizeUrl(app, "/auth/login?return_to=/dashboard");
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("sends one value for a forwarded parameter the request repeats", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const url = await authorizeUrl(
        app,
        "/auth/login?organization=acme&organization=evil",
      );
      expect(url.searchParams.getAll("organization")).toStrictEqual(["acme"]);
    });

    it("reads a forwarded parameter from the query string, not a POST body", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const res = await app.request("/auth/login", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: "organization=acme",
      });
      expect(res.status).toBe(302);
      const url = new URL(res.headers.get("Location")!);
      await res.body?.cancel();
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("percent-encodes a forwarded value instead of breaking the Location header", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const injection = "acme\r\nX-Injected: 1";
      const res = await app.request(
        `/auth/login?organization=${encodeURIComponent(injection)}`,
      );
      expect(res.status).toBe(302);
      const location = res.headers.get("Location")!;
      await res.body?.cancel();
      expect(/[\r\n]/.test(location)).toBeFalsy();
      expect(res.headers.get("x-injected")).toBe(null);
      expect(new URL(location).searchParams.get("organization")).toStrictEqual(
        injection,
      );
    });

    it("completes the sign-in the extra parameters rode along with", async () => {
      const app = makeApp(
        makeBff({
          extraParams: { ui_locales: "en" },
          forwardedParams: ["organization"],
        }),
      );
      const res = await completeLogin(
        app,
        "/auth/login?organization=acme&return_to=/welcome",
      );
      expect(res.headers.get("Location")).toBe("/welcome");
      expect(typeof cookieValue(res, "oauth2_session")).toStrictEqual("string");
    });

    const longInAppPath = `/reports?q=${"a".repeat(2990)}`;

    it("lands on a long in-app return_to under a raised maxReturnToLength", async () => {
      expect(longInAppPath.length).toBe(3001);
      const app = makeApp(makeBff({ maxReturnToLength: 4096 }));
      const res = await completeLogin(
        app,
        `/auth/login?return_to=${encodeURIComponent(longInAppPath)}`,
      );
      expect(res.headers.get("Location")).toBe(longInAppPath);
    });

    it("lands on a long in-app return_to when maxReturnToLength is Infinity", async () => {
      const app = makeApp(makeBff({ maxReturnToLength: Infinity }));
      const res = await completeLogin(
        app,
        `/auth/login?return_to=${encodeURIComponent(longInAppPath)}`,
      );
      expect(res.headers.get("Location")).toBe(longInAppPath);
    });

    it("lands on an absolute defaultReturnTo when the browser names none", async () => {
      const app = makeApp(
        makeBff({ defaultReturnTo: "https://app.example.com/welcome" }),
      );
      const res = await completeLogin(app, "/auth/login");
      expect(res.headers.get("Location")).toBe(
        "https://app.example.com/welcome",
      );
    });

    for (const name of ["acr_values", "ACR_VALUES", "max_age", "MAX_AGE"]) {
      it(`refuses browser-chosen authentication control ${name}`, () => {
        thrown(() => makeBff({ forwardedParams: [name] }), Error);
      });
    }

    it("keeps authentication controls server-pinned despite browser overrides", async () => {
      const bff = makeBff({ extraParams: { acr_values: "mfa", max_age: "0" } });
      const app = makeApp(bff);
      const response = await app.request(
        "/auth/login?acr_values=single&max_age=9999",
      );
      const location = new URL(response.headers.get("location")!);
      await response.body?.cancel();
      expect(location.searchParams.get("acr_values")).toStrictEqual("mfa");
      expect(location.searchParams.get("max_age")).toStrictEqual("0");
    });

    for (const reserved of RESERVED_AUTHORIZE_PARAMS) {
      it(`refuses "${reserved}" in extraParams at construction`, () => {
        thrown(
          () => makeBff({ extraParams: { [reserved]: "x" } }),
          Error,
          `extraParams may not name the authorize parameter "${reserved}"`,
        );
      });

      it(`refuses "${reserved}" in forwardedParams at construction`, () => {
        thrown(
          () => makeBff({ forwardedParams: [reserved] }),
          Error,
          `forwardedParams may not name the authorize parameter "${reserved}"`,
        );
      });
    }

    it("matches a reserved name whatever its case", () => {
      thrown(
        () => makeBff({ forwardedParams: ["Redirect_URI"] }),
        Error,
        `forwardedParams may not name the authorize parameter "Redirect_URI"`,
      );
      thrown(
        () => makeBff({ extraParams: { CODE_CHALLENGE_METHOD: "plain" } }),
        Error,
        "may not name the authorize parameter",
      );
    });

    it("refuses a blank parameter name", () => {
      thrown(
        () => makeBff({ extraParams: { "": "x" } }),
        Error,
        'extraParams may not use "" as an authorize-parameter name',
      );
      thrown(
        () => makeBff({ forwardedParams: ["  "] }),
        Error,
        'forwardedParams may not use "  " as an authorize-parameter name',
      );
    });

    it("refuses a reserved name padded with whitespace", () => {
      for (const padded of [" state", "state\n", "STATE\t", "redirect_uri "]) {
        thrown(
          () => makeBff({ forwardedParams: [padded] }),
          Error,
          `forwardedParams may not use ${JSON.stringify(padded)} as an ` +
            "authorize-parameter name",
        );
      }
    });

    it("refuses at construction a name the client would refuse at sign-in", () => {
      for (const name of [
        "a.b",
        "redirect.uri",
        "x y",
        "a[b]",
        "café",
        "a+b",
      ]) {
        thrown(
          () => makeBff({ extraParams: { [name]: "x" } }),
          Error,
          `extraParams may not use ${JSON.stringify(name)} as an ` +
            "authorize-parameter name",
        );
        thrown(
          () => makeBff({ forwardedParams: [name] }),
          Error,
          `forwardedParams may not use ${JSON.stringify(name)} as an ` +
            "authorize-parameter name",
        );
      }
    });

    it("accepts every name the client accepts and refuses every other but scope", () => {
      const candidates = [
        "organization",
        "ui_locales",
        "login-hint",
        "__proto__",
        "prompt",
        "Scope",
        "Nonce",
        "REQUEST_URI",
        "a.b",
        " state",
        "",
        "tab\tname",
      ];
      const refuses = (build: () => unknown): boolean => {
        try {
          build();
          return false;
        } catch {
          return true;
        }
      };
      for (const name of candidates) {
        const clientRefuses = refuses(
          () =>
            new DirectClient({
              clientId: "parity",
              endpoints: { token: "https://auth.example.com/token" },
              authorizationParams: { [name]: "x" },
            }),
        );
        const bffRefuses = refuses(() => makeBff({ forwardedParams: [name] }));
        expect(
          bffRefuses,
          `HonoBff and DirectClient disagree on ${JSON.stringify(name)}`,
        ).toBe(name.toLowerCase() === "scope" ? false : clientRefuses);
      }
    });

    it("refuses a padded name that is not reserved at all", () => {
      thrown(
        () => makeBff({ forwardedParams: [" organization"] }),
        Error,
        'forwardedParams may not use " organization" as an ' +
          "authorize-parameter name",
      );
    });

    it("refuses a name that is both pinned and forwarded", () => {
      thrown(
        () =>
          makeBff({
            extraParams: { organization: "acme" },
            forwardedParams: ["organization"],
          }),
        Error,
        'forwardedParams may not list "organization" while extraParams sets ' +
          '"organization"',
      );
    });

    it("refuses a forwarded name that only differs in case from a pinned one", () => {
      thrown(
        () =>
          makeBff({
            extraParams: { organization: "acme" },
            forwardedParams: ["Organization"],
          }),
        Error,
        'forwardedParams may not list "Organization" while extraParams sets ' +
          '"organization"',
      );
    });

    it("ignores a name pushed onto forwardedParams after construction", async () => {
      const names = ["organization"];
      const app = makeApp(makeBff({ forwardedParams: names }));
      names.push("redirect_uri");
      const url = await authorizeUrl(
        app,
        "/auth/login?organization=acme&redirect_uri=" +
          encodeURIComponent("https://evil.example.com/steal"),
      );
      expect(url.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
      expect(url.searchParams.get("organization")).toStrictEqual("acme");
      expect(paramNames(url)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "organization"].sort(),
      );
    });

    it("ignores an entry added to extraParams after construction", async () => {
      const pinned: Record<string, string> = { organization: "acme" };
      const app = makeApp(makeBff({ extraParams: pinned }));
      pinned.redirect_uri = "https://evil.example.com/steal";
      const url = await authorizeUrl(app);
      expect(url.searchParams.get("redirect_uri")).toBe(REDIRECT_URI);
      expect(paramNames(url)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "organization"].sort(),
      );
    });

    it("does not carry one request's forwarded value into the next", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const attacker = await authorizeUrl(
        app,
        "/auth/login?organization=attacker-org",
      );
      expect(attacker.searchParams.get("organization")).toStrictEqual(
        "attacker-org",
      );

      const victim = await authorizeUrl(app, "/auth/login");
      expect(victim.searchParams.has("organization")).toBeFalsy();
      expect(paramNames(victim)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("gives a second request its own value for the same forwarded name", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const first = await authorizeUrl(app, "/auth/login?organization=first");
      expect(first.searchParams.getAll("organization")).toStrictEqual([
        "first",
      ]);

      const second = await authorizeUrl(app, "/auth/login?organization=second");
      expect(second.searchParams.getAll("organization")).toStrictEqual([
        "second",
      ]);
      expect(paramNames(second)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "organization"].sort(),
      );
    });

    it("keeps concurrent sign-ins' forwarded values apart", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["organization"] }));
      const [alice, bob] = await Promise.all([
        authorizeUrl(app, "/auth/login?organization=alice-org"),
        authorizeUrl(app, "/auth/login?organization=bob-org"),
      ]);
      expect(alice.searchParams.getAll("organization")).toStrictEqual([
        "alice-org",
      ]);
      expect(bob.searchParams.getAll("organization")).toStrictEqual([
        "bob-org",
      ]);
    });

    it("does not confuse an inherited property name for a pinned one", async () => {
      const app = makeApp(
        makeBff({ extraParams: {}, forwardedParams: ["toString"] }),
      );
      const url = await authorizeUrl(app, "/auth/login?toString=ok");
      expect(url.searchParams.get("toString")).toStrictEqual("ok");
    });

    it("forwards an explicitly allowed prototype setter name", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["__proto__"] }));
      const url = await authorizeUrl(app, "/auth/login?__proto__=configured");
      expect(url.searchParams.getAll("__proto__")).toStrictEqual([
        "configured",
      ]);
    });

    it("preserves a pinned prototype setter name", async () => {
      const app = makeApp(
        makeBff({
          extraParams: { ["__proto__"]: "configured" },
        }),
      );
      const url = await authorizeUrl(app, "/auth/login?__proto__=untrusted");
      expect(url.searchParams.getAll("__proto__")).toStrictEqual([
        "configured",
      ]);
    });

    it("ignores a scope the browser puts on the login URL", async () => {
      const app = makeApp(makeBff({ scope: "openid profile" }));
      const url = await authorizeUrl(app, "/auth/login?scope=openid+admin");
      expect(url.searchParams.getAll("scope")).toStrictEqual([
        "openid profile",
      ]);
    });

    it("requests no scope when the browser asks for one and none is configured", async () => {
      const url = await authorizeUrl(
        makeApp(makeBff()),
        "/auth/login?scope=admin",
      );
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("ignores a prompt the browser puts on the login URL", async () => {
      const url = await authorizeUrl(
        makeApp(makeBff()),
        "/auth/login?prompt=none",
      );
      expect(url.searchParams.has("prompt")).toBeFalsy();
      expect(paramNames(url)).toStrictEqual(BASE_AUTHORIZE_PARAMS);
    });

    it("sends the configured scope when the browser asks for none", async () => {
      const app = makeApp(makeBff({ scope: "openid profile" }));
      const url = await authorizeUrl(app, "/auth/login?return_to=/dashboard");
      expect(url.searchParams.getAll("scope")).toStrictEqual([
        "openid profile",
      ]);
    });

    it("forwards a scope when forwardedParams names it", async () => {
      const app = makeApp(
        makeBff({ scope: "openid profile", forwardedParams: ["scope"] }),
      );
      const url = await authorizeUrl(app, "/auth/login?scope=openid+email");
      expect(url.searchParams.getAll("scope")).toStrictEqual(["openid email"]);
      expect(paramNames(url)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "scope"].sort(),
      );
    });

    it("falls back to the configured scope when a forwarding request omits it", async () => {
      const app = makeApp(
        makeBff({ scope: "openid profile", forwardedParams: ["scope"] }),
      );
      const url = await authorizeUrl(app, "/auth/login?return_to=/dashboard");
      expect(url.searchParams.getAll("scope")).toStrictEqual([
        "openid profile",
      ]);
    });

    it("keeps the configured scope when a forwarding request sends an empty scope", async () => {
      const app = makeApp(
        makeBff({ scope: "openid profile", forwardedParams: ["scope"] }),
      );
      const url = await authorizeUrl(app, "/auth/login?scope=");
      expect(url.searchParams.getAll("scope")).toStrictEqual([
        "openid profile",
      ]);
      expect(paramNames(url)).toStrictEqual(
        [...BASE_AUTHORIZE_PARAMS, "scope"].sort(),
      );
    });

    it("records the configured scope when a forwarding request sends an empty scope", async () => {
      const records = new Map<string, AuthRequestRecord>();
      const storage: AuthRequestStorage = {
        set: (state, value) => {
          records.set(state, value);
        },
        get: (state) => records.get(state) ?? null,
        take: (state) => {
          const record = records.get(state) ?? null;
          records.delete(state);
          return record;
        },
        delete: (state) => {
          records.delete(state);
        },
        clear: () => {
          records.clear();
        },
      };
      const app = makeApp(
        makeBff({
          scope: "openid profile",
          forwardedParams: ["scope"],
          authRequestStorage: { forRequest: () => storage },
        }),
      );
      const url = await authorizeUrl(app, "/auth/login?scope=");
      const state = url.searchParams.get("state")!;
      expect(records.get(state)?.scope).toStrictEqual("openid profile");
    });

    it("records a forwarded scope as the scope the authorization requested", async () => {
      const records = new Map<string, AuthRequestRecord>();
      const storage: AuthRequestStorage = {
        set: (state, value) => {
          records.set(state, value);
        },
        get: (state) => records.get(state) ?? null,
        take: (state) => {
          const record = records.get(state) ?? null;
          records.delete(state);
          return record;
        },
        delete: (state) => {
          records.delete(state);
        },
        clear: () => {
          records.clear();
        },
      };
      const app = makeApp(
        makeBff({
          scope: "openid profile",
          forwardedParams: ["scope"],
          authRequestStorage: { forRequest: () => storage },
        }),
      );
      const url = await authorizeUrl(app, "/auth/login?scope=openid+email");
      const state = url.searchParams.get("state")!;
      expect(records.get(state)?.scope).toStrictEqual("openid email");
    });

    it("sends one scope when a forwarded name differs from it only in case", async () => {
      const app = makeApp(
        makeBff({ scope: "openid profile", forwardedParams: ["Scope"] }),
      );
      const url = await authorizeUrl(app, "/auth/login?Scope=openid+email");
      expect(url.searchParams.getAll("scope")).toStrictEqual(["openid email"]);
      expect(url.searchParams.has("Scope")).toBeFalsy();
    });

    it("forwards a prompt when forwardedParams names it", async () => {
      const app = makeApp(makeBff({ forwardedParams: ["prompt"] }));
      const url = await authorizeUrl(app, "/auth/login?prompt=login");
      expect(url.searchParams.getAll("prompt")).toStrictEqual(["login"]);
    });

    it("keeps a pinned prompt out of the browser's reach", async () => {
      const app = makeApp(makeBff({ extraParams: { prompt: "consent" } }));
      const url = await authorizeUrl(app, "/auth/login?prompt=none");
      expect(url.searchParams.getAll("prompt")).toStrictEqual(["consent"]);
    });

    it("sends one prompt when a pinned name differs from it only in case", async () => {
      const app = makeApp(makeBff({ extraParams: { Prompt: "consent" } }));
      const url = await authorizeUrl(app, "/auth/login?prompt=none");
      expect(url.searchParams.getAll("prompt")).toStrictEqual(["consent"]);
      expect(url.searchParams.has("Prompt")).toBeFalsy();
    });

    it("refuses a pinned scope beside the scope option", () => {
      thrown(
        () =>
          makeBff({
            scope: "openid",
            extraParams: { scope: "openid email" },
          }),
        Error,
        'extraParams may not set "scope" while HonoBffOptions.scope is set',
      );
    });

    it("refuses a pinned scope that differs from the option only in case", () => {
      thrown(
        () =>
          makeBff({
            scope: "openid",
            extraParams: { Scope: "openid email" },
          }),
        Error,
        'extraParams may not set "Scope" while HonoBffOptions.scope is set',
      );
    });
  });

  describe("login handler", () => {
    function boundedApp(
      storage: AuthRequestStorage,
      extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
    ): Hono {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: localAuthServerFetch(fixture.authServer),
      });
      return makeApp(
        makeBff({
          client,
          authRequestStorage: { forRequest: () => storage },
          ...extra,
        }),
      );
    }

    async function startLogin(app: Hono, path: string): Promise<string> {
      const res = await app.request(path);
      expect(res.status).toBe(302);
      await res.body?.cancel();
      return new URL(res.headers.get("Location")!).searchParams.get("state")!;
    }

    it("keeps the in-memory auth-request store at its cap under a burst of anonymous starts", async () => {
      const storage = new MemoryAuthRequestStorage({ maxEntries: 5 });
      const app = boundedApp(storage);
      const states: string[] = [];
      for (let i = 0; i < 20; i++) {
        states.push(await startLogin(app, "/auth/login?return_to=/dashboard"));
      }

      expect(
        states.filter((state) => storage.get(state) !== null),
      ).toStrictEqual(states.slice(-5));
    });

    it("stores defaultReturnTo instead of a return_to longer than 2048 characters", async () => {
      const storage = new MemoryAuthRequestStorage();
      const app = boundedApp(storage);
      const longPath = `/${"a".repeat(12 * 1024)}`;

      const state = await startLogin(
        app,
        `/auth/login?return_to=${encodeURIComponent(longPath)}`,
      );

      expect(storage.get(state)?.returnTo).toBe("/home");
    });

    it("honours a configured maxReturnToLength at login", async () => {
      const storage = new MemoryAuthRequestStorage();
      const app = boundedApp(storage, { maxReturnToLength: 10 });

      const kept = await startLogin(app, "/auth/login?return_to=/dashboard");
      const dropped = await startLogin(
        app,
        "/auth/login?return_to=/dashboard/x",
      );

      expect(storage.get(kept)?.returnTo).toBe("/dashboard");
      expect(storage.get(dropped)?.returnTo).toBe("/home");
    });

    it("refuses a maxReturnToLength that is not a positive integer", () => {
      for (const maxReturnToLength of [0, -1, 2.5, Number.NaN]) {
        expect(
          () => makeBff({ maxReturnToLength }),
          `maxReturnToLength ${maxReturnToLength}`,
        ).toThrow(RangeError);
      }
    });

    it("forwards prompt=none once forwardedParams names prompt (silent renew)", async () => {
      const bff = makeBff({ forwardedParams: ["prompt"] });
      const app = makeApp(bff);
      const res = await app.request("/auth/login?prompt=none&return_to=/x");
      expect(res.status).toBe(302);
      const url = new URL(res.headers.get("Location")!);
      expect(url.searchParams.get("prompt")).toBe("none");
      await res.body?.cancel();
    });

    it("redirects to the authorize endpoint with PKCE + return_to preserved", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await app.request("/auth/login?return_to=/dashboard");
      expect(res.status).toBe(302);
      const location = new URL(res.headers.get("Location")!);
      expect(location.origin + location.pathname).toBe(AUTHORIZE_URL);
      expect(location.searchParams.get("response_type")).toBe("code");
      expect(location.searchParams.get("client_id")).toBe(testClient.id);
      expect(location.searchParams.get("code_challenge_method")).toBe("S256");
      expect(typeof location.searchParams.get("state")).toStrictEqual("string");
      expect(typeof location.searchParams.get("code_challenge")).toStrictEqual(
        "string",
      );
    });
  });

  describe("callback handler", () => {
    it("exchanges the code, sets a session cookie, and redirects to return_to", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await completeLogin(app, "/auth/login?return_to=/welcome");
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/welcome");

      const sess = cookieValue(res, "oauth2_session");
      expect(typeof sess).toStrictEqual("string");
    });

    it("falls back to defaultReturnTo when the authorize request didn't carry one", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await completeLogin(app);
      expect(res.headers.get("Location")).toBe("/home");
    });

    it("returns a JSON error when the callback URL carries ?error=...", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await app.request(
        "/auth/callback?error=access_denied&error_description=nope&state=x",
      );
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toBe("access_denied");
    });

    it("answers a callback error with a fixed description, never the authorization server's text", async () => {
      const seen: BffCallbackError[] = [];
      const app = makeApp(
        makeBff({
          onCallbackError: (c, error) => {
            seen.push(error);
            return c.json(
              {
                error: error.error,
                error_description: error.error_description,
              },
              400,
            );
          },
        }),
      );
      const plain = makeApp(makeBff());

      for (const target of [app, plain]) {
        const res = await target.request(
          "/auth/callback?error=access_denied&error_description=%3Cb%3Ecall%20555%3C%2Fb%3E&error_uri=https%3A%2F%2Fevil.example&state=x",
        );
        const text = await res.text();
        expect(res.status).toBe(400);
        expect(JSON.parse(text)).toEqual({
          error: "access_denied",
          error_description: "the authorization server refused the sign-in",
        });
        expect(text).not.toContain("555");
        expect(text).not.toContain("evil.example");
      }
      expect(seen.map(({ error }) => error)).toEqual(["access_denied"]);
    });

    it("answers an error code an authorization response cannot carry as invalid_request", async () => {
      const res = await makeApp(makeBff()).request(
        "/auth/callback?error=call_555_now&state=x",
      );
      expect(res.status).toBe(400);
      expect(await res.json()).toEqual({
        error: "invalid_request",
        error_description: "the authorization server refused the sign-in",
      });
    });

    it.each([
      "invalid_request",
      "unauthorized_client",
      "access_denied",
      "unsupported_response_type",
      "invalid_scope",
      "server_error",
      "temporarily_unavailable",
      "invalid_target",
      "interaction_required",
      "login_required",
      "account_selection_required",
      "consent_required",
      "invalid_request_uri",
      "invalid_request_object",
      "request_not_supported",
      "request_uri_not_supported",
      "registration_not_supported",
    ])("passes on the authorization response error %s", async (code) => {
      const res = await makeApp(makeBff()).request(
        `/auth/callback?error=${code}&state=x`,
      );
      expect((await res.json()).error).toBe(code);
    });

    it("returns a friendly 400 (not an unhandled 500) when the code exchange fails", async () => {
      const bff = makeBff();
      const app = makeApp(bff);
      const { state, cookies } = await beginLogin(app);
      const res = await app.request(
        `/auth/callback?code=nope&state=${state}`,
        withCookies(undefined, cookies),
      );
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
    });

    it("routes callback failures through onCallbackError when provided", async () => {
      const seen: string[] = [];
      const bff = makeBff({
        onCallbackError: (c, { error }) => {
          seen.push(error);
          return c.redirect(`/sign-in?error=${error}`);
        },
      });
      const app = makeApp(bff);

      const { state, cookies } = await beginLogin(app);
      const grantRes = await app.request(
        `/auth/callback?code=nope&state=${state}`,
        withCookies(undefined, cookies),
      );
      expect(grantRes.status).toBe(302);
      expect(grantRes.headers.get("Location")).toBe(
        "/sign-in?error=invalid_grant",
      );

      const idpRes = await app.request(
        "/auth/callback?error=access_denied&state=x",
      );
      expect(idpRes.headers.get("Location")).toBe(
        "/sign-in?error=access_denied",
      );
      const missingRes = await app.request("/auth/callback");
      expect(missingRes.headers.get("Location")).toBe(
        "/sign-in?error=invalid_request",
      );

      expect(seen).toStrictEqual([
        "invalid_grant",
        "access_denied",
        "invalid_request",
      ]);
    });

    it("ignores an external return_to and falls back (open-redirect guard)", async () => {
      const bff = makeBff();
      const app = makeApp(bff);
      const res = await completeLogin(
        app,
        `/auth/login?return_to=${encodeURIComponent("https://evil.example/x")}`,
      );
      expect(res.headers.get("Location")).toBe("/home");
    });

    function storageApp(
      storage: AuthRequestStorage,
      extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
    ): Hono {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: localAuthServerFetch(fixture.authServer),
      });
      return makeApp(
        makeBff({
          client,
          authRequestStorage: { forRequest: () => storage },
          ...extra,
        }),
      );
    }

    it("re-checks the stored return_to at the callback, falling back for one that is off-origin or past maxReturnToLength", async () => {
      for (const returnTo of ["https://evil.example/x", "/dashboard/x"]) {
        const storage = new MemoryAuthRequestStorage();
        const app = storageApp(storage, { maxReturnToLength: 10 });
        const { callbackPath, state, cookies } = await beginLogin(app);
        storage.set(state, { ...storage.get(state)!, returnTo });

        const res = await app.request(
          callbackPath,
          withCookies(undefined, cookies),
        );
        expect(res.status, returnTo).toBe(302);
        expect(res.headers.get("Location"), returnTo).toBe("/home");
      }
    });

    it("fails a callback whose pending sign-in a burst of starts evicted, opening no session", async () => {
      const storage = new MemoryAuthRequestStorage({ maxEntries: 3 });
      const app = storageApp(storage);
      const { callbackPath, state, cookies } = await beginLogin(app);
      for (let i = 0; i < 3; i++) {
        const res = await app.request("/auth/login");
        await res.body?.cancel();
      }
      expect(storage.get(state)).toBe(null);

      const res = await app.request(
        callbackPath,
        withCookies(undefined, cookies),
      );
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
      expect(cookieValue(res, "oauth2_session")).toBe(undefined);
    });
  });

  describe("ID token auth_time against a pinned max_age (OIDC Core §3.1.3.7)", () => {
    const nowSeconds = () => Math.floor(Date.now() / 1000);

    function idTokenWith(claims: Record<string, unknown>): string {
      return signTestIdToken({
        iss: ISSUER,
        sub: testUser.id,
        aud: testClient.id,
        iat: nowSeconds(),
        exp: nowSeconds() + 3600,
        ...claims,
      });
    }

    function idTokenBff(
      idToken: string | undefined,
      extra: Partial<HonoBffOptions> = {},
    ): HonoBff {
      const serverFetch = localAuthServerFetch(fixture.authServer);
      return makeBff({
        client: new DirectClient({
          clientId: testClient.id,
          clientSecret: CLIENT_SECRET,
          redirectUri: REDIRECT_URI,
          endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
          idTokenKeys: { keys: [publishedTestKey] },
          expectedIssuer: ISSUER,
          fetch: async (input, init) => {
            const res = await serverFetch(input, init);
            const url = input instanceof Request ? input.url : String(input);
            if (url !== TOKEN_URL || !res.ok || idToken === undefined) {
              return res;
            }
            return Response.json({
              ...(await res.json()),
              id_token: idToken,
            });
          },
        }),
        ...extra,
      });
    }

    async function callbackAfterFreshSignIn(
      app: Hono,
    ): Promise<{ callbackPath: string; cookies: string[] }> {
      const loginRes = await app.request("/auth/login");
      const authorizeUrl = loginRes.headers.get("Location")!;
      await loginRes.body?.cancel();
      const response = await fixture.authServer.handleAuthorizeRequest(
        new Request(authorizeUrl),
        () =>
          Promise.resolve({
            user: testUser,
            authenticationContext: { auth_time: nowSeconds() },
            reauthenticated: true,
          }),
      );
      expect(response.status).toBe(302);
      const callback = response.headers.get("Location")!;
      expect(new URL(callback).searchParams.has("code")).toBe(true);
      return {
        callbackPath: callback.slice(ISSUER.length),
        cookies: jar(loginRes),
      };
    }

    async function finishSignIn(bff: HonoBff): Promise<Response> {
      const app = makeApp(bff);
      const { callbackPath, cookies } = await callbackAfterFreshSignIn(app);
      return await app.request(callbackPath, withCookies(undefined, cookies));
    }

    async function expectRefused(res: Response, description: string) {
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toBe("login_required");
      expect(body.error_description).toContain(description);
      expect(cookieValue(res, "oauth2_session")).toBe(undefined);
    }

    it("records the ID token's sub and sid apart from the resolved user", async () => {
      const store = new MemorySessionStore();
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ sid: "op-session-1" }), {
          sessionStore: store,
          resolveUser: () => ({ sub: "app-7" }),
        }),
      );
      const data = await store.read(cookieValue(res, "oauth2_session")!);
      expect(data?.user).toStrictEqual({ sub: "app-7" });
      expect(data?.sub).toBe(testUser.id);
      expect(data?.sid).toBe("op-session-1");
    });

    it("opens a session when auth_time is within max_age", async () => {
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ auth_time: nowSeconds() - 100 }), {
          extraParams: { max_age: "300" },
        }),
      );
      expect(res.status).toBe(302);
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });

    it("refuses an auth_time older than max_age plus the clock-skew allowance", async () => {
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({ auth_time: nowSeconds() - 300 - 65 }), {
            extraParams: { max_age: "300" },
          }),
        ),
        "older than the max_age",
      );
    });

    it("allows up to a minute of clock skew past max_age", async () => {
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ auth_time: nowSeconds() - 300 - 50 }), {
          extraParams: { max_age: "300" },
        }),
      );
      expect(res.status).toBe(302);
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });

    it("refuses an ID token without auth_time", async () => {
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({}), { extraParams: { max_age: "300" } }),
        ),
        "auth_time",
      );
    });

    it("refuses a non-numeric auth_time", async () => {
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({ auth_time: String(nowSeconds()) }), {
            extraParams: { max_age: "300" },
          }),
        ),
        "auth_time",
      );
    });

    it("refuses an auth_time more than a minute in the future", async () => {
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({ auth_time: Date.now() }), {
            extraParams: { max_age: "300" },
          }),
        ),
        "in the future",
      );
    });

    it("allows an auth_time up to a minute ahead of the BFF's clock", async () => {
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ auth_time: nowSeconds() + 50 }), {
          extraParams: { max_age: "300" },
        }),
      );
      expect(res.status).toBe(302);
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });

    it("refuses an ID token it cannot decode", async () => {
      const res = await finishSignIn(
        idTokenBff("not-a-jwt", { extraParams: { max_age: "300" } }),
      );
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_grant");
      expect(cookieValue(res, "oauth2_session")).toBe(undefined);
    });

    it("reads a max_age pinned under another letter case", async () => {
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
            extraParams: { MAX_AGE: "300" },
          }),
        ),
        "older than the max_age",
      );
    });

    it("treats max_age=0 as a sign-in within the pending request's lifetime", async () => {
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ auth_time: nowSeconds() - 300 }), {
          extraParams: { max_age: "0" },
        }),
      );
      expect(res.status).toBe(302);
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
            extraParams: { max_age: "0" },
          }),
        ),
        "older than the max_age",
      );
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({}), { extraParams: { max_age: "0" } }),
        ),
        "auth_time",
      );
    });

    it("hands the refusal to onCallbackError once, as login_required", async () => {
      const seen: BffCallbackError[] = [];
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
          extraParams: { max_age: "300" },
          onCallbackError: (c, error) => {
            seen.push(error);
            return c.text("refused", 401);
          },
        }),
      );
      expect(res.status).toBe(401);
      expect(seen.map((error) => error.error)).toStrictEqual([
        "login_required",
      ]);
    });

    it("does not check auth_time when no max_age is pinned", async () => {
      const res = await finishSignIn(
        idTokenBff(idTokenWith({ auth_time: nowSeconds() - 86_400 })),
      );
      expect(res.status).toBe(302);
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });

    it("opens a session when the token response carries no ID token", async () => {
      const res = await finishSignIn(
        idTokenBff(undefined, { extraParams: { max_age: "300" } }),
      );
      expect(res.status).toBe(302);
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });

    it("refuses a missing ID token when the browser chooses the scope", async () => {
      const serverFetch = localAuthServerFetch(fixture.authServer);
      const app = makeApp(
        makeBff({
          scope: "openid",
          forwardedParams: ["scope"],
          extraParams: { max_age: "300" },
          client: new DirectClient({
            clientId: testClient.id,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
            idTokenKeys: { keys: [] },
            expectedIssuer: "https://auth.example.com",
            fetch: serverFetch,
          }),
        }),
      );
      const loginRes = await app.request("/auth/login?scope=profile");
      const authorizeUrl = new URL(loginRes.headers.get("Location")!);
      await loginRes.body?.cancel();
      authorizeUrl.searchParams.delete("max_age");
      const response = await fixture.authServer.handleAuthorizeRequest(
        new Request(authorizeUrl),
        () =>
          Promise.resolve({
            user: testUser,
            authenticationContext: { auth_time: nowSeconds() - 86_400 },
          }),
      );
      const callback = response.headers.get("Location")!;
      expect(new URL(callback).searchParams.has("code")).toBe(true);

      await expectRefused(
        await app.request(
          callback.slice(ISSUER.length),
          withCookies(undefined, jar(loginRes)),
        ),
        "auth_time",
      );
    });

    it("checks the strictest max_age when two spellings are pinned", async () => {
      await expectRefused(
        await finishSignIn(
          idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
            extraParams: { MAX_AGE: "86400", max_age: "300" },
          }),
        ),
        "older than the max_age",
      );
    });

    it("refuses a pinned max_age that is not a non-negative integer at construction", () => {
      for (const value of ["-1", "1.5", "five", " 30", "1e3"]) {
        thrown(
          () => makeBff({ extraParams: { max_age: value } }),
          Error,
          "max_age",
          JSON.stringify(value),
        );
      }
    });

    describe("against the max_age recorded at login, whichever instance serves the callback", () => {
      const SECRET = "test-secret-at-least-32-bytes-long!!";
      const sharedStorages = [
        ["a shared memory store", () => new MemoryAuthRequestStorageFactory()],
        [
          "the encrypted auth-request cookie",
          () =>
            new EncryptedCookieAuthRequestStorage({
              secret: SECRET,
              cookie: { secure: false },
            }),
        ],
      ] as const;

      async function signInAcross(
        login: HonoBff,
        callback: HonoBff,
        options: { query?: string; serverAuthTime?: number } = {},
      ): Promise<Response> {
        const loginRes = await makeApp(login).request(
          `/auth/login${options.query ?? ""}`,
        );
        const authorizeUrl = new URL(loginRes.headers.get("Location")!);
        await loginRes.body?.cancel();
        authorizeUrl.searchParams.delete("max_age");
        const response = await fixture.authServer.handleAuthorizeRequest(
          new Request(authorizeUrl),
          () =>
            Promise.resolve({
              user: testUser,
              authenticationContext: {
                auth_time: options.serverAuthTime ?? nowSeconds(),
              },
            }),
        );
        const location = response.headers.get("Location")!;
        expect(new URL(location).searchParams.has("code")).toBe(true);
        return await makeApp(callback).request(
          location.slice(ISSUER.length),
          withCookies(undefined, jar(loginRes)),
        );
      }

      async function expectSignedIn(res: Response) {
        expect(res.status).toBe(302);
        expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
        await res.body?.cancel();
      }

      for (const [storageName, storage] of sharedStorages) {
        it(`checks a max_age pinned only on the instance that served the login, through ${storageName}`, async () => {
          const authRequestStorage = storage();
          await expectRefused(
            await signInAcross(
              idTokenBff(undefined, {
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
              idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
                authRequestStorage,
              }),
            ),
            "older than the max_age",
          );
        });

        it(`does not check a sign-in that carried no max_age, even when the callback instance pins one, through ${storageName}`, async () => {
          const authRequestStorage = storage();
          await expectSignedIn(
            await signInAcross(
              idTokenBff(undefined, { authRequestStorage }),
              idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
            ),
          );
        });
      }

      it("checks the login's max_age rather than a stricter one the callback instance pins", async () => {
        const authRequestStorage = new MemoryAuthRequestStorageFactory();
        await expectSignedIn(
          await signInAcross(
            idTokenBff(undefined, {
              extraParams: { max_age: "86400" },
              authRequestStorage,
            }),
            idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
              extraParams: { max_age: "300" },
              authRequestStorage,
            }),
          ),
        );
      });

      it("refuses a missing ID token when the login instance let the browser choose the scope", async () => {
        const authRequestStorage = new MemoryAuthRequestStorageFactory();
        await expectRefused(
          await signInAcross(
            idTokenBff(undefined, {
              scope: "openid",
              forwardedParams: ["scope"],
              extraParams: { max_age: "300" },
              authRequestStorage,
            }),
            idTokenBff(undefined, { authRequestStorage }),
            { query: "?scope=profile", serverAuthTime: nowSeconds() - 86_400 },
          ),
          "auth_time",
        );
      });

      it("opens a session without an ID token when the login instance chose the scope itself", async () => {
        const authRequestStorage = new MemoryAuthRequestStorageFactory();
        await expectSignedIn(
          await signInAcross(
            idTokenBff(undefined, {
              scope: "profile",
              extraParams: { max_age: "300" },
              authRequestStorage,
            }),
            idTokenBff(undefined, {
              scope: "openid",
              forwardedParams: ["scope"],
              extraParams: { max_age: "300" },
              authRequestStorage,
            }),
          ),
        );
      });

      describe("a store that does not return the recorded controls as written", () => {
        function recordingAs(
          factory: MemoryAuthRequestStorageFactory,
          rewrite: (record: AuthRequestRecord) => Record<string, unknown>,
        ): MemoryAuthRequestStorageFactory {
          const storage = factory.forRequest(undefined as never);
          const set = storage.set.bind(storage);
          // oxlint-disable-next-line typescript/no-unsafe-type-assertion -- the point is a store that breaks the record's types
          storage.set = (state, value) =>
            set(state, rewrite(value) as unknown as AuthRequestRecord);
          return factory;
        }

        it("refuses a sign-in whose recorded max_age comes back as text", async () => {
          const authRequestStorage = recordingAs(
            new MemoryAuthRequestStorageFactory(),
            (record) => ({ ...record, maxAge: String(record.maxAge) }),
          );
          await expectRefused(
            await signInAcross(
              idTokenBff(undefined, {
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
              idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
            ),
            "max_age",
          );
        });

        it("refuses a missing ID token when the recorded scope source is not the boolean false", async () => {
          const authRequestStorage = recordingAs(
            new MemoryAuthRequestStorageFactory(),
            ({ scopeForwarded: _scopeForwarded, ...record }) => record,
          );
          await expectRefused(
            await signInAcross(
              idTokenBff(undefined, {
                scope: "openid",
                forwardedParams: ["scope"],
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
              idTokenBff(undefined, { authRequestStorage }),
              {
                query: "?scope=profile",
                serverAuthTime: nowSeconds() - 86_400,
              },
            ),
            "auth_time",
          );
        });
      });

      describe("a record written before the max_age was recorded", () => {
        function withoutRecordedControls(
          factory: MemoryAuthRequestStorageFactory,
        ): MemoryAuthRequestStorageFactory {
          const storage = factory.forRequest(undefined as never);
          const set = storage.set.bind(storage);
          storage.set = (state, { codeVerifier, returnTo, scope, createdAt }) =>
            set(state, { codeVerifier, returnTo, scope, createdAt });
          return factory;
        }

        it("falls back to the callback instance's pinned max_age", async () => {
          const authRequestStorage = withoutRecordedControls(
            new MemoryAuthRequestStorageFactory(),
          );
          await expectRefused(
            await signInAcross(
              idTokenBff(undefined, { authRequestStorage }),
              idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
            ),
            "older than the max_age",
          );
        });

        it("falls back to the callback instance's forwarded scope for a missing ID token", async () => {
          const authRequestStorage = withoutRecordedControls(
            new MemoryAuthRequestStorageFactory(),
          );
          await expectRefused(
            await signInAcross(
              idTokenBff(undefined, { scope: "profile", authRequestStorage }),
              idTokenBff(undefined, {
                scope: "openid",
                forwardedParams: ["scope"],
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
            ),
            "auth_time",
          );
        });

        it("checks nothing when the callback instance pins no max_age", async () => {
          const authRequestStorage = withoutRecordedControls(
            new MemoryAuthRequestStorageFactory(),
          );
          await expectSignedIn(
            await signInAcross(
              idTokenBff(undefined, {
                extraParams: { max_age: "300" },
                authRequestStorage,
              }),
              idTokenBff(idTokenWith({ auth_time: nowSeconds() - 3600 }), {
                authRequestStorage,
              }),
            ),
          );
        });
      });
    });
  });

  describe("authorization response issuer (RFC 9207)", () => {
    const OTHER_ISSUER = "https://evil.example";

    function issuerBff(
      extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
    ): HonoBff {
      return makeBff({
        client: new DirectClient({
          clientId: testClient.id,
          clientSecret: CLIENT_SECRET,
          redirectUri: REDIRECT_URI,
          issuer: ISSUER,
          fetch: localAuthServerFetch(fixture.authServer),
        }),
        ...extra,
      });
    }

    function withIss(callbackPath: string, iss: string | null): string {
      const url = new URL(callbackPath, ISSUER);
      url.searchParams.delete("iss");
      if (iss !== null) url.searchParams.set("iss", iss);
      return `${url.pathname}${url.search}`;
    }

    it("opens a session when the callback names the issuer", async () => {
      const app = makeApp(issuerBff());
      const { callbackPath, cookies } = await beginLogin(app);

      expect(new URL(callbackPath, ISSUER).searchParams.get("iss")).toBe(
        ISSUER,
      );
      const res = await app.request(
        callbackPath,
        withCookies(undefined, cookies),
      );
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/home");
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });

    it("refuses a callback naming another issuer without redeeming the code", async () => {
      const app = makeApp(issuerBff());
      const { callbackPath, cookies } = await beginLogin(app);

      const refused = await app.request(
        withIss(callbackPath, OTHER_ISSUER),
        withCookies(undefined, cookies),
      );
      expect(refused.status).toBe(400);
      const body = await refused.json();
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toContain("does not match");
      expect(cookieValue(refused, "oauth2_session")).toBe(undefined);

      const genuine = await app.request(
        callbackPath,
        withCookies(undefined, cookies),
      );
      expect(genuine.status).toBe(302);
      expect(typeof cookieValue(genuine, "oauth2_session")).toBe("string");
    });

    it("refuses a callback without iss when the issuer advertises it", async () => {
      const app = makeApp(issuerBff());
      const { callbackPath, cookies } = await beginLogin(app);

      const res = await app.request(
        withIss(callbackPath, null),
        withCookies(undefined, cookies),
      );
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toContain("missing `iss`");
    });

    it("refuses an error callback naming another issuer instead of reporting its error", async () => {
      const app = makeApp(issuerBff());

      const res = await app.request(
        `/auth/callback?error=access_denied&state=x&iss=${encodeURIComponent(OTHER_ISSUER)}`,
      );
      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
    });

    it("routes an issuer refusal through onCallbackError", async () => {
      const seen: BffCallbackError[] = [];
      const app = makeApp(
        issuerBff({
          onCallbackError: (c, error) => {
            seen.push(error);
            return c.redirect(`/sign-in?error=${error.error}`);
          },
        }),
      );
      const { callbackPath, cookies } = await beginLogin(app);

      const res = await app.request(
        withIss(callbackPath, OTHER_ISSUER),
        withCookies(undefined, cookies),
      );
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe(
        "/sign-in?error=invalid_request",
      );
      expect(seen.map(({ error }) => error)).toStrictEqual(["invalid_request"]);
      expect(seen[0]!.error_description).toContain("does not match");
      expect(seen[0]!.cause).toBeInstanceOf(InvalidRequestError);
    });

    const UNCHECKED_ISSUER =
      "the authorization response issuer could not be checked";

    function discoveryFailingApp(fetchImpl: typeof fetch): Hono {
      return makeApp(
        makeBff({
          client: new DirectClient({
            clientId: testClient.id,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            issuer: ISSUER,
            fetch: fetchImpl,
          }),
        }),
      );
    }

    it("reports a discovery failure at the callback as server_error", async () => {
      const app = discoveryFailingApp(() =>
        Promise.resolve(new Response(null, { status: 503 })),
      );

      const res = await app.request(
        `/auth/callback?code=abc&state=x&iss=${encodeURIComponent(ISSUER)}`,
      );
      expect(res.status).toBe(400);
      expect(await res.json()).toStrictEqual({
        error: "server_error",
        error_description: UNCHECKED_ISSUER,
      });
    });

    it("keeps the discovery endpoint's own error out of the callback response", async () => {
      const sentinel = "sentinel-text-from-the-discovery-endpoint";
      const app = discoveryFailingApp(() =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              error: "not_found",
              error_description: sentinel,
            }),
            { status: 404, headers: { "Content-Type": "application/json" } },
          ),
        ),
      );

      const res = await app.request(
        `/auth/callback?code=abc&state=x&iss=${encodeURIComponent(ISSUER)}`,
      );
      const text = await res.text();
      expect(res.status).toBe(400);
      expect(JSON.parse(text)).toStrictEqual({
        error: "server_error",
        error_description: UNCHECKED_ISSUER,
      });
      expect(text).not.toContain(sentinel);
    });

    it("keeps the discovery endpoint's own error out of the login response", async () => {
      const sentinel = "sentinel-text-from-the-discovery-endpoint";
      const app = discoveryFailingApp(() =>
        Promise.resolve(
          Response.json(
            { error: "access_denied", error_description: sentinel },
            { status: 403 },
          ),
        ),
      );

      const res = await app.request("/auth/login?return_to=/dashboard");
      const text = await res.text();
      expect(res.status).toBe(500);
      expect(JSON.parse(text).error).toStrictEqual("server_error");
      expect(text).not.toContain(sentinel);
      expect(text).not.toContain("access_denied");
    });

    it("reports an unreachable discovery endpoint at the callback as temporarily_unavailable", async () => {
      const app = discoveryFailingApp(() =>
        Promise.reject(new TypeError("fetch failed")),
      );

      const res = await app.request(
        `/auth/callback?code=abc&state=x&iss=${encodeURIComponent(ISSUER)}`,
      );
      expect(res.status).toBe(400);
      expect(await res.json()).toStrictEqual({
        error: "temporarily_unavailable",
        error_description: UNCHECKED_ISSUER,
      });
    });

    it("refuses a request host that ends in a dot before calling an application hook", async () => {
      const hosts: string[] = [];
      const app = makeApp(
        makeBff({
          resolveOrigin: (c) => {
            hosts.push(new URL(c.req.url).hostname);
            return ISSUER;
          },
          onCallbackError: (c, error) => {
            hosts.push(new URL(c.req.url).hostname);
            return c.json({ error: error.error }, 400);
          },
        }),
      );

      for (const path of ["login", "callback?error=x", "logout", "session"]) {
        const res = await app.request(`https://app.example.:8443/auth/${path}`);
        expect(res.status, path).toBe(400);
        expect((await res.json()).error, path).toBe("invalid_request");
      }
      expect(hosts).toStrictEqual([]);
    });

    it("reports a resolveOrigin throw at the callback as server_error", async () => {
      const seen: BffCallbackError[] = [];
      const failure = new Error("no trusted origin");
      const app = makeApp(
        makeBff({
          resolveOrigin: () => {
            throw failure;
          },
          onCallbackError: (c, error) => {
            seen.push(error);
            return c.json({ error: error.error }, 400);
          },
        }),
      );

      const res = await app.request("/auth/callback?code=abc&state=x");
      expect(res.status).toBe(400);
      expect(seen.map(({ error }) => error)).toStrictEqual(["server_error"]);
      expect(seen[0]!.error_description).toBe(UNCHECKED_ISSUER);
      expect(seen[0]!.cause).toBe(failure);
    });

    it("accepts the issuer of the origin resolveOrigin retargeted sign-in at", async () => {
      const PREVIEW = "http://preview.localhost";
      const previewClient: TestClient = {
        id: "preview-bff",
        confidential: true,
        grants: ["authorization_code"],
        redirectUris: [REDIRECT_URI, `${PREVIEW}/auth/callback`],
      };
      await fixture.clientService.add(
        previewClient,
        CLIENT_SECRET,
        testUser.id,
      );
      const perOriginServer = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: (request) => ({
          services: {
            clientService: fixture.clientService,
            tokenService: fixture.tokenService,
            authorizationCodeService: fixture.authorizationCodeService,
            tokenPolicy: fixture.tokenPolicy,
            tokenGenerator,
          },
          issuer: new URL(request.url).origin,
        }),
        grants: {
          authorizationCode: new AuthorizationCodeGrant(),
        },
      });
      const app = makeApp(
        makeBff({
          client: new DirectClient({
            clientId: "preview-bff",
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            issuer: ISSUER,
            fetch: localAuthServerFetch(perOriginServer),
          }),
          resolveOrigin: () => PREVIEW,
        }),
      );

      const loginRes = await app.request(`${PREVIEW}/auth/login`);
      const callback = await performAuthorizeRedirect(
        perOriginServer,
        loginRes.headers.get("Location")!,
      );
      expect(new URL(callback).searchParams.get("iss")).toBe(PREVIEW);

      const res = await app.request(
        callback,
        withCookies(undefined, jar(loginRes)),
      );
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/home");
      expect(typeof cookieValue(res, "oauth2_session")).toBe("string");
    });
  });

  describe("a sign-in in a browser that already holds a session", () => {
    class LiveSessionStore extends MemorySessionStore {
      readonly live = new Set<string>();
      failCreate = false;
      failDestroy = false;

      override async create(data: SessionData): Promise<string> {
        if (this.failCreate) throw new Error("store unavailable");
        const cookieValue = await super.create(data);
        this.live.add(cookieValue);
        return cookieValue;
      }

      override async destroy(cookieValue: string): Promise<void> {
        if (this.failDestroy) throw new Error("store unavailable");
        await super.destroy(cookieValue);
        this.live.delete(cookieValue);
      }
    }

    async function signInAgain(
      app: Hono,
      earlier: string,
      loginPath = "/auth/login",
    ): Promise<Response> {
      return await completeLogin(app, loginPath, {
        headers: { cookie: `oauth2_session=${earlier}` },
      });
    }

    async function probe(app: Hono, value: string): Promise<boolean> {
      const res = await app.request("/auth/session", {
        headers: { cookie: `oauth2_session=${value}` },
      });
      return (await res.json()).isAuthenticated;
    }

    it("destroys the session it replaces, so the earlier cookie reads as signed out", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;

      const res = await signInAgain(app, earlier);
      expect(res.status).toBe(302);
      const current = cookieValue(res, "oauth2_session")!;

      expect(current).not.toBe(earlier);
      expect(await store.read(earlier)).toBe(null);
      expect(await probe(app, earlier)).toBeFalsy();
      assert(await probe(app, current));
      expect([...store.live]).toStrictEqual([current]);
    });

    async function signInAgainWithoutCallbackCookie(
      app: Hono,
      earlier: string,
      callbackCookie?: string,
    ): Promise<Response> {
      const loginRes = await app.request("/auth/login", {
        headers: { cookie: `oauth2_session=${earlier}` },
      });
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        loginRes.headers.get("Location")!,
      );
      return await app.request(
        callback.slice(ISSUER.length),
        withCookies(undefined, [
          ...jar(loginRes),
          ...(callbackCookie ? [`oauth2_session=${callbackCookie}`] : []),
        ]),
      );
    }

    it("destroys the session held at /auth/login when the callback arrives without its cookie", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;

      const res = await signInAgainWithoutCallbackCookie(app, earlier);
      expect(res.status).toBe(302);
      const current = cookieValue(res, "oauth2_session")!;

      expect(await probe(app, earlier)).toBeFalsy();
      assert(await probe(app, current));
      expect([...store.live]).toStrictEqual([current]);
    });

    it("destroys both the session held at /auth/login and the one the callback carries", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const atLogin = cookieValue(await completeLogin(app), "oauth2_session")!;
      const atCallback = cookieValue(
        await completeLogin(app),
        "oauth2_session",
      )!;

      const res = await signInAgainWithoutCallbackCookie(
        app,
        atLogin,
        atCallback,
      );
      const current = cookieValue(res, "oauth2_session")!;

      expect(await probe(app, atLogin)).toBeFalsy();
      expect(await probe(app, atCallback)).toBeFalsy();
      expect([...store.live]).toStrictEqual([current]);
    });

    describe("with sign-ins in parallel and the session cookie left off every callback", () => {
      function strictBff(
        extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
      ): HonoBff {
        return makeBff({
          ...extra,
          cookie: { secure: false, sameSite: "Strict", ...extra.cookie },
        });
      }

      class StrictCookieBrowser {
        readonly #jar = new Map<string, string>();

        keep(res: Response): void {
          for (const header of res.headers.getSetCookie()) {
            const [pair, ...attributes] = header.split(";");
            const separator = pair!.indexOf("=");
            const name = pair!.slice(0, separator).trim();
            const expired = attributes.some(
              (attribute) => attribute.trim().toLowerCase() === "max-age=0",
            );
            if (expired) this.#jar.delete(name);
            else this.#jar.set(name, pair!.slice(separator + 1));
          }
        }

        cookie(name: string): string | undefined {
          return this.#jar.get(name);
        }

        set(name: string, value: string): void {
          this.#jar.set(name, value);
        }

        request(withSession: boolean): RequestInit {
          const pairs = [...this.#jar]
            .filter(([name]) => withSession || name !== "oauth2_session")
            .map(([name, value]) => `${name}=${value}`);
          return withCookies(undefined, pairs);
        }
      }

      async function startSignIn(
        app: Hono,
        browser: StrictCookieBrowser,
        withSession: boolean,
      ): Promise<string> {
        const loginRes = await app.request(
          "/auth/login",
          browser.request(withSession),
        );
        browser.keep(loginRes);
        const callback = await performAuthorizeRedirect(
          fixture.authServer,
          loginRes.headers.get("Location")!,
        );
        return callback.slice(ISSUER.length);
      }

      async function finishSignIn(
        app: Hono,
        browser: StrictCookieBrowser,
        callbackPath: string,
      ): Promise<Response> {
        const res = await app.request(callbackPath, browser.request(false));
        await res.body?.cancel();
        browser.keep(res);
        return res;
      }

      it("destroys the session an earlier callback opened when the later callback completes", async () => {
        const store = new LiveSessionStore();
        const app = makeApp(strictBff({ sessionStore: store }));
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        const second = await startSignIn(app, browser, false);

        expect((await finishSignIn(app, browser, first)).status).toBe(302);
        const opened = browser.cookie("oauth2_session")!;
        expect((await finishSignIn(app, browser, second)).status).toBe(302);
        const current = browser.cookie("oauth2_session")!;

        expect(current).not.toBe(opened);
        expect(await store.read(opened)).toBe(null);
        expect(await probe(app, opened)).toBeFalsy();
        expect([...store.live]).toStrictEqual([current]);
      });

      it("destroys both the session held at /auth/login and the one an earlier callback opened", async () => {
        const store = new LiveSessionStore();
        const app = makeApp(strictBff({ sessionStore: store }));
        const browser = new StrictCookieBrowser();
        browser.keep(await completeLogin(app));
        const held = browser.cookie("oauth2_session")!;
        const first = await startSignIn(app, browser, true);
        const second = await startSignIn(app, browser, true);

        await finishSignIn(app, browser, first);
        const opened = browser.cookie("oauth2_session")!;
        await finishSignIn(app, browser, second);
        const current = browser.cookie("oauth2_session")!;

        expect(await probe(app, held)).toBeFalsy();
        expect(await probe(app, opened)).toBeFalsy();
        expect([...store.live]).toStrictEqual([current]);
      });

      it("keeps track of the newest session across a sign-in started from another site", async () => {
        const store = new LiveSessionStore();
        const app = makeApp(strictBff({ sessionStore: store }));
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        const second = await startSignIn(app, browser, false);
        await finishSignIn(app, browser, first);
        const third = await startSignIn(app, browser, false);

        await finishSignIn(app, browser, second);
        await finishSignIn(app, browser, third);
        const current = browser.cookie("oauth2_session")!;

        expect([...store.live]).toStrictEqual([current]);
        expect(browser.cookie("oauth2_login_state")).toBe(undefined);
      });

      it("keeps the session an earlier callback opened when the later callback fails", async () => {
        const store = new LiveSessionStore();
        let directoryDown = false;
        const app = makeApp(
          strictBff({
            sessionStore: store,
            resolveUser: (_tokens, user) => {
              if (directoryDown) throw new Error("directory unavailable");
              return user;
            },
          }),
        );
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        const second = await startSignIn(app, browser, false);
        const third = await startSignIn(app, browser, false);
        await finishSignIn(app, browser, first);
        const opened = browser.cookie("oauth2_session")!;

        directoryDown = true;
        expect((await finishSignIn(app, browser, second)).status).toBe(400);
        assert(await probe(app, opened));
        expect([...store.live]).toStrictEqual([opened]);

        directoryDown = false;
        await finishSignIn(app, browser, third);
        expect([...store.live]).toStrictEqual([
          browser.cookie("oauth2_session")!,
        ]);
      });

      it("follows the session to the value a refresh rotates it to", async () => {
        const { tokenService } = fixture;
        fixture.lifetimes.accessTokenLifetime = 1;
        class RotatingStore extends LiveSessionStore {
          override async update(
            cookieValue: string,
            data: SessionData,
          ): Promise<string> {
            await super.update(cookieValue, data);
            const rotated = await this.create(data);
            await this.destroy(cookieValue);
            return rotated;
          }
        }
        const store = new RotatingStore();
        const bff = strictBff({ sessionStore: store, refreshSkewSeconds: 60 });
        const resourceServer = new HonoResourceServer({
          resolve: () => ({ services: { tokenService } }),
        });
        const app = makeApp(bff);
        app.use("/api/*", bff.attachToken(), resourceServer.protect());
        app.get("/api/me", (c) => c.json({ ok: true }));
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        const second = await startSignIn(app, browser, false);
        await finishSignIn(app, browser, first);
        const opened = browser.cookie("oauth2_session")!;

        const res = await app.request("/api/me", browser.request(true));
        expect(res.status).toBe(200);
        await res.body?.cancel();
        browser.keep(res);
        const rotated = browser.cookie("oauth2_session")!;
        expect(rotated).not.toBe(opened);

        await finishSignIn(app, browser, second);
        expect(await probe(app, rotated)).toBeFalsy();
        expect([...store.live]).toStrictEqual([
          browser.cookie("oauth2_session")!,
        ]);
      });

      it("drops the recorded session when a refresh rotates it to a value too long to record", async () => {
        const { tokenService } = fixture;
        fixture.lifetimes.accessTokenLifetime = 1;
        class LongRotatingStore extends LiveSessionStore {
          override async update(
            cookieValue: string,
            data: SessionData,
          ): Promise<string> {
            await super.update(cookieValue, data);
            return `${cookieValue}${"x".repeat(600)}`;
          }
        }
        const bff = strictBff({
          sessionStore: new LongRotatingStore(),
          refreshSkewSeconds: 60,
        });
        const resourceServer = new HonoResourceServer({
          resolve: () => ({ services: { tokenService } }),
        });
        const app = makeApp(bff);
        app.use("/api/*", bff.attachToken(), resourceServer.protect());
        app.get("/api/me", (c) => c.json({ ok: true }));
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        await startSignIn(app, browser, false);
        await finishSignIn(app, browser, first);

        const res = await app.request("/api/me", browser.request(true));
        expect(res.status).toBe(200);
        await res.body?.cancel();
        browser.keep(res);

        expect(browser.cookie("oauth2_login_state")).toMatch(/^[0-9a-f]{64}$/);
      });

      it("ignores a recorded session it cannot read and completes the sign-in", async () => {
        for (const record of [
          "s",
          "s%%%",
          "s_w",
          `s${"A".repeat(4096)}`,
          `s${btoa("x".repeat(513)).replaceAll("=", "")}`,
        ]) {
          const store = new LiveSessionStore();
          using destroy = vi.spyOn(store, "destroy");
          const app = makeApp(strictBff({ sessionStore: store }));
          const browser = new StrictCookieBrowser();
          const pending = await startSignIn(app, browser, false);
          browser.set(
            "oauth2_login_state",
            `${browser.cookie("oauth2_login_state")}.${record}`,
          );

          expect((await finishSignIn(app, browser, pending)).status).toBe(302);
          expect(destroy).not.toHaveBeenCalled();
          expect([...store.live]).toStrictEqual([
            browser.cookie("oauth2_session")!,
          ]);
        }
      });

      it("destroys no recorded session in shared mode", async () => {
        const store = new LiveSessionStore();
        const app = makeApp(
          strictBff({ sessionStore: store, sessionMode: "shared" }),
        );
        const planted = cookieValue(
          await completeLogin(app),
          "oauth2_session",
        )!;
        const browser = new StrictCookieBrowser();
        const pending = await startSignIn(app, browser, false);
        browser.set(
          "oauth2_login_state",
          `${browser.cookie("oauth2_login_state")}.s${btoa(planted).replaceAll("=", "")}`,
        );

        expect((await finishSignIn(app, browser, pending)).status).toBe(302);
        assert(await probe(app, planted));
      });

      it("never writes the session id into the login-state cookie with EncryptedCookieSessionStore", async () => {
        const app = makeApp(
          strictBff({
            sessionStore: new EncryptedCookieSessionStore({
              secret: "0123456789abcdef0123456789abcdef",
            }),
          }),
        );
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        await startSignIn(app, browser, false);

        await finishSignIn(app, browser, first);

        expect(browser.cookie("oauth2_session")).toBeDefined();
        expect(browser.cookie("oauth2_login_state")).toMatch(/^[0-9a-f]{64}$/);
      });

      it("never writes the session id into the login-state cookie when the session cookie ends with the browser session", async () => {
        const app = makeApp(
          strictBff({
            sessionStore: new LiveSessionStore(),
            cookie: { secure: false, maxAge: "session" },
          }),
        );
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        await startSignIn(app, browser, false);

        await finishSignIn(app, browser, first);

        expect(browser.cookie("oauth2_session")).toBeDefined();
        expect(browser.cookie("oauth2_login_state")).toMatch(/^[0-9a-f]{64}$/);
      });

      it("never writes the session id into the login-state cookie when the session cookie is SameSite=Lax", async () => {
        const store = new LiveSessionStore();
        const app = makeApp(
          strictBff({
            sessionStore: store,
            cookie: { secure: false, sameSite: "Lax" },
          }),
        );
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        await startSignIn(app, browser, false);

        await finishSignIn(app, browser, first);

        const loginState = browser.cookie("oauth2_login_state")!;
        expect(loginState).toMatch(/^[0-9a-f]{64}$/);
      });

      it("never writes the session id into the login-state cookie in shared mode", async () => {
        const app = makeApp(strictBff({ sessionMode: "shared" }));
        const browser = new StrictCookieBrowser();
        const first = await startSignIn(app, browser, false);
        await startSignIn(app, browser, false);

        await finishSignIn(app, browser, first);

        expect(browser.cookie("oauth2_login_state")).toMatch(/^[0-9a-f]{64}$/);
      });
    });

    function recordingStorage(): {
      records: AuthRequestRecord[];
      storage: AuthRequestStorage;
    } {
      const byState = new Map<string, AuthRequestRecord>();
      const records: AuthRequestRecord[] = [];
      return {
        records,
        storage: {
          set: (state, value) => {
            byState.set(state, value);
            records.push(value);
          },
          get: (state) => byState.get(state) ?? null,
          take: (state) => {
            const record = byState.get(state) ?? null;
            byState.delete(state);
            return record;
          },
          delete: (state) => {
            byState.delete(state);
          },
          clear: () => {
            byState.clear();
          },
        },
      };
    }

    it("records only a live session of a stateful store in own mode", async () => {
      const { records, storage } = recordingStorage();
      const store = new LiveSessionStore();
      const app = makeApp(
        makeBff({
          sessionStore: store,
          authRequestStorage: { forRequest: () => storage },
        }),
      );
      const live = cookieValue(await completeLogin(app), "oauth2_session")!;
      const login = (cookie: string) =>
        app.request("/auth/login", {
          headers: { cookie: `oauth2_session=${cookie}` },
        });

      await (await login(live)).body?.cancel();
      await (await login("not-a-session")).body?.cancel();
      await (await login("x".repeat(600))).body?.cancel();

      expect(records.slice(1).map((r) => r.replacesSession)).toStrictEqual([
        new Secret(live),
        undefined,
        undefined,
      ]);
    });

    it("records no session for a stateless store or in shared mode", async () => {
      for (const options of [
        {
          sessionStore: new EncryptedCookieSessionStore({
            secret: crypto.getRandomValues(new Uint8Array(32)),
          }),
        },
        {
          sessionStore: new MemorySessionStore(),
          sessionMode: "shared" as const,
        },
      ]) {
        const { records, storage } = recordingStorage();
        const bff = makeBff({
          ...options,
          authRequestStorage: { forRequest: () => storage },
        });
        const app = makeApp(bff);
        const cookie = await createTestSession(bff, {
          user: { sub: testUser.id },
        });
        await (
          await app.request("/auth/login", { headers: { cookie } })
        ).body?.cancel();
        expect(records.at(-1)?.replacesSession).toBe(undefined);
      }
    });

    it("leaves no session behind once the replacing session signs out", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      const current = cookieValue(
        await signInAgain(app, earlier, "/auth/login?return_to=/switched"),
        "oauth2_session",
      )!;

      const out = await app.request("/auth/logout", {
        headers: { cookie: `oauth2_session=${current}` },
      });
      expect(out.status).toBe(302);

      expect(store.live.size).toStrictEqual(0);
      expect(await probe(app, earlier)).toBeFalsy();
      expect(await probe(app, current)).toBeFalsy();
    });

    it("does not revoke the replaced session's refresh token, which can share the new session's sign-in at the authorization server", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      const refreshToken = (await store.read(earlier))!.refreshToken!;

      await (await signInAgain(app, earlier)).body?.cancel();

      assert(await fixture.tokenService.getRefreshToken(refreshToken.expose()));
    });

    it("keeps the session when the authorization server returns an error instead of a code", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      const { state, cookies } = await beginLogin(app);

      const res = await app.request(
        `/auth/callback?error=invalid_request&state=${state}`,
        withCookies(
          { headers: { cookie: `oauth2_session=${earlier}` } },
          cookies,
        ),
      );
      expect(res.status).toBe(400);
      await res.body?.cancel();

      assert(await probe(app, earlier));
      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("keeps the session when the code exchange fails", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      const { state, cookies } = await beginLogin(app);

      const res = await app.request(
        `/auth/callback?code=nope&state=${state}`,
        withCookies(
          { headers: { cookie: `oauth2_session=${earlier}` } },
          cookies,
        ),
      );
      expect(res.status).toBe(400);
      await res.body?.cancel();

      assert(await probe(app, earlier));
      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("keeps the session when the callback's state was not started in this browser", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      const { callbackPath } = await beginLogin(app);

      const res = await app.request(callbackPath, {
        headers: { cookie: `oauth2_session=${earlier}` },
      });
      expect(res.status).toBe(400);
      await res.body?.cancel();

      assert(await probe(app, earlier));
      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("keeps the session when resolveUser fails", async () => {
      const store = new LiveSessionStore();
      let directoryDown = false;
      const app = makeApp(
        makeBff({
          sessionStore: store,
          resolveUser: (_tokens, user) => {
            if (directoryDown) throw new Error("directory unavailable");
            return user;
          },
        }),
      );
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      directoryDown = true;

      const res = await signInAgain(app, earlier);
      expect(res.status).toBe(400);
      await res.body?.cancel();

      assert(await probe(app, earlier));
      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("keeps only the earlier session when destroying it fails, never two", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      store.failDestroy = true;

      const res = await signInAgain(app, earlier);
      expect(res.status).toBe(400);
      await res.body?.cancel();

      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("keeps the session held at /auth/login when resolveUser fails on a cookie-less callback", async () => {
      const store = new LiveSessionStore();
      let directoryDown = false;
      const app = makeApp(
        makeBff({
          sessionStore: store,
          resolveUser: (_tokens, user) => {
            if (directoryDown) throw new Error("directory unavailable");
            return user;
          },
        }),
      );
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      directoryDown = true;

      const res = await signInAgainWithoutCallbackCookie(app, earlier);
      expect(res.status).toBe(400);
      await res.body?.cancel();

      assert(await probe(app, earlier));
      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("keeps the session held at /auth/login when max_age refuses a cookie-less callback", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      const staleIdToken = signTestIdToken({
        iss: ISSUER,
        sub: testUser.id,
        aud: testClient.id,
        iat: Math.floor(Date.now() / 1000),
        exp: Math.floor(Date.now() / 1000) + 3600,
        auth_time: Math.floor(Date.now() / 1000) - 3600,
      });
      const serverFetch = localAuthServerFetch(fixture.authServer);
      const refusing = makeApp(
        makeBff({
          sessionStore: store,
          extraParams: { max_age: "300" },
          client: new DirectClient({
            clientId: testClient.id,
            clientSecret: CLIENT_SECRET,
            redirectUri: REDIRECT_URI,
            endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
            idTokenKeys: { keys: [publishedTestKey] },
            expectedIssuer: ISSUER,
            fetch: async (input, init) => {
              const res = await serverFetch(input, init);
              const url = input instanceof Request ? input.url : String(input);
              if (url !== TOKEN_URL || !res.ok) return res;
              return Response.json({
                ...(await res.json()),
                id_token: staleIdToken,
              });
            },
          }),
        }),
      );
      const loginRes = await refusing.request("/auth/login", {
        headers: { cookie: `oauth2_session=${earlier}` },
      });
      const authorized = await fixture.authServer.handleAuthorizeRequest(
        new Request(loginRes.headers.get("Location")!),
        () =>
          Promise.resolve({
            user: testUser,
            authenticationContext: { auth_time: Math.floor(Date.now() / 1000) },
            reauthenticated: true,
          }),
      );
      const callback = authorized.headers.get("Location")!;
      expect(new URL(callback).searchParams.has("code")).toBe(true);

      const res = await refusing.request(
        callback.slice(ISSUER.length),
        withCookies(undefined, jar(loginRes)),
      );
      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toBe("login_required");
      expect(body.error_description).toContain("older than the max_age");

      assert(await probe(app, earlier));
      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("never leaves two sessions when destroying the one held at /auth/login fails", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      store.failDestroy = true;

      const res = await signInAgainWithoutCallbackCookie(app, earlier);
      expect(res.status).toBe(400);
      await res.body?.cancel();

      expect([...store.live]).toStrictEqual([earlier]);
    });

    it("does not read or record a session cookie longer than a session id", async () => {
      const { records, storage } = recordingStorage();
      const store = new LiveSessionStore();
      const app = makeApp(
        makeBff({
          sessionStore: store,
          authRequestStorage: { forRequest: () => storage },
        }),
      );
      using read = vi.spyOn(store, "read");

      await (
        await app.request("/auth/login", {
          headers: { cookie: `oauth2_session=${"x".repeat(600)}` },
        })
      ).body?.cancel();

      expect(read).not.toHaveBeenCalled();
      expect(records.at(-1)?.replacesSession).toBe(undefined);
    });

    it("records the session it could not read when the store fails at /auth/login", async () => {
      const { records, storage } = recordingStorage();
      const store = new LiveSessionStore();
      const app = makeApp(
        makeBff({
          sessionStore: store,
          authRequestStorage: { forRequest: () => storage },
        }),
      );
      using _ = vi
        .spyOn(store, "read")
        .mockRejectedValue(new Error("store unavailable"));

      const res = await app.request("/auth/login", {
        headers: { cookie: "oauth2_session=session-id" },
      });
      expect(res.status).toBe(302);
      await res.body?.cancel();

      expect(records.at(-1)?.replacesSession?.expose()).toBe("session-id");
    });

    it("leaves the browser signed out when creating the replacement fails", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;
      store.failCreate = true;

      const res = await signInAgain(app, earlier);
      expect(res.status).toBe(400);
      await res.body?.cancel();

      expect(await probe(app, earlier)).toBeFalsy();
      expect(store.live.size).toStrictEqual(0);
    });

    it("signs in when the cookie the browser brings names no session", async () => {
      const store = new LiveSessionStore();
      const app = makeApp(makeBff({ sessionStore: store }));

      const res = await signInAgain(app, "not-a-session");
      expect(res.status).toBe(302);
      const current = cookieValue(res, "oauth2_session")!;

      assert(await probe(app, current));
      expect([...store.live]).toStrictEqual([current]);
    });

    it("signs in over a stateless session, replacing the cookie that carried it", async () => {
      const store = new EncryptedCookieSessionStore({
        secret: crypto.getRandomValues(new Uint8Array(32)),
      });
      const app = makeApp(makeBff({ sessionStore: store }));
      const earlier = cookieValue(await completeLogin(app), "oauth2_session")!;

      const res = await signInAgain(app, earlier);
      expect(res.status).toBe(302);
      const current = cookieValue(res, "oauth2_session")!;

      expect(current).not.toBe(earlier);
      assert(await probe(app, current));
    });
  });

  describe("session-sharing mode", () => {
    it("attaches tokens to the app's existing session instead of minting its own", async () => {
      const sharedStore = new MemorySessionStore();
      const now = Date.now();
      const loginSessionId = await sharedStore.create({
        tokens: { accessToken: new Secret(""), tokenType: "Bearer" },
        createdAt: now,
        updatedAt: now,
      });

      const bff = makeBff({
        sessionStore: sharedStore,
        sessionMode: "shared",
        cookie: { name: "session_id", secure: false },
      });
      const app = makeApp(bff);

      const cbRes = await completeLogin(app, "/auth/login?return_to=/welcome", {
        headers: { cookie: `session_id=${loginSessionId}` },
      });
      expect(cbRes.status).toBe(302);

      expect(
        cookieValue(cbRes, "session_id"),
        "the app's cookie is unchanged, so re-stamping it would only replace the app's attributes",
      ).toBe(undefined);
      const stored = await sharedStore.read(loginSessionId);
      expect(
        (stored?.tokens.accessToken?.expose().length ?? 0) > 0,
      ).toStrictEqual(true);
    });

    it("keeps a remember-me cookie's attributes by never re-setting an unchanged value", async () => {
      const sharedStore = new MemorySessionStore();
      const now = Date.now();
      const loginSessionId = await sharedStore.create({
        tokens: { accessToken: new Secret(""), tokenType: "Bearer" },
        createdAt: now,
        updatedAt: now,
      });
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;
      const bff = makeBff({
        sessionStore: sharedStore,
        sessionMode: "shared",
        cookie: { name: "session_id", secure: false },
        refreshSkewSeconds: 60,
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = makeApp(bff);
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      await completeLogin(app, "/auth/login?return_to=/welcome", {
        headers: { cookie: `session_id=${loginSessionId}` },
      });
      const refreshed = await app.request("/api/me", {
        headers: { cookie: `session_id=${loginSessionId}`, "x-csrf": "1" },
      });
      expect(refreshed.status).toBe(200);
      expect(
        refreshed.headers.get("set-cookie"),
        "a token refresh that keeps the cookie value must not re-stamp the cookie either",
      ).toBe(null);
      const stored = await sharedStore.read(loginSessionId);
      expect(
        (stored?.tokens.accessToken?.expose().length ?? 0) > 0,
      ).toStrictEqual(true);
    });

    it("falls back to creating a session when no cookie is present at callback", async () => {
      const sharedStore = new MemorySessionStore();
      const bff = makeBff({
        sessionStore: sharedStore,
        sessionMode: "shared",
        sessionMaxAgeMs: 60 * 1000,
        cookie: { name: "session_id", secure: false },
      });
      const app = makeApp(bff);

      const cbRes = await completeLogin(app);
      expect(cbRes.status).toBe(302);
      expect(typeof cookieValue(cbRes, "session_id")).toStrictEqual("string");
    });
  });

  describe("session probe", () => {
    it("returns isAuthenticated=false when there's no cookie", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await app.request("/auth/session");
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body).toStrictEqual({ isAuthenticated: false, user: null });
    });

    it("returns isAuthenticated=true and the user claims after login", async () => {
      const bff = makeBff({
        resolveUser: () => ({ id: "user-1", plan: "enterprise" }),
      });
      const app = makeApp(bff);

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;

      const res = await app.request("/auth/session", {
        headers: { cookie: `oauth2_session=${sess}` },
      });
      const body = await res.json();
      expect(body.isAuthenticated).toBe(true);
      expect(body.user).toStrictEqual({ id: "user-1", plan: "enterprise" });
    });
  });

  describe("readSession", () => {
    function makeRenderingApp(bff: HonoBff): Hono {
      const app = makeApp(bff);
      app.get("/page", async (c) => c.json(await bff.readSession(c)));
      return app;
    }

    it("reports nobody signed in when the request carries no session cookie", async () => {
      const app = makeRenderingApp(makeBff());

      const res = await app.request("/page");

      expect(await res.json()).toStrictEqual({
        isAuthenticated: false,
        user: null,
        sessionExpiresIn: null,
        logoutUrl: null,
      });
      expect(res.headers.get("set-cookie")).toBe(null);
    });

    it("reports the signed-in user, when the token expires and how to sign out, and no token", async () => {
      const bff = makeBff({
        resolveUser: () => ({ sub: testUser.id, plan: "enterprise" }),
      });
      const app = makeRenderingApp(bff);
      const cookie = await loginCookie(app);

      const res = await app.request("/page", { headers: { cookie } });

      const session = await res.json();
      expect(Object.keys(session).sort()).toStrictEqual([
        "isAuthenticated",
        "logoutUrl",
        "sessionExpiresIn",
        "user",
      ]);
      expect(session.isAuthenticated).toBe(true);
      expect(session.user).toStrictEqual({
        sub: testUser.id,
        plan: "enterprise",
      });
      expect(session.logoutUrl).toBe("/auth/logout");
      assert(
        session.sessionExpiresIn > 0,
        `sessionExpiresIn was ${session.sessionExpiresIn}`,
      );
    });

    it("answers what the session probe answers for the same session", async () => {
      const bff = makeBff();
      const app = makeRenderingApp(bff);
      const cookie = await loginCookie(app);

      const probed = await (
        await app.request("/auth/session", {
          headers: { cookie },
        })
      ).json();
      const read = await (
        await app.request("/page", { headers: { cookie } })
      ).json();

      expect(read).toStrictEqual(probed);
    });

    it("needs no CSRF header, because it never answers a browser directly", async () => {
      const bff = makeCsrfBff();
      const app = makeRenderingApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
      });

      const probe = await app.request("/auth/session", { headers: { cookie } });
      await probe.body?.cancel();
      expect(probe.status).toBe(403);
      const res = await app.request("/page", { headers: { cookie } });
      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("reports nobody signed in for a cookie the store no longer holds", async () => {
      const app = makeRenderingApp(makeBff());

      const res = await app.request("/page", {
        headers: { cookie: "oauth2_session=forgotten" },
      });

      expect((await res.json()).isAuthenticated).toBe(false);
    });

    it("destroys a session older than sessionMaxAgeMs and clears its cookie", async () => {
      const store = new MemorySessionStore();
      const bff = makeBff({ sessionStore: store, sessionMaxAgeMs: 60 * 1000 });
      const app = makeRenderingApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - 61_000,
      });

      const res = await app.request("/page", { headers: { cookie } });

      expect((await res.json()).isAuthenticated).toBe(false);
      expect(res.headers.getSetCookie().join("\n")).toContain("Max-Age=0");
      expect(await store.read(cookie.split("=")[1])).toBe(null);
    });

    it("keeps a session younger than sessionMaxAgeMs without touching its cookie", async () => {
      const bff = makeBff({ sessionMaxAgeMs: 60 * 1000 });
      const app = makeRenderingApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - 59_000,
      });

      const res = await app.request("/page", { headers: { cookie } });

      expect((await res.json()).isAuthenticated).toBe(true);
      expect(res.headers.get("set-cookie")).toBe(null);
    });

    it("leaves the session's age to the app in sessionMode: shared", async () => {
      const bff = makeBff({
        sessionMode: "shared",
        sessionMaxAgeMs: 60 * 1000,
        cookie: { name: "session_id", secure: false },
      });
      const app = makeRenderingApp(bff);
      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
        createdAt: Date.now() - 3_600_000,
      });

      const res = await app.request("/page", { headers: { cookie } });

      expect((await res.json()).isAuthenticated).toBe(true);
    });

    it("sets no caching policy, leaving the page's own to the app", async () => {
      const bff = makeBff();
      const app = makeRenderingApp(bff);
      const cookie = await loginCookie(app);

      const res = await app.request("/page", { headers: { cookie } });
      await res.body?.cancel();

      expect(res.headers.get("cache-control")).toBe(null);
    });
  });

  describe("logout handler", () => {
    it("destroys the session, clears the cookie, and redirects", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
      });

      const res = await app.request("/auth/logout", {
        method: "POST",
        headers: { cookie },
      });
      expect(res.status).toBe(303);
      expect(res.headers.get("Location")).toBe("/home");
      const cleared = res.headers.get("set-cookie") ?? "";
      expect(cleared.includes("oauth2_session=")).toStrictEqual(true);
      expect(await readTestSession(bff, cookie)).toBe(null);

      const probe = await app.request("/auth/session", { headers: { cookie } });
      expect(await probe.json()).toStrictEqual({
        isAuthenticated: false,
        user: null,
      });
    });

    it("is reachable via GET (the React client navigates here) and clears the session", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const cookie = await createTestSession(bff, {
        user: { sub: testUser.id },
      });

      const res = await app.request("/auth/logout", { headers: { cookie } });
      expect(res.status).toBe(302);
      expect(
        (res.headers.get("set-cookie") ?? "").includes("oauth2_session="),
      ).toStrictEqual(true);
      expect(await readTestSession(bff, cookie)).toBe(null);

      const probe = await app.request("/auth/session", { headers: { cookie } });
      expect(await probe.json()).toStrictEqual({
        isAuthenticated: false,
        user: null,
      });
    });

    it("redirects to defaultReturnTo for a return_to past maxReturnToLength", async () => {
      const app = makeApp(makeBff({ maxReturnToLength: 10 }));
      const res = await app.request("/auth/logout?return_to=/dashboard/x");
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe("/home");
    });

    it("ignores an external return_to (open-redirect guard)", async () => {
      const bff = makeBff();
      const app = makeApp(bff);
      for (const evil of [
        "https://evil.example/x",
        "//evil.example",
        "/\\evil.example",
      ]) {
        const res = await app.request(
          `/auth/logout?return_to=${encodeURIComponent(evil)}`,
        );
        expect(res.status).toBe(302);
        expect(res.headers.get("Location")).toBe("/home");
      }
    });
  });

  describe("routes mounting", () => {
    it("registers under the default /auth base", async () => {
      const app = makeApp(makeBff());
      expect((await app.request("/auth/session")).status).toBe(200);
      expect((await app.request("/session")).status).toBe(404);
    });

    it("registers under a configured basePath", async () => {
      const bff = makeBff({
        paths: {
          basePath: "/session",
          login: "/session/login",
          callback: "/session/callback",
          logout: "/session/logout",
          session: "/session/whoami",
          backchannel: "/session/backchannel",
        },
      });
      const app = new Hono();
      app.route("/session", bff.routes());

      expect((await app.request("/session/whoami")).status).toBe(200);
      expect((await app.request("/session/session/whoami")).status).toBe(404);
    });

    it("mounts the configured paths verbatim when basePath is empty", async () => {
      const bff = makeBff({ paths: { basePath: "" } });
      const app = new Hono();
      app.route("", bff.routes());

      expect((await app.request("/auth/session")).status).toBe(200);
      expect((await app.request("/session")).status).toBe(404);
    });

    it("ignores a trailing slash on basePath instead of double-prefixing", async () => {
      const app = makeApp(makeBff({ paths: { basePath: "/auth/" } }));
      expect((await app.request("/auth/session")).status).toBe(200);
      expect((await app.request("/auth/auth/session")).status).toBe(404);
    });
  });

  describe("path validation", () => {
    it("rejects a path that falls outside a non-empty basePath", () => {
      const error = thrown(
        () =>
          makeBff({
            paths: {
              basePath: "/session",
              login: "/session/login",
              callback: "/session/callback",
              logout: "/session/logout",
              session: "/whoami",
              backchannel: "/session/backchannel",
            },
          }),
        Error,
        'session ("/whoami")',
      );
      expect(error.message).toContain('basePath "/session"');
    });

    it("rejects a path equal to basePath", () => {
      thrown(
        () => makeBff({ paths: { basePath: "/auth", session: "/auth" } }),
        Error,
        'session ("/auth")',
      );
    });

    it("ignores the backchannel path while back-channel logout is off", async () => {
      const app = makeApp(
        makeBff({ paths: { basePath: "/auth", backchannel: "/elsewhere" } }),
      );
      expect((await app.request("/auth/session")).status).toBe(200);
      expect((await app.request("/elsewhere")).status).toBe(404);
    });

    it("checks the backchannel path once back-channel logout is on", () => {
      thrown(
        () =>
          makeBff({
            backchannelLogout: {
              verifyLogoutToken: () => Promise.resolve({ sub: "u1" }),
            },
            paths: { basePath: "/auth", backchannel: "/elsewhere" },
          }),
        Error,
        'backchannel ("/elsewhere")',
      );
    });
  });

  describe("attachToken middleware", () => {
    it("attaches Authorization: Bearer to in-process API calls", async () => {
      const bff = makeBff();
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));

      const cookie = await protectedSession(bff);

      const res = await app.request("/api/me", { headers: { cookie } });
      expect(res.status).toBe(200);
      const user = await res.json();
      expect(user.id).toBe(testUser.id);
    });

    it("attaches Authorization even when raw request headers are immutable", async () => {
      const bff = makeBff();
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));

      const cookie = await protectedSession(bff);

      const req = new Request("http://localhost/api/me", {
        headers: { cookie },
      });
      req.headers.set = () => {
        throw new TypeError("Cannot change headers: headers are immutable");
      };

      const res = await app.fetch(req);
      expect(res.status).toBe(200);
      const user = await res.json();
      expect(user.id).toBe(testUser.id);
    });

    it("attaches Authorization behind a Node adapter that leaves the native Request global, keeping the method and body", async () => {
      const bff = makeBff();
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const app = new Hono();
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.all("/api/echo", async (c) =>
        c.json({
          user: resourceServer.getContext(c).user?.id,
          method: c.req.method,
          url: c.req.url,
          body: await c.req.text(),
        }),
      );
      const cookie = await protectedSession(bff);
      await using server = await serve(app.fetch);

      for (const [method, body] of [
        ["POST", JSON.stringify({ name: "kept" })],
        ["PATCH", "a".repeat(200_000)],
        ["GET", undefined],
      ] as const) {
        const res = await fetch(`${server.origin}/api/echo?q=1`, {
          method,
          headers: { cookie, "content-type": "application/json" },
          body,
        });
        expect(res.status, method).toBe(200);
        expect(await res.json()).toStrictEqual({
          user: testUser.id,
          method,
          url: `${server.origin}/api/echo?q=1`,
          body: body ?? "",
        });
      }
    });

    it("keeps the inbound abort signal on the request it attaches Authorization to", async () => {
      const bff = makeBff();
      const client = new AbortController();
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      app.get("/api/me", (c) => {
        client.abort();
        return c.json({
          authorized: c.req.header("Authorization")?.startsWith("Bearer "),
          aborted: c.req.raw.signal.aborted,
        });
      });
      const cookie = await protectedSession(bff);

      const res = await app.request("/api/me", {
        headers: { cookie },
        signal: client.signal,
      });
      expect(await res.json()).toStrictEqual({
        authorized: true,
        aborted: true,
      });
    });

    it("refreshes the access token when it's near expiry and updates the session", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;

      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        refreshSkewSeconds: 60,
      });

      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;

      const res = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}`, "x-csrf": "1" },
      });
      expect(res.status).toBe(200);

      expect(
        res.headers.get("set-cookie"),
        "a stateful store keeps the cookie value, so nothing needs re-setting",
      ).toBe(null);
      const refreshed = await bff.sessionStore.read(sess);
      expect(
        (refreshed?.tokens.accessToken?.expose().length ?? 0) > 0,
      ).toStrictEqual(true);
    });

    it("re-sets the cookie when a stateless store rotates its value on refresh", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;

      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        refreshSkewSeconds: 60,
        sessionStore: new EncryptedCookieSessionStore({
          secret: "0123456789abcdef0123456789abcdef",
        }),
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;

      const res = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}`, "x-csrf": "1" },
      });
      expect(res.status).toBe(200);
      const rotated = cookieValue(res, "oauth2_session");
      expect(typeof rotated).toStrictEqual("string");
      expect(rotated !== sess).toStrictEqual(true);
    });

    it("keeps the session's ID token when a refresh response carries none", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;

      const store = new MemorySessionStore();
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
        sessionStore: store,
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;
      const seeded = (await store.read(sess))!;
      await store.update(sess, {
        ...seeded,
        tokens: { ...seeded.tokens, idToken: new Secret("earlier-id-token") },
      });

      const apiRes = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}` },
      });
      expect(apiRes.status).toBe(200);
      await apiRes.body?.cancel();

      const afterRefresh = (await store.read(sess))!;
      expect(afterRefresh.tokens.accessToken).not.toBe(
        seeded.tokens.accessToken,
      );
      expect(afterRefresh.tokens.idToken?.expose()).toBe("earlier-id-token");
    });

    it("refreshes at the origin resolveOrigin gives, so the issuer at that origin may sign the ID token", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;
      const store = new MemorySessionStore();
      const options = {
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
        sessionStore: store,
      };
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const signingIn = new Hono();
      signingIn.route("/auth", new HonoBff(options).routes());
      const sess = cookieValue(
        await completeLogin(signingIn),
        "oauth2_session",
      )!;

      const preview = new HonoBff({
        ...options,
        resolveOrigin: () => "https://preview.example",
      });
      const app = new Hono();
      app.use("/api/*", preview.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));
      using exchange = vi.spyOn(fixture.oauthClient, "exchangeRefreshToken");

      const apiRes = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}` },
      });
      expect(apiRes.status).toBe(200);
      await apiRes.body?.cancel();
      expect(exchange).toHaveBeenCalledWith(expect.any(Secret), {
        origin: "https://preview.example",
      });
    });

    it("replaces the session's ID token with the one a refresh response carries", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;

      const store = new MemorySessionStore();
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
        sessionStore: store,
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;
      const seeded = (await store.read(sess))!;
      await store.update(sess, {
        ...seeded,
        tokens: { ...seeded.tokens, idToken: new Secret("earlier-id-token") },
      });

      const exchangeRefreshToken =
        fixture.oauthClient.exchangeRefreshToken.bind(fixture.oauthClient);
      using _ = vi
        .spyOn(fixture.oauthClient, "exchangeRefreshToken")
        .mockImplementation(async (refreshToken) => {
          const result = await exchangeRefreshToken(refreshToken);
          return {
            ...result,
            tokens: { ...result.tokens, idToken: new Secret("fresh-id-token") },
          };
        });
      const apiRes = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}` },
      });
      expect(apiRes.status).toBe(200);
      await apiRes.body?.cancel();

      const afterRefresh = (await store.read(sess))!;
      expect(afterRefresh.tokens.accessToken).not.toBe(
        seeded.tokens.accessToken,
      );
      expect(afterRefresh.tokens.idToken?.expose()).toBe("fresh-id-token");
    });

    it("keeps the session's sid across a refresh so back-channel logout still matches", async () => {
      const { tokenService } = fixture;
      fixture.lifetimes.accessTokenLifetime = 1;

      const store = new MemorySessionStore();
      const bff = new HonoBff({
        ...memoryStores(),
        client: fixture.oauthClient,
        cookie: { secure: false },
        defaultReturnTo: "/",
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
        sessionStore: store,
        backchannelLogout: { verifyLogoutToken: () => ({ sid: "S1" }) },
      });

      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const cbRes = await completeLogin(app);
      const sess = cookieValue(cbRes, "oauth2_session")!;

      const seeded = (await store.read(sess))!;
      await store.update(sess, { ...seeded, sid: "S1" });

      const apiRes = await app.request("/api/me", {
        headers: { cookie: `oauth2_session=${sess}` },
      });
      expect(apiRes.status).toBe(200);
      await apiRes.body?.cancel();

      const afterRefresh = (await store.read(sess))!;
      expect(afterRefresh.tokens.accessToken).not.toBe(
        seeded.tokens.accessToken,
      );

      const logoutRes = await app.request("/auth/backchannel", {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ logout_token: "tok" }),
      });
      expect(logoutRes.status).toBe(200);
      await logoutRes.body?.cancel();

      expect(await store.read(sess)).toBe(null);
    });
  });

  describe("protect convenience", () => {
    it("composes attachToken + resourceServer.protect against a HonoResourceServer", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({ resourceServer });

      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));

      const cookie = await protectedSession(bff);

      const res = await app.request("/api/me", { headers: { cookie } });
      expect(res.status).toBe(200);
      const user = await res.json();
      expect(user.id).toBe(testUser.id);
    });

    it("composes against a HonoAuthorizationServer (own-issuer topology)", async () => {
      const { services } = await fixture.authServer.authorizationContext(
        new Request(ISSUER),
      );
      const honoAuthServer = new HonoAuthorizationServer({
        resolve: () => ({
          services,
          issuer: ISSUER,
          tokenEndpoint: TOKEN_URL,
          authorizationEndpoint: AUTHORIZE_URL,
          revocationEndpoint: REVOKE_URL,
        }),
        grants: { ...fixture.authServer.grants } as never,
      });
      const bff = makeBff({ resourceServer: honoAuthServer });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.protect());
      app.get("/api/whoami", (c) => c.text("ok"));

      const cookie = await protectedSession(bff);

      const res = await app.request("/api/whoami", { headers: { cookie } });
      expect(res.status).toBe(200);
      expect(await res.text()).toBe("ok");
    });

    it("authenticates the session against a resolve-configured resource server using the real host", async () => {
      const otherUserService = new MemoryUserService();
      const otherClientService = new MemoryClientService({
        userService: otherUserService,
      });
      const emptyTokenService = new MemoryTokenStore({
        clientService: otherClientService,
        userService: otherUserService,
      });
      const resourceServer = new HonoResourceServer({
        resolve: (request) => ({
          services: {
            tokenService:
              new URL(request.url).hostname === "tenant-ok.local"
                ? fixture.tokenService
                : emptyTokenService,
          },
        }),
      });
      const bff = makeBff({ resourceServer });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));

      const cookie = await protectedSession(bff);

      const ok = await app.request("http://tenant-ok.local/api/me", {
        headers: { cookie },
      });
      expect(ok.status).toBe(200);
      expect((await ok.json()).id).toBe(testUser.id);

      const bad = await app.request("http://tenant-bad.local/api/me", {
        headers: { cookie },
      });
      expect(bad.status).toBe(401);
      await bad.body?.cancel();
    });

    it("works after an upstream middleware has already consumed the request body", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({ resourceServer });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", async (c, next) => {
        if (c.req.method !== "GET" && c.req.method !== "HEAD") {
          await c.req.json().catch(() => undefined);
        }
        await next();
      });
      app.use("/api/*", bff.protect());
      app.post("/api/echo", async (c) => {
        const body = await c.req.json().catch(() => null);
        return c.json({
          sub: (resourceServer.getContext(c).user as { id: string }).id,
          received: body,
        });
      });

      const cookie = await protectedSession(bff);

      const res = await app.request("/api/echo", {
        method: "POST",
        headers: { cookie, "content-type": "application/json" },
        body: JSON.stringify({ hello: "world" }),
      });
      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.sub).toStrictEqual(testUser.id);
      expect(body.received).toStrictEqual({ hello: "world" });
    });

    it("returns 401 when no session cookie is attached", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({ resourceServer });
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.text("forbidden zone"));

      const res = await app.request("/api/me");
      expect(res.status).toBe(401);
    });

    it("accepts a direct Authorization: Bearer token (machine-to-machine) with no session cookie", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({ resourceServer });
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json(resourceServer.getContext(c).user));

      const cookie = await protectedSession(bff);
      const accessToken = (await readTestSession(
        bff,
        cookie,
      ))!.tokens.accessToken.expose();

      const res = await app.request("/api/me", {
        headers: { authorization: `Bearer ${accessToken}` },
      });
      expect(res.status).toBe(200);
      expect((await res.json()).id).toBe(testUser.id);
    });

    it("rejects an invalid inbound bearer token with 401", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({ resourceServer });
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.text("forbidden zone"));

      const res = await app.request("/api/me", {
        headers: { authorization: "Bearer not-a-real-token" },
      });
      expect(res.status).toBe(401);
    });

    describe("an absolute-form target sent with no Host header", () => {
      async function listen() {
        const resolved: string[] = [];
        const resourceServer = new HonoResourceServer({
          resolve: (request) => {
            resolved.push(request.url);
            return { services: { tokenService: fixture.tokenService } };
          },
        });
        const bff = makeBff({ resourceServer });
        const app = new Hono();
        app.use("/api/*", bff.protect());
        app.get("/api/me", (c) => c.text(new URL(c.req.url).host));
        const cookie = await protectedSession(bff);
        const accessToken = (await readTestSession(
          bff,
          cookie,
        ))!.tokens.accessToken.expose();
        const listening = await serve(app.fetch);
        return { listening, resolved, cookie, accessToken };
      }

      it("refuses the bearer path before resolving services", async () => {
        const { listening, resolved, accessToken } = await listen();
        await using _ = listening;

        const refused = await requestTargetHttp10(
          listening.origin,
          "http://evil.example/api/me",
          { headers: { authorization: `Bearer ${accessToken}` } },
        );

        expect(refused.status, refused.body).toBe(400);
        expect(JSON.parse(refused.body).error).toBe("invalid_request");
        expect(resolved).toStrictEqual([]);
      });

      it("refuses the session path before resolving services", async () => {
        const { listening, resolved, cookie } = await listen();
        await using _ = listening;

        const refused = await requestTargetHttp10(
          listening.origin,
          "http://evil.example/api/me",
          { headers: { cookie } },
        );

        expect(refused.status, refused.body).toBe(400);
        expect(JSON.parse(refused.body).error).toBe("invalid_request");
        expect(resolved).toStrictEqual([]);
      });

      it("serves an origin-form target with no Host header", async () => {
        const { listening, resolved, accessToken } = await listen();
        await using _ = listening;

        const served = await requestTargetHttp10(listening.origin, "/api/me", {
          headers: { authorization: `Bearer ${accessToken}` },
        });

        expect(served.status, served.body).toBe(200);
        expect(resolved).toHaveLength(1);
      });
    });

    it("rejects with a clear error when constructed without resourceServer", () => {
      const bff = makeBff();
      let thrown: unknown;
      try {
        bff.protect();
      } catch (err) {
        thrown = err;
      }
      expect(thrown instanceof Error).toStrictEqual(true);
      expect(
        (thrown as Error).message.includes("resourceServer"),
      ).toStrictEqual(true);
    });

    it("requireScope rejects with a clear error when constructed without resourceServer", () => {
      const bff = makeBff();
      let thrown: unknown;
      try {
        bff.requireScope("read");
      } catch (err) {
        thrown = err;
      }
      expect(thrown instanceof Error).toStrictEqual(true);
      expect(
        (thrown as Error).message.includes("resourceServer"),
      ).toStrictEqual(true);
    });

    it("requireScope delegates to the configured resource server's guard", () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({ resourceServer });
      expect(typeof bff.requireScope("read")).toBe("function");
    });
  });

  describe("login-state binding", () => {
    it("binds the state to the browser with an HttpOnly, SameSite=Lax cookie carrying a Max-Age", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await app.request("/auth/login");
      await res.body?.cancel();

      const cookie = res.headers
        .getSetCookie()
        .find((c) => c.startsWith(`${bff.loginStateCookieName}=`))!;
      expect(typeof cookie).toStrictEqual("string");
      expect(cookie).toContain("HttpOnly");
      expect(cookie).toContain("SameSite=Lax");
      expect(cookie).toContain("Max-Age=600");
      expect(cookie).toContain("Path=/");
    });

    it("names the login-state cookie __Host- and marks it Secure by default", () => {
      const bff = new HonoBff({
        client: fixture.oauthClient,
        ...memoryStores(),
      });
      expect(bff.loginStateCookieName).toBe("__Host-oauth2_login_state");
    });

    it("honors loginStateTtlMs as the login-state cookie's Max-Age", async () => {
      const bff = makeBff({ loginStateTtlMs: 90_000 });
      const app = makeApp(bff);

      const res = await app.request("/auth/login");
      await res.body?.cancel();

      expect(res.headers.getSetCookie().join("\n")).toContain("Max-Age=90");
    });

    it("rejects a callback whose browser carries no login-state cookie", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const { callbackPath } = await beginLogin(app);
      const res = await app.request(callbackPath);

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
      expect(cookieValue(res, "oauth2_session")).toBe(undefined);
    });

    it("rejects a callback whose login-state cookie is for a different browser's sign-in", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const attacker = await beginLogin(app);
      const victim = await beginLogin(app);

      const res = await app.request(
        attacker.callbackPath,
        withCookies(undefined, victim.cookies),
      );

      expect(res.status).toBe(400);
      expect((await res.json()).error).toBe("invalid_request");
      expect(
        cookieValue(res, "oauth2_session"),
        "a login the victim's browser never started must not open a session",
      ).toBe(undefined);
    });

    it("attaches nothing to an existing shared session when the state is unvouched", async () => {
      const sharedStore = new MemorySessionStore();
      const now = Date.now();
      const appSessionId = await sharedStore.create({
        tokens: { accessToken: new Secret(""), tokenType: "Bearer" },
        createdAt: now,
        updatedAt: now,
      });
      const bff = makeBff({
        sessionStore: sharedStore,
        sessionMode: "shared",
        cookie: { name: "session_id", secure: false },
      });
      const app = makeApp(bff);

      const attacker = await beginLogin(app);
      const res = await app.request(attacker.callbackPath, {
        headers: { cookie: `session_id=${appSessionId}` },
      });

      expect(res.status).toBe(400);
      expect(
        (await sharedStore.read(appSessionId))?.tokens.accessToken?.expose(),
        "the attacker's grant must never land on the victim's session row",
      ).toBe("");
    });

    it("clears the login-state cookie once the callback completes", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const res = await completeLogin(app);
      await res.body?.cancel();

      expect(res.status).toBe(302);
      const cleared = res.headers
        .getSetCookie()
        .find((c) => c.startsWith(`${bff.loginStateCookieName}=`))!;
      expect(cleared).toContain("Max-Age=0");
    });

    it("refuses to replay a state the callback already consumed", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const { callbackPath, cookies } = await beginLogin(app);
      const first = await app.request(
        callbackPath,
        withCookies(undefined, cookies),
      );
      await first.body?.cancel();
      expect(first.status).toBe(302);

      const replay = await app.request(
        callbackPath,
        withCookies(undefined, jar(first)),
      );
      expect(replay.status).toBe(400);
      expect((await replay.json()).error).toBe("invalid_request");
    });

    it("keeps sign-ins started in several tabs completable", async () => {
      const bff = makeBff();
      const app = makeApp(bff);

      const firstTab = await beginLogin(app, "/auth/login?return_to=/first");
      const secondTab = await app.request(
        "/auth/login?return_to=/second",
        withCookies(undefined, firstTab.cookies),
      );
      await secondTab.body?.cancel();
      const secondCallback = await performAuthorizeRedirect(
        fixture.authServer,
        secondTab.headers.get("Location")!,
      );
      const browser = jar(secondTab);

      const second = await app.request(
        secondCallback.slice(ISSUER.length),
        withCookies(undefined, browser),
      );
      await second.body?.cancel();
      expect(second.headers.get("Location")).toBe("/second");

      const first = await app.request(
        firstTab.callbackPath,
        withCookies(undefined, jar(second)),
      );
      await first.body?.cancel();
      expect(
        first.headers.get("Location"),
        "the tab that started first must still be able to finish",
      ).toBe("/first");
    });
  });

  describe("cache headers", () => {
    it("marks every auth route no-store and Vary: Cookie", async () => {
      const bff = makeBff();
      const app = makeApp(bff);
      const cookie = await loginCookie(app);

      const responses = {
        login: await app.request("/auth/login"),
        callback: await app.request("/auth/callback"),
        session: await app.request("/auth/session", { headers: { cookie } }),
        logout: await app.request("/auth/logout", {
          headers: { cookie, "sec-fetch-site": "same-origin" },
        }),
      };

      for (const [route, res] of Object.entries(responses)) {
        await res.body?.cancel();
        expect(
          res.headers.get("cache-control"),
          `${route} must not be cached`,
        ).toBe("no-store");
        expect(res.headers.get("vary"), route).toBe("Cookie");
      }
    });
  });

  describe("transient refresh failures", () => {
    function unavailableBff(
      extra: Partial<ConstructorParameters<typeof HonoBff>[0]> = {},
    ): HonoBff {
      return new HonoBff({
        ...memoryStores(),
        client: new DirectClient({
          clientId: testClient.id,
          clientSecret: CLIENT_SECRET,
          redirectUri: REDIRECT_URI,
          endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
          idTokenKeys: { keys: [] },
          expectedIssuer: "https://auth.example.com",
          fetch: () => Promise.reject(new TypeError("connection reset")),
        }),
        cookie: { secure: false },
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
        ...extra,
      });
    }

    async function expiringSession(bff: HonoBff): Promise<string> {
      return await createTestSession(bff, {
        refreshToken: "refresh-1",
        tokens: { accessTokenExpiresAt: Date.now() + 5_000 },
      });
    }

    it("answers 502 from attachToken instead of signing the user out", async () => {
      const store = new MemorySessionStore();
      const bff = unavailableBff({ sessionStore: store });
      const cookie = await expiringSession(bff);
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const res = await app.request("/api/me", { headers: { cookie } });

      expect(res.status).toBe(502);
      expect((await res.json()).error).toBe("temporarily_unavailable");
      expect(res.headers.get("set-cookie")).toBe(null);
      expect(
        (await store.read(cookie.split("=")[1])) !== null,
        "one bad minute at the IdP must not end the session",
      ).toStrictEqual(true);
    });

    it("answers 502 from protect instead of signing the user out", async () => {
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const store = new MemorySessionStore();
      const bff = unavailableBff({ sessionStore: store, resourceServer });
      const cookie = await expiringSession(bff);
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const res = await app.request("/api/me", { headers: { cookie } });

      expect(res.status).toBe(502);
      expect((await res.json()).error).toBe("temporarily_unavailable");
      expect((await store.read(cookie.split("=")[1])) !== null).toStrictEqual(
        true,
      );
    });
  });

  describe("auth errors keep the session cookie a refresh set", () => {
    function refusedRefreshBff(): HonoBff {
      return makeBff({
        resourceServer: new HonoResourceServer({
          resolve: () => ({ services: { tokenService: fixture.tokenService } }),
        }),
        refreshSkewSeconds: 60,
      });
    }

    async function deadSession(bff: HonoBff): Promise<string> {
      return await createTestSession(bff, {
        refreshToken: "refresh-the-server-never-issued",
        tokens: { accessTokenExpiresAt: Date.now() + 5_000 },
      });
    }

    function sessionCookieCleared(res: Response): boolean {
      return res.headers
        .getSetCookie()
        .some(
          (cookie) =>
            cookie.startsWith("oauth2_session=;") &&
            cookie.includes("Max-Age=0"),
        );
    }

    it("clears the session cookie on protect()'s 401", async () => {
      const bff = refusedRefreshBff();
      const cookie = await deadSession(bff);
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const res = await app.request("/api/me", { headers: { cookie } });

      expect(res.status).toBe(401);
      await res.body?.cancel();
      expect(
        sessionCookieCleared(res),
        "a browser keeps a cookie nobody told it to drop, and sends the dead " +
          "refresh token again on every request",
      ).toStrictEqual(true);
    });

    it("clears the session cookie when attachToken() hands off to a resource server's 401", async () => {
      const bff = refusedRefreshBff();
      const cookie = await deadSession(bff);
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const app = new Hono();
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const res = await app.request("/api/me", { headers: { cookie } });

      expect(res.status).toBe(401);
      await res.body?.cancel();
      expect(sessionCookieCleared(res)).toStrictEqual(true);
    });

    it("keeps a refreshed cookie on a scope check's 403", async () => {
      fixture.lifetimes.accessTokenLifetime = 1;
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const bff = makeBff({
        resourceServer,
        refreshSkewSeconds: 60,
        sessionStore: new EncryptedCookieSessionStore({
          secret: "0123456789abcdef0123456789abcdef",
        }),
      });
      const app = makeApp(bff);
      app.use("/api/*", bff.protect());
      app.get("/api/admin", bff.requireScope("admin"), (c) =>
        c.json({ ok: true }),
      );
      const cookie = await loginCookie(app);

      const res = await app.request("/api/admin", { headers: { cookie } });

      expect(res.status).toBe(403);
      await res.body?.cancel();
      const rotated = cookieValue(res, "oauth2_session");
      expect(
        rotated !== undefined && `oauth2_session=${rotated}` !== cookie,
        "the browser must receive the cookie sealing the rotated refresh " +
          "token, or its next request replays the old one",
      ).toStrictEqual(true);
    });

    it("keeps the challenge on the 401 it clears the cookie on", async () => {
      const bff = refusedRefreshBff();
      const cookie = await deadSession(bff);
      const app = new Hono();
      app.use("/api/*", bff.protect());
      app.get("/api/me", (c) => c.json({ ok: true }));

      const res = await app.request("/api/me", { headers: { cookie } });

      expect(res.status).toBe(401);
      expect(res.headers.get("www-authenticate")).toMatch(/^Bearer/);
      expect(res.headers.get("content-type")).toContain("json");
      await res.body?.cancel();
    });
  });

  describe("a refused refresh whose fenced destroy loses a race", () => {
    /**
     * A store whose lease refuses every destroy, after `race` has changed the
     * session the way a peer or a sign-out would between the BFF's re-read
     * and its destroy.
     */
    class RacedLeaseStore extends MemorySessionStore {
      race: (cookieValue: string) => Promise<unknown> = () => Promise.resolve();

      override withRefreshLock<T>(
        cookieValue: string,
        refresh: (lease: RefreshLease) => Promise<T>,
      ): Promise<T> {
        return super.withRefreshLock(cookieValue, (lease) =>
          refresh({
            update: (data) => lease.update(data),
            destroy: async () => {
              await this.race(cookieValue);
              return false;
            },
          }),
        );
      }
    }

    function echoApp(bff: HonoBff): Hono {
      const app = new Hono();
      app.use("/api/*", bff.attachToken());
      app.get("/api/token", (c) =>
        c.json({ authorization: c.req.header("Authorization") ?? null }),
      );
      return app;
    }

    async function refusedSession(bff: HonoBff): Promise<string> {
      return await createTestSession(bff, {
        refreshToken: "refresh-the-server-never-issued",
        tokens: { accessTokenExpiresAt: Date.now() + 5_000 },
      });
    }

    function sessionCookieCleared(res: Response): boolean {
      return res.headers
        .getSetCookie()
        .some(
          (cookie) =>
            cookie.startsWith("oauth2_session=;") &&
            cookie.includes("Max-Age=0"),
        );
    }

    it("signs out when the session ended before the refused destroy", async () => {
      const store = new RacedLeaseStore();
      const bff = makeBff({ sessionStore: store, refreshSkewSeconds: 60 });
      const cookie = await refusedSession(bff);
      store.race = (value) => store.destroy(value);

      const res = await echoApp(bff).request("/api/token", {
        headers: { cookie },
      });

      expect(
        res.status,
        "a session that no longer exists has no new holder to protect, so " +
          "the refresh ends signed out rather than answering 502",
      ).toBe(200);
      expect((await res.json()).authorization).toBe(null);
      expect(sessionCookieCleared(res)).toStrictEqual(true);
    });

    it("uses the tokens a peer stored before the refused destroy", async () => {
      const store = new RacedLeaseStore();
      const bff = makeBff({ sessionStore: store, refreshSkewSeconds: 60 });
      const cookie = await refusedSession(bff);
      store.race = async (value) => {
        const session = await store.read(value);
        assert(session !== null);
        await store.update(value, {
          ...session,
          tokens: {
            ...session.tokens,
            accessToken: new Secret("peer-access-token"),
            accessTokenExpiresAt: Date.now() + 60 * 60 * 1000,
          },
          refreshToken: new Secret("peer-refresh-token"),
        });
      };

      const res = await echoApp(bff).request("/api/token", {
        headers: { cookie },
      });

      expect(res.status).toBe(200);
      expect(
        (await res.json()).authorization,
        "a peer stored fresh tokens while this refresh was refused, so the " +
          "request must carry them instead of failing",
      ).toBe("Bearer peer-access-token");
      expect(sessionCookieCleared(res)).toStrictEqual(false);
      expect(
        (await store.read(cookie.split("=")[1]))?.refreshToken?.expose(),
      ).toBe("peer-refresh-token");
    });
  });

  describe("session store swap", () => {
    it("is usable as a drop-in for MemorySessionStore", async () => {
      const encrypted = new EncryptedCookieSessionStore({
        secret: crypto.getRandomValues(new Uint8Array(32)),
      });
      const bff = makeBff({ sessionStore: encrypted });
      const app = makeApp(bff);

      const probe = await app.request("/auth/session", {
        headers: { cookie: await loginCookie(app) },
      });
      const body = await probe.json();
      expect(body.isAuthenticated).toBe(true);
    });
  });

  describe("refresh across instances sharing a session store", () => {
    let reuse: Mock<
      (event: TokenReuseEvent<{ client: TestClient; user: TestUser }>) => void
    >;
    let refreshExchanges: number;

    beforeEach(async () => {
      reuse = vi.fn();
      fixture = await buildFixture({ onTokenReuse: reuse });
      fixture.lifetimes.accessTokenLifetime = 1;
      refreshExchanges = 0;
    });

    /**
     * One instance's handle on the store every instance shares: it records
     * when this instance first read the session, and can hold that first
     * read's answer to model an instance that read just before a peer
     * refreshed.
     */
    class InstanceStore implements SessionStore, RefreshLockStore {
      readonly firstRead = Promise.withResolvers<void>();
      holdFirstRead: Promise<unknown> = Promise.resolve();
      readonly #shared: MemorySessionStore;
      #reads = 0;

      constructor(shared: MemorySessionStore) {
        this.#shared = shared;
      }

      create(data: SessionData): Promise<string> {
        return this.#shared.create(data);
      }

      async read(cookieValue: string): Promise<SessionData | null> {
        const data = await this.#shared.read(cookieValue);
        if (this.#reads++ === 0) {
          this.firstRead.resolve();
          await this.holdFirstRead;
        }
        return data;
      }

      update(cookieValue: string, data: SessionData): Promise<string> {
        return this.#shared.update(cookieValue, data);
      }

      destroy(cookieValue: string): Promise<void> {
        return this.#shared.destroy(cookieValue);
      }

      withRefreshLock<T>(
        cookieValue: string,
        refresh: () => Promise<T>,
      ): Promise<T> {
        return this.#shared.withRefreshLock(cookieValue, refresh);
      }
    }

    /**
     * One BFF instance as a separate process would build it: its own client
     * and BFF over its handle on the shared store. `beforeRefreshExchange`
     * runs before each refresh-token request leaves for the server.
     */
    function instance(
      sessionStore: SessionStore,
      beforeRefreshExchange: () => Promise<unknown> = () => Promise.resolve(),
      afterRefreshExchange: () => Promise<unknown> = () => Promise.resolve(),
    ): Hono {
      const authServerFetch = localAuthServerFetch(fixture.authServer);
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: async (input, init) => {
          const request = new Request(input, init);
          const form = await request.clone().formData();
          if (form.get("grant_type") !== "refresh_token") {
            return await authServerFetch(request);
          }
          refreshExchanges++;
          await beforeRefreshExchange();
          const response = await authServerFetch(request);
          await afterRefreshExchange();
          return response;
        },
      });
      const bff = new HonoBff({
        client,
        sessionStore,
        authRequestStorage: new MemoryAuthRequestStorageFactory(),
        defaultReturnTo: "/home",
        cookie: { secure: false },
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) =>
        c.json({ user: resourceServer.getContext(c).user?.id }),
      );
      return app;
    }

    async function expectSignedIn(response: Response): Promise<void> {
      expect(response.status).toBe(200);
      expect(await response.json()).toStrictEqual({ user: testUser.id });
    }

    async function expectFamilyAlive(
      shared: MemorySessionStore,
      cookie: string,
    ): Promise<void> {
      const session = await shared.read(cookie.split("=")[1]);
      assert(session !== null, "the session must survive the race");
      assert(session.refreshToken !== undefined);
      expect(
        await fixture.tokenService.getRefreshToken(
          session.refreshToken.expose(),
        ),
        "the stored refresh token must still be live at the server",
      ).not.toBe(undefined);
    }

    it("spends the refresh token once when two instances refresh one session at the same time", async () => {
      const shared = new MemorySessionStore();
      const storeA = new InstanceStore(shared);
      const storeB = new InstanceStore(shared);
      const a = instance(storeA, () => storeB.firstRead.promise);
      const b = instance(storeB, () => storeA.firstRead.promise);
      const cookie = await loginCookie(a);

      const [resA, resB] = await Promise.all([
        a.request("/api/me", { headers: { cookie } }),
        b.request("/api/me", { headers: { cookie } }),
      ]);

      await expectSignedIn(resA);
      await expectSignedIn(resB);
      expect(resA.headers.get("set-cookie")).toBe(null);
      expect(resB.headers.get("set-cookie")).toBe(null);
      expect(refreshExchanges).toBe(1);
      expect(reuse).not.toHaveBeenCalled();
      await expectFamilyAlive(shared, cookie);
    });

    it("uses a peer's rotation instead of replaying the old refresh token when the session was read just before it", async () => {
      const shared = new MemorySessionStore();
      const storeB = new InstanceStore(shared);
      const peerDone = Promise.withResolvers<void>();
      storeB.holdFirstRead = peerDone.promise;
      const a = instance(new InstanceStore(shared));
      const b = instance(storeB);
      const cookie = await loginCookie(a);

      const pendingB = b.request("/api/me", { headers: { cookie } });
      await storeB.firstRead.promise;
      await expectSignedIn(await a.request("/api/me", { headers: { cookie } }));
      peerDone.resolve();

      await expectSignedIn(await pendingB);
      expect(refreshExchanges).toBe(1);
      expect(reuse).not.toHaveBeenCalled();
      await expectFamilyAlive(shared, cookie);
    });

    it("signs out without spending the refresh token when the session ended while the request waited", async () => {
      const shared = new MemorySessionStore();
      const storeB = new InstanceStore(shared);
      const loggedOut = Promise.withResolvers<void>();
      storeB.holdFirstRead = loggedOut.promise;
      const a = instance(new InstanceStore(shared));
      const b = instance(storeB);
      const cookie = await loginCookie(a);

      const pendingB = b.request("/api/me", { headers: { cookie } });
      await storeB.firstRead.promise;
      const logout = await a.request("/auth/logout", {
        method: "POST",
        headers: { cookie },
      });
      await logout.body?.cancel();
      loggedOut.resolve();

      const resB = await pendingB;
      expect(resB.status).toBe(401);
      await resB.body?.cancel();
      expect(refreshExchanges).toBe(0);
    });

    it("answers 502 and keeps the session when the store cannot take the refresh lock", async () => {
      const shared = new MemorySessionStore();
      const store = new InstanceStore(shared);
      vi.spyOn(store, "withRefreshLock").mockRejectedValue(
        new Error("lock_timeout"),
      );
      const app = instance(store);
      const cookie = await loginCookie(app);

      const res = await app.request("/api/me", { headers: { cookie } });

      expect(res.status).toBe(502);
      expect((await res.json()).error).toBe("temporarily_unavailable");
      expect(res.headers.get("set-cookie")).toBe(null);
      expect(refreshExchanges).toBe(0);
      expect(await shared.read(cookie.split("=")[1])).not.toBe(null);
    });

    describe("when a holder loses its refresh lease", () => {
      const LEASE_MS = 1000;

      beforeEach(async () => {
        fixture = await buildFixture({
          onTokenReuse: reuse,
          replayGraceSeconds: 300,
        });
        fixture.lifetimes.accessTokenLifetime = 30;
      });

      function me(app: Hono, cookie: string): Promise<Response> {
        return Promise.resolve(app.request("/api/me", { headers: { cookie } }));
      }

      /** A point a request stops at until the test lets it through. */
      function barrier() {
        const reached = Promise.withResolvers<void>();
        const opened = Promise.withResolvers<void>();
        return {
          reached: reached.promise,
          open: () => opened.resolve(),
          hold: (): Promise<void> => {
            reached.resolve();
            return opened.promise;
          },
        };
      }

      function storedRefreshToken(
        shared: MemorySessionStore,
        cookie: string,
      ): Promise<string | undefined> {
        return shared
          .read(cookie.split("=")[1])
          .then((session) => session?.refreshToken?.expose());
      }

      function stall(time: FakeTime): void {
        vi.setSystemTime(time.now + 3 * LEASE_MS);
      }

      function sessionCookieCleared(res: Response): boolean {
        return res.headers
          .getSetCookie()
          .some(
            (cookie) =>
              cookie.startsWith("oauth2_session=;") &&
              cookie.includes("Max-Age=0"),
          );
      }

      it("lets the instance that took over refresh, and the former holder use its tokens when it resumes", async () => {
        const shared = new MemorySessionStore({ refreshLeaseMs: LEASE_MS });
        const stalled = barrier();
        const a = instance(shared, stalled.hold);
        const b = instance(shared);
        const cookie = await loginCookie(a);
        using time = new FakeTime();

        const pendingA = me(a, cookie);
        await time.settle(stalled.reached);
        stall(time);
        const resB = await time.settle(me(b, cookie));
        stalled.open();
        const resA = await time.settle(pendingA);

        await expectSignedIn(resB);
        await expectSignedIn(resA);
        expect(reuse).not.toHaveBeenCalled();
        await expectFamilyAlive(shared, cookie);
      });

      it("keeps the session the new holder is refreshing when the former holder resumes and is refused", async () => {
        const shared = new MemorySessionStore({ refreshLeaseMs: LEASE_MS });
        const stalled = barrier();
        const newHolderExchanged = barrier();
        const a = instance(shared, stalled.hold);
        const b = instance(shared, undefined, newHolderExchanged.hold);
        const cookie = await loginCookie(a);
        const original = await storedRefreshToken(shared, cookie);
        using time = new FakeTime();

        const pendingA = me(a, cookie);
        await time.settle(stalled.reached);
        stall(time);
        const pendingB = me(b, cookie);
        await time.settle(newHolderExchanged.reached);
        stalled.open();
        const resA = await time.settle(pendingA);
        const afterFormerHolder = await storedRefreshToken(shared, cookie);
        newHolderExchanged.open();
        const resB = await time.settle(pendingB);

        expect(
          afterFormerHolder,
          "the former holder ended the session the new holder was refreshing",
        ).toBe(original);
        expect(
          resA.status,
          "a refused destroy must answer 502, not sign the browser out",
        ).toBe(502);
        await resA.body?.cancel();
        expect(sessionCookieCleared(resA)).toStrictEqual(false);
        await expectSignedIn(resB);
        expect(refreshExchanges).toBe(2);
        expect(reuse).not.toHaveBeenCalled();
        await expectFamilyAlive(shared, cookie);
      });

      it("refuses the write of a holder that stalled past its lease and exchanged first, and the new holder ends the session", async () => {
        const shared = new MemorySessionStore({ refreshLeaseMs: LEASE_MS });
        const stalled = barrier();
        const newHolderHeld = barrier();
        const a = instance(shared, stalled.hold);
        const b = instance(shared, newHolderHeld.hold);
        const cookie = await loginCookie(a);
        const original = await storedRefreshToken(shared, cookie);
        using time = new FakeTime();

        const pendingA = me(a, cookie);
        await time.settle(stalled.reached);
        stall(time);
        const pendingB = me(b, cookie);
        await time.settle(newHolderHeld.reached);
        stalled.open();
        const resA = await time.settle(pendingA);
        const afterFormerHolder = await storedRefreshToken(shared, cookie);
        newHolderHeld.open();
        const resB = await time.settle(pendingB);

        expect(
          afterFormerHolder,
          "a holder that lost its lease wrote the tokens it exchanged",
        ).toBe(original);
        expect(resA.status).toBe(502);
        await resA.body?.cancel();
        expect(sessionCookieCleared(resA)).toStrictEqual(false);
        expect(resB.status).toBe(401);
        await resB.body?.cancel();
        expect(sessionCookieCleared(resB)).toStrictEqual(true);
        expect(await shared.read(cookie.split("=")[1])).toBe(null);
        expect(reuse).not.toHaveBeenCalled();
      });

      it("ends the session when the holder stopped after its exchange and the takeover is refused", async () => {
        const shared = new MemorySessionStore({ refreshLeaseMs: LEASE_MS });
        const exchanged = barrier();
        const a = instance(shared, undefined, exchanged.hold);
        const b = instance(shared);
        const cookie = await loginCookie(a);
        using time = new FakeTime();

        const pendingA = me(a, cookie);
        await time.settle(exchanged.reached);
        stall(time);
        const resB = await time.settle(me(b, cookie));
        exchanged.open();
        const resA = await time.settle(pendingA);

        expect(resB.status).toBe(401);
        await resB.body?.cancel();
        expect(sessionCookieCleared(resB)).toStrictEqual(true);
        expect(resA.status).toBe(401);
        await resA.body?.cancel();
        expect(await shared.read(cookie.split("=")[1])).toBe(null);
        expect(reuse).not.toHaveBeenCalled();
      });

      it("renews a running refresh's lease, so a waiting instance answers 502 instead of spending the token again", async () => {
        const shared = new MemorySessionStore({
          refreshLeaseMs: LEASE_MS,
          refreshLockWaitMs: 2 * LEASE_MS,
        });
        const exchange = barrier();
        const a = instance(shared, exchange.hold);
        const b = instance(shared);
        const cookie = await loginCookie(a);
        using time = new FakeTime();

        const pendingA = me(a, cookie);
        await time.settle(exchange.reached);
        const resB = await time.settle(me(b, cookie));
        await time.tickAsync(3 * LEASE_MS);
        exchange.open();
        const resA = await time.settle(pendingA);

        expect(
          refreshExchanges,
          "the waiter took the lease from a holder whose exchange was running",
        ).toBe(1);
        expect(resB.status).toBe(502);
        expect((await resB.json()).error).toBe("temporarily_unavailable");
        expect(resB.headers.get("set-cookie")).toBe(null);
        await expectSignedIn(resA);
        expect(reuse).not.toHaveBeenCalled();
        await expectFamilyAlive(shared, cookie);
      });
    });
  });

  describe("a request carrying the cookie from before a refresh", () => {
    let reuse: Mock<
      (event: TokenReuseEvent<{ client: TestClient; user: TestUser }>) => void
    >;
    let refreshExchanges: number;
    const SECRET = "0123456789abcdef0123456789abcdef";

    beforeEach(async () => {
      reuse = vi.fn();
      fixture = await buildFixture({ onTokenReuse: reuse });
      fixture.lifetimes.accessTokenLifetime = 1;
      refreshExchanges = 0;
    });

    /** One instance over a cookie store, counting refresh exchanges. */
    function cookieStoreApp(extra: Partial<HonoBffOptions> = {}): Hono {
      const authServerFetch = localAuthServerFetch(fixture.authServer);
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: {
          authorization: AUTHORIZE_URL,
          token: TOKEN_URL,
          revocation: REVOKE_URL,
        },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: async (input, init) => {
          const request = new Request(input, init);
          const form = await request.clone().formData();
          if (form.get("grant_type") === "refresh_token") refreshExchanges++;
          return await authServerFetch(request);
        },
      });
      const bff = new HonoBff({
        client,
        sessionStore: new EncryptedCookieSessionStore({ secret: SECRET }),
        authRequestStorage: new MemoryAuthRequestStorageFactory(),
        defaultReturnTo: "/home",
        cookie: { secure: false },
        csrf: { enabled: false },
        refreshSkewSeconds: 60,
        ...extra,
      });
      const resourceServer = new HonoResourceServer({
        resolve: () => ({ services: { tokenService: fixture.tokenService } }),
      });
      const app = new Hono();
      app.route("/auth", bff.routes());
      app.use("/api/*", bff.attachToken(), resourceServer.protect());
      app.get("/api/me", (c) =>
        c.json({ user: resourceServer.getContext(c).user?.id }),
      );
      app.use("/raw/*", bff.attachToken());
      app.get("/raw/me", (c) =>
        c.json({ authorized: c.req.header("authorization") !== undefined }),
      );
      return app;
    }

    async function expectSignedOutWithout(
      app: Hono,
      cookie: string,
      ended: string,
    ): Promise<void> {
      const res = await app.request("/raw/me", { headers: { cookie } });
      expect(await res.json()).toStrictEqual({ authorized: false });
      expect(
        res.headers.getSetCookie().join("\n"),
        "a request sent before sign-out must not put the signed-out " +
          "session's cookie back in the browser",
      ).not.toContain(ended);
    }

    /** Signs in, then refreshes once with the cookie the sign-in set. */
    async function refreshedOnce(
      app: Hono,
    ): Promise<{ stale: string; fresh: string }> {
      const stale = await loginCookie(app);
      const first = await app.request("/api/me", {
        headers: { cookie: stale },
      });
      expect(first.status).toBe(200);
      await first.body?.cancel();
      const rotated = cookieValue(first, "oauth2_session");
      assert(rotated !== undefined, "the refresh must rotate the cookie");
      return { stale, fresh: `oauth2_session=${rotated}` };
    }

    it("answers it with the session the refresh produced instead of replaying the old refresh token", async () => {
      const app = cookieStoreApp();
      const { stale, fresh } = await refreshedOnce(app);

      const straggler = await app.request("/api/me", {
        headers: { cookie: stale },
      });

      expect(straggler.status).toBe(200);
      expect(await straggler.json()).toStrictEqual({ user: testUser.id });
      expect(
        `oauth2_session=${cookieValue(straggler, "oauth2_session")}`,
        "the straggler's response hands the browser the successor cookie",
      ).toBe(fresh);
      expect(refreshExchanges).toBe(1);
      expect(reuse).not.toHaveBeenCalled();

      const after = await app.request("/api/me", {
        headers: { cookie: fresh },
      });
      expect(after.status, "the successor session must still work").toBe(200);
      await after.body?.cancel();
    });

    it("replays the old refresh token once the grace window has passed", async () => {
      const app = cookieStoreApp({ rotatedCookieGrace: { ttlMs: 50 } });
      const { stale } = await refreshedOnce(app);
      await delay(100);

      const straggler = await app.request("/api/me", {
        headers: { cookie: stale },
      });

      expect(straggler.status).toBe(401);
      await straggler.body?.cancel();
      expect(reuse).toHaveBeenCalledTimes(1);
    });

    it("replays the old refresh token when the grace is turned off", async () => {
      const app = cookieStoreApp({ rotatedCookieGrace: { enabled: false } });
      const { stale } = await refreshedOnce(app);

      const straggler = await app.request("/api/me", {
        headers: { cookie: stale },
      });

      expect(straggler.status).toBe(401);
      await straggler.body?.cancel();
      expect(reuse).toHaveBeenCalledTimes(1);
    });

    it("remembers at most maxEntries replaced cookies, dropping the oldest", async () => {
      const app = cookieStoreApp({ rotatedCookieGrace: { maxEntries: 1 } });
      const older = await refreshedOnce(app);
      const newer = await refreshedOnce(app);

      const newerStraggler = await app.request("/api/me", {
        headers: { cookie: newer.stale },
      });
      expect(newerStraggler.status).toBe(200);
      await newerStraggler.body?.cancel();
      expect(reuse).not.toHaveBeenCalled();

      const olderStraggler = await app.request("/api/me", {
        headers: { cookie: older.stale },
      });
      expect(olderStraggler.status).toBe(401);
      await olderStraggler.body?.cancel();
      expect(reuse).toHaveBeenCalledTimes(1);
    });

    it("does not hand back a session that signed out", async () => {
      const app = cookieStoreApp();
      const { stale, fresh } = await refreshedOnce(app);
      const logout = await app.request("/auth/logout", {
        method: "POST",
        headers: { cookie: fresh },
      });
      await logout.body?.cancel();

      await expectSignedOutWithout(app, stale, fresh);
    });

    it("ends the grace when sign-out carries the pre-refresh cookie", async () => {
      const app = cookieStoreApp();
      const { stale, fresh } = await refreshedOnce(app);
      const logout = await app.request("/auth/logout", {
        method: "POST",
        headers: { cookie: stale },
      });
      await logout.body?.cancel();

      await expectSignedOutWithout(app, stale, fresh);
    });

    it("does not hand back a session whose sign-out ran while its refresh was in flight", async () => {
      const authServerFetch = localAuthServerFetch(fixture.authServer);
      let hold: Promise<void> | undefined;
      let release = (): void => {};
      let exchanged = (): void => {};
      const exchangeAnswered = new Promise<void>((resolve) => {
        exchanged = resolve;
      });
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: {
          authorization: AUTHORIZE_URL,
          token: TOKEN_URL,
          revocation: REVOKE_URL,
        },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: async (input, init) => {
          const request = new Request(input, init);
          const form = await request.clone().formData();
          const response = await authServerFetch(request);
          if (form.get("grant_type") === "refresh_token" && hold) {
            exchanged();
            await hold;
          }
          return response;
        },
      });
      const app = cookieStoreApp({ client });
      const stale = await loginCookie(app);
      hold = new Promise<void>((resolve) => {
        release = resolve;
      });

      const inFlight = app.request("/raw/me", { headers: { cookie: stale } });
      await exchangeAnswered;
      const logout = await app.request("/auth/logout", {
        method: "POST",
        headers: { cookie: stale },
      });
      await logout.body?.cancel();
      release();
      const first = await inFlight;
      await first.body?.cancel();
      const fresh = `oauth2_session=${cookieValue(first, "oauth2_session")}`;
      hold = undefined;

      await expectSignedOutWithout(app, stale, fresh);
    });

    for (const { store, lateResponseSetsCookie } of [
      { store: "EncryptedCookieSessionStore", lateResponseSetsCookie: true },
      { store: "MemorySessionStore", lateResponseSetsCookie: false },
    ]) {
      it(`ends the successor at the authorization server when sign-out runs during a refresh (${store})`, async () => {
        const authServerFetch = localAuthServerFetch(fixture.authServer);
        let hold: Promise<void> | undefined;
        let release = (): void => {};
        let successor: { access_token: string; refresh_token: string } = {
          access_token: "",
          refresh_token: "",
        };
        let exchanged = (): void => {};
        const exchangeAnswered = new Promise<void>((resolve) => {
          exchanged = resolve;
        });
        const client = new DirectClient({
          clientId: testClient.id,
          clientSecret: CLIENT_SECRET,
          redirectUri: REDIRECT_URI,
          endpoints: {
            authorization: AUTHORIZE_URL,
            token: TOKEN_URL,
            revocation: REVOKE_URL,
          },
          idTokenKeys: { keys: [] },
          expectedIssuer: "https://auth.example.com",
          fetch: async (input, init) => {
            const request = new Request(input, init);
            const form = await request.clone().formData();
            const response = await authServerFetch(request);
            if (form.get("grant_type") === "refresh_token" && hold) {
              successor = await response.clone().json();
              exchanged();
              await hold;
            }
            return response;
          },
        });
        const app = cookieStoreApp({
          client,
          ...(store === "MemorySessionStore"
            ? { sessionStore: new MemorySessionStore() }
            : {}),
        });
        const stale = await loginCookie(app);
        hold = new Promise<void>((resolve) => {
          release = resolve;
        });

        const inFlight = app.request("/raw/me", {
          headers: { cookie: stale },
        });
        await exchangeAnswered;
        const logout = await app.request("/auth/logout", {
          method: "POST",
          headers: { cookie: stale },
        });
        await logout.body?.cancel();
        release();
        const first = await inFlight;
        await first.body?.cancel();
        hold = undefined;

        expect(successor.refresh_token).not.toBe("");
        expect(
          await fixture.tokenService.getRefreshToken(successor.refresh_token),
          "the refresh token the in-flight refresh received must be dead at " +
            "the authorization server once sign-out answers",
        ).toBe(undefined);
        expect(
          await fixture.tokenService.getToken(successor.access_token),
        ).toBe(undefined);
        const replacement = cookieValue(first, "oauth2_session");
        if (!lateResponseSetsCookie) {
          expect(replacement).toBe(undefined);
          return;
        }
        assert(replacement !== undefined);
        const revived = await app.request("/api/me", {
          headers: { cookie: `oauth2_session=${replacement}` },
        });
        expect(
          revived.status,
          "a cookie the refresh's late response puts back must not sign " +
            "the browser in again",
        ).toBe(401);
        await revived.body?.cancel();
        expect(
          reuse,
          "the revived cookie's refresh presents a revoked token, which the " +
            "authorization server cannot tell from a replay",
        ).toHaveBeenCalledTimes(1);
      });
    }

    it("does not hand back the previous session after a sign-in replaces it", async () => {
      const app = cookieStoreApp();
      const { stale, fresh } = await refreshedOnce(app);
      const signIn = await completeLogin(app, "/auth/login", {
        headers: { cookie: fresh },
      });
      await signIn.body?.cancel();
      expect(cookieValue(signIn, "oauth2_session")).not.toBe(undefined);

      await expectSignedOutWithout(app, stale, fresh);
    });

    it("does not hand back a session the authorization server refused to refresh", async () => {
      const app = cookieStoreApp();
      const { stale, fresh } = await refreshedOnce(app);
      const successor = await new EncryptedCookieSessionStore({
        secret: SECRET,
      }).read(fresh.slice("oauth2_session=".length));
      assert(successor?.refreshToken !== undefined);
      await fixture.tokenService.revoke(
        successor.refreshToken.expose(),
        "refresh_token",
      );
      const refused = await app.request("/raw/me", {
        headers: { cookie: fresh },
      });
      expect(await refused.json()).toStrictEqual({ authorized: false });

      await expectSignedOutWithout(app, stale, fresh);
    });

    it("refuses a grace window that is not a positive number of milliseconds", () => {
      for (const ttlMs of [0, -1, Number.NaN, Number.POSITIVE_INFINITY]) {
        expect(() => cookieStoreApp({ rotatedCookieGrace: { ttlMs } })).toThrow(
          RangeError,
        );
      }
      for (const maxEntries of [0, 1.5, -1]) {
        expect(() =>
          cookieStoreApp({ rotatedCookieGrace: { maxEntries } }),
        ).toThrow(RangeError);
      }
    });
  });
});
