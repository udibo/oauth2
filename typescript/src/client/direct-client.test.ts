import { Secret } from "../models/secret.ts";
import { assert, beforeEach, describe, expect, it, vi } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import { rejection, thrown } from "../_test_assert.ts";
import type { OAuth2ErrorCode } from "../models/responses.ts";
import { AuthorizationCodeGrant } from "../server/grants/authorization-code.ts";
import { ClientCredentialsGrant } from "../server/grants/client-credentials.ts";
import { DeviceAuthorizationGrant } from "../server/grants/device-authorization.ts";
import { RefreshTokenGrant } from "../server/grants/refresh-token.ts";
import {
  AuthorizationServer,
  localAuthServerFetch,
} from "../server/authorization-server.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  withServices,
} from "../testing/_test_fixtures.ts";
import {
  AccountSelectionRequiredError,
  ConsentRequiredError,
  InteractionRequiredError,
  InvalidGrantError,
  InvalidRequestError,
  isOAuth2Error,
  LoginRequiredError,
  type OAuth2ErrorClass,
  RequestNotSupportedError,
  RequestUriNotSupportedError,
  ServerError,
  TemporarilyUnavailableError,
} from "../errors.ts";
import { base64urlEncode } from "../utils/crypto.ts";

import { DirectClient } from "./direct-client.ts";
import {
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
} from "./storage.ts";
import { MAX_RESPONSE_BYTES, REQUEST_TIMEOUT_MS } from "./_http.ts";
import { MemoryDiscoveryCache } from "./discovery-cache.ts";
import { controlTimeouts } from "../_test_timeouts.ts";
import { serveNoHeaders, serveStalledBody } from "./_test_interrupted_body.ts";
import type { OAuth2ClientEvent } from "./events.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../server/services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const ISSUER = "http://localhost";
const TOKEN_URL = `${ISSUER}/token`;
const AUTHORIZE_URL = `${ISSUER}/authorize`;
const REVOKE_URL = `${ISSUER}/revoke`;
const INTROSPECT_URL = `${ISSUER}/introspect`;
const DEVICE_URL = `${ISSUER}/device_authorization`;
const METADATA_URL = `${ISSUER}/.well-known/oauth-authorization-server`;
const REDIRECT_URI = "http://app.example/callback";

const testUser: TestUser = { id: "user-1", username: "demo" };
const testClient: TestClient = {
  id: "client-1",
  confidential: true,
  grants: [
    "client_credentials",
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
  ],
  redirectUris: [REDIRECT_URI],
};
const CLIENT_SECRET = "secret";

const testPublicClient: TestClient = {
  id: "spa-client",
  confidential: false,
  grants: [
    "authorization_code",
    "refresh_token",
    "urn:ietf:params:oauth:grant-type:device_code",
  ],
  redirectUris: [REDIRECT_URI],
};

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
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService({
    clientService,
    userService,
  });

  await userService.add(testUser, "password");
  await clientService.add(testClient, CLIENT_SECRET, testUser.id);
  await clientService.add(testPublicClient, undefined, testUser.id);

  const authorizationCodeGrant = withServices(
    new AuthorizationCodeGrant({
      allowRefreshToken: true,
    }),
    {
      clientService,
      tokenService,
      authorizationCodeService,
      tokenPolicy,
      tokenGenerator,
    },
  );
  const clientCredentialsGrant = withServices(new ClientCredentialsGrant(), {
    clientService,
    tokenService,
    tokenPolicy,
    tokenGenerator,
  });
  const refreshTokenGrant = withServices(new RefreshTokenGrant(), {
    clientService,
    tokenService,
    tokenPolicy,
    tokenGenerator,
  });
  const deviceAuthorizationGrant = withServices(
    new DeviceAuthorizationGrant({
      allowRefreshToken: true,
    }),
    {
      clientService,
      tokenService,
      deviceAuthorizationService,
      tokenPolicy,
      tokenGenerator,
    },
  );

  const authServer = new AuthorizationServer({
    resolve: () => ({
      services: {
        clientService,
        tokenService,
        authorizationCodeService,
        tokenPolicy,
        tokenGenerator,
        deviceAuthorizationService,
      },
      issuer: ISSUER,
      tokenEndpoint: TOKEN_URL,
      authorizationEndpoint: AUTHORIZE_URL,
      revocationEndpoint: REVOKE_URL,
      introspectionEndpoint: INTROSPECT_URL,
      deviceAuthorizationEndpoint: DEVICE_URL,
      verificationUri: `${ISSUER}/device`,
    }),
    grants: {
      authorizationCode: authorizationCodeGrant,
      clientCredentials: clientCredentialsGrant,
      refreshToken: refreshTokenGrant,
      deviceCode: deviceAuthorizationGrant,
    },
    scopesSupported: ["read", "write"],
  });

  return {
    authServer,
    clientService,
    tokenService,
    authorizationCodeService,
    deviceAuthorizationService,
    userService,
    fetchImpl: localAuthServerFetch(authServer),
  };
}

async function performAuthorizeRedirect(
  authServer: Awaited<ReturnType<typeof buildFixture>>["authServer"],
  authorizeUrl: string,
): Promise<string> {
  const request = new Request(authorizeUrl);
  const response = await authServer.handleAuthorizeRequest(request, () =>
    Promise.resolve({ user: testUser }),
  );
  expect(response.status).toBe(302);
  const location = response.headers.get("Location");
  if (!location) throw new Error("missing redirect location");
  return location;
}

function urlOf(input: RequestInfo | URL): string {
  return typeof input === "string" || input instanceof URL
    ? input.toString()
    : input.url;
}

function fakeSessionStorage(): {
  storage: Storage;
  entries: Map<string, string>;
} {
  const entries = new Map<string, string>();
  const storage = {
    get length(): number {
      return entries.size;
    },
    getItem: (key: string) => entries.get(key) ?? null,
    setItem: (key: string, value: string) => {
      entries.set(key, value);
    },
    removeItem: (key: string) => {
      entries.delete(key);
    },
    clear: () => entries.clear(),
    key: (index: number) => Array.from(entries.keys())[index] ?? null,
  };
  return { storage: storage as Storage, entries };
}

function defineGlobal(name: string, value: unknown): () => void {
  const previous = Object.getOwnPropertyDescriptor(globalThis, name);
  Object.defineProperty(globalThis, name, {
    value,
    configurable: true,
    writable: true,
  });
  return () => {
    delete (globalThis as Record<string, unknown>)[name];
    if (previous) Object.defineProperty(globalThis, name, previous);
  };
}

function simulateBrowser(sessionStorage: Storage): Disposable {
  const restoreDocument = defineGlobal("document", {});
  const restoreSessionStorage = defineGlobal("sessionStorage", sessionStorage);
  return {
    [Symbol.dispose]() {
      restoreSessionStorage();
      restoreDocument();
    },
  };
}

describe("DirectClient", () => {
  let fixture: Awaited<ReturnType<typeof buildFixture>>;

  beforeEach(async () => {
    fixture = await buildFixture();
  });

  describe("authorization code + PKCE", () => {
    it("uses an explicit redirectUri override verbatim", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: "https://app.example/configured/cb",
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
      });
      const { url } = await client.login({
        redirectUri: "https://app.example/derived/cb",
      });
      expect(new URL(url).searchParams.get("redirect_uri")).toBe(
        "https://app.example/derived/cb",
      );
    });

    function publicClient(
      options: Partial<ConstructorParameters<typeof DirectClient>[0]> = {},
    ): DirectClient {
      return new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        ...options,
      });
    }

    const offSiteReturnTos = [
      "//evil.example/x",
      "/\\evil.example",
      "https://evil.example/",
      "javascript:alert(document.domain)",
    ];
    const inAppReturnTo = "/reports/2026?tab=open&sort=desc#row-4";

    it.each([...offSiteReturnTos, inAppReturnTo, `/${"a".repeat(3000)}`])(
      "stores a returnTo of %s as given, leaving its policy to the caller",
      async (returnTo) => {
        const authRequestStorage = new MemoryAuthRequestStorage();
        const { state } = await publicClient({ authRequestStorage }).login({
          returnTo,
        });
        expect((await authRequestStorage.get(state))?.returnTo).toBe(returnTo);
      },
    );

    it("records no returnTo when login was given none", async () => {
      const authRequestStorage = new MemoryAuthRequestStorage();
      const { state } = await publicClient({ authRequestStorage }).login();
      expect((await authRequestStorage.get(state))?.returnTo).toBeUndefined();
    });

    it.each([
      ...offSiteReturnTos.map((value) => [value, "/"]),
      [inAppReturnTo, inAppReturnTo],
    ])(
      "hands back a stored returnTo of %s from the callback as %s",
      async (stored, expected) => {
        const client = publicClient();
        using _exchange = vi
          .spyOn(client, "exchangeAuthorizationCode")
          .mockResolvedValue({
            tokens: { accessToken: new Secret("at"), tokenType: "Bearer" },
            raw: { access_token: "at", token_type: "Bearer" },
            returnTo: stored,
          } as Awaited<ReturnType<DirectClient["exchangeAuthorizationCode"]>>);
        const result = await client.handleAuthorizationCallback(
          new URL(`${REDIRECT_URI}?code=c&state=s`).searchParams,
        );
        expect(result.returnTo).toBe(expected);
      },
    );

    it("sends the default authorizationParams on every authorize URL", async () => {
      const client = publicClient({
        authorizationParams: { audience: "https://api.example" },
      });
      const { url } = await client.login({ returnTo: "/dashboard" });
      expect(new URL(url).searchParams.get("audience")).toBe(
        "https://api.example",
      );
    });

    it("lets a call's extraParams override a default authorizationParams entry", async () => {
      const client = publicClient({
        authorizationParams: {
          audience: "https://api.example",
          resource: "https://files.example",
        },
      });
      const { url } = await client.login({
        extraParams: { audience: "https://billing.example" },
      });
      const params = new URL(url).searchParams;
      expect(params.getAll("audience")).toStrictEqual([
        "https://billing.example",
      ]);
      expect(params.get("resource")).toBe("https://files.example");
    });

    it("lets a call's prompt override a default authorizationParams prompt", async () => {
      const client = publicClient({ authorizationParams: { prompt: "login" } });
      const silent = await client.login({ prompt: "none" });
      expect(new URL(silent.url).searchParams.getAll("prompt")).toStrictEqual([
        "none",
      ]);
      const plain = await client.login();
      expect(new URL(plain.url).searchParams.get("prompt")).toBe("login");
    });

    const clientOwnedParams = [
      "response_type",
      "client_id",
      "redirect_uri",
      "state",
      "code_challenge",
      "code_challenge_method",
      "scope",
      "nonce",
      "request",
      "request_uri",
      "State",
      "REDIRECT_URI",
    ];

    it.each(clientOwnedParams)(
      "refuses a per-call extraParams entry named %s and stores no pending request",
      async (name) => {
        const authRequestStorage = new MemoryAuthRequestStorage();
        using stored = vi.spyOn(authRequestStorage, "set");
        const client = publicClient({ authRequestStorage });
        await rejection(
          () => client.login({ extraParams: { [name]: "attacker-chosen" } }),
          TypeError,
          `extraParams may not set the authorize parameter "${name}"`,
        );
        expect(stored).not.toHaveBeenCalled();
      },
    );

    it.each(clientOwnedParams)(
      "refuses a default authorizationParams entry named %s at construction",
      (name) => {
        thrown(
          () => publicClient({ authorizationParams: { [name]: "pinned" } }),
          TypeError,
          `authorizationParams may not set the authorize parameter "${name}"`,
        );
      },
    );

    const lookalikeParams = [
      "redirect.uri",
      " redirect_uri",
      "redirect uri",
      "redirect[uri",
      "state ",
      "client.id",
      "",
    ];

    it.each(lookalikeParams)(
      "refuses a per-call extraParams entry named %j, which a server may read as a client-owned name",
      async (name) => {
        const authRequestStorage = new MemoryAuthRequestStorage();
        using stored = vi.spyOn(authRequestStorage, "set");
        const client = publicClient({ authRequestStorage });
        await rejection(
          () => client.login({ extraParams: { [name]: "attacker-chosen" } }),
          TypeError,
          `extraParams may not use ${JSON.stringify(name)} as an authorize-parameter name`,
        );
        expect(stored).not.toHaveBeenCalled();
      },
    );

    it.each(lookalikeParams)(
      "refuses a default authorizationParams entry named %j at construction",
      (name) => {
        thrown(
          () => publicClient({ authorizationParams: { [name]: "pinned" } }),
          TypeError,
          `authorizationParams may not use ${JSON.stringify(name)} as an authorize-parameter name`,
        );
      },
    );

    it("drops every client-owned name from the configured authorization endpoint's own query", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        endpoints: {
          authorization:
            `${AUTHORIZE_URL}?tenant=acme&redirect_uri=https%3A%2F%2Fevil.example%2Fcb` +
            "&nonce=n&request_uri=urn%3Ax&request=jwt&scope=admin&State=fixed" +
            "&code_challenge=weak&code_challenge_method=plain&CLIENT_ID=other" +
            "&response_type=token",
          token: TOKEN_URL,
        },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
      });
      const { url, state } = await client.login();
      const params = new URL(url).searchParams;
      expect(Object.fromEntries(params)).toStrictEqual({
        tenant: "acme",
        response_type: "code",
        client_id: testPublicClient.id,
        state,
        code_challenge: params.get("code_challenge"),
        code_challenge_method: "S256",
      });
      expect(params.get("code_challenge")).not.toBe("weak");
    });

    it('sends the scope "0" instead of falling back to the configured default', async () => {
      const client = publicClient({ scope: "read" });
      const { url } = await client.login({ scope: "0" });
      expect(new URL(url).searchParams.get("scope")).toBe("0");
      const fallback = await client.login();
      expect(new URL(fallback.url).searchParams.get("scope")).toBe("read");
    });

    it("keeps the minted state, PKCE challenge and redirect_uri beside ordinary extra parameters", async () => {
      const client = publicClient({
        authorizationParams: { audience: "https://api.example" },
      });
      const { url, state } = await client.login({
        scope: "read",
        extraParams: { organization: "acme" },
      });
      const params = new URL(url).searchParams;
      expect(params.get("state")).toBe(state);
      expect(params.get("redirect_uri")).toBe(REDIRECT_URI);
      expect(params.get("client_id")).toBe(testPublicClient.id);
      expect(params.get("response_type")).toBe("code");
      expect(params.get("code_challenge_method")).toBe("S256");
      expect(params.get("scope")).toBe("read");
      expect(params.get("organization")).toBe("acme");
      expect(params.get("audience")).toBe("https://api.example");
    });

    it("does not let a later change to the options object alter the defaults", async () => {
      const authorizationParams: Record<string, string> = {
        audience: "https://api.example",
      };
      const client = publicClient({ authorizationParams });
      authorizationParams.state = "attacker-chosen";
      const { url, state } = await client.login();
      expect(new URL(url).searchParams.get("state")).toBe(state);
    });

    it("performs a full auth-code round trip and persists the token bundle", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });

      const begin = await client.login({
        returnTo: "/dashboard",
        scope: "read",
      });

      const begUrl = new URL(begin.url);
      expect(begUrl.searchParams.get("response_type")).toBe("code");
      expect(begUrl.searchParams.get("client_id")).toBe(testPublicClient.id);
      expect(begUrl.searchParams.get("code_challenge_method")).toBe("S256");

      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );

      const events: OAuth2ClientEvent[] = [];
      const unsubscribe = client.subscribe((e) => events.push(e));

      const result = await client.handleAuthorizationCallback(
        new URL(callback).searchParams,
      );
      unsubscribe();

      expect(result.returnTo).toBe("/dashboard");
      expect(typeof result.tokens.accessToken.expose()).toBe("string");
      expect(events[0]?.type).toBe("authenticated");
    });

    it("is idempotent on duplicate callbacks for the same code (strict-mode guard)", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const begin = await client.login();
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );

      const [a, b] = await Promise.all([
        client.handleAuthorizationCallback(new URL(callback).searchParams),
        client.handleAuthorizationCallback(new URL(callback).searchParams),
      ]);
      expect(a.tokens.accessToken).toBe(b.tokens.accessToken);
    });

    it("surfaces the OAuth2 error when the callback URL has ?error=…", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
      });
      await rejection(
        () =>
          client.handleAuthorizationCallback(
            new URL(
              `${REDIRECT_URI}?error=access_denied&error_description=nope`,
            ).searchParams,
          ),
        Error,
        "nope",
      );
    });
  });

  describe("refresh flow", () => {
    it("deduplicates concurrent refreshes and rotates the refresh token", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const begin = await client.login();
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );
      await client.handleAuthorizationCallback(new URL(callback).searchParams);

      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      const [a, b] = await Promise.all([client.refresh(), client.refresh()]);
      expect(a, "single-flight refresh should share promise").toBe(b);
      expect(events.filter((e) => e.type === "token_refreshed").length).toBe(1);
      expect(
        events.some((e) => e.type === "authenticated"),
        "a refresh over a stored bundle is not a new sign-in",
      ).toBe(false);
    });

    it("clears session and emits logged_out on invalid_grant", async () => {
      const refreshStore = new MemoryRefreshTokenStorage();
      await refreshStore.set(new Secret("bogus-refresh"));
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
        refreshTokenStorage: refreshStore,
      });

      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      await rejection(() => client.refresh(), InvalidGrantError);
      expect(
        events.some(
          (e) => e.type === "logged_out" && e.reason === "invalid_grant",
        ),
      ).toBe(true);
    });

    it("keeps a refresh token another tab rotated in while this refresh lost the race, and refreshes with it", async () => {
      const shared = new MemoryRefreshTokenStorage();
      await shared.set(new Secret("rt-1"));
      const presented: string[] = [];
      const client = new DirectClient({
        clientId: "spa",
        endpoints: { token: TOKEN_URL },
        refreshTokenStorage: shared,
        fetch: (async (_input: RequestInfo | URL, init?: RequestInit) => {
          const token = String(
            new URLSearchParams(String(init?.body)).get("refresh_token"),
          );
          presented.push(token);
          if (token === "rt-1") {
            await shared.set(new Secret("rt-2"));
            return jsonResponse({ error: "invalid_grant" }, 400);
          }
          return jsonResponse({
            access_token: "at-3",
            token_type: "Bearer",
            expires_in: 3600,
            refresh_token: "rt-3",
          });
        }) as typeof fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      expect((await client.refresh())?.expose()).toBe("at-3");
      expect(presented).toStrictEqual(["rt-1", "rt-2"]);
      expect((await shared.get())?.expose()).toBe("rt-3");
      expect(events.map((e) => e.type)).toStrictEqual([
        "token_refreshed",
        "authenticated",
      ]);
    });

    it("clears the session when the newer refresh token another tab stored is dead too", async () => {
      const shared = new MemoryRefreshTokenStorage();
      await shared.set(new Secret("rt-1"));
      const client = new DirectClient({
        clientId: "spa",
        endpoints: { token: TOKEN_URL },
        refreshTokenStorage: shared,
        fetch: (async (_input: RequestInfo | URL, init?: RequestInit) => {
          const token = new URLSearchParams(String(init?.body)).get(
            "refresh_token",
          );
          if (token === "rt-1") await shared.set(new Secret("rt-2"));
          return jsonResponse({ error: "invalid_grant" }, 400);
        }) as typeof fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      await rejection(() => client.refresh(), InvalidGrantError);
      expect(await shared.get()).toBe(null);
      expect(
        events.map((e) => (e.type === "logged_out" ? e.reason : e.type)),
      ).toStrictEqual(["invalid_grant"]);
    });

    it("clears the session on invalid_grant when the store cannot be re-read to compare", async () => {
      let reads = 0;
      let cleared = false;
      const client = new DirectClient({
        clientId: "spa",
        endpoints: { token: TOKEN_URL },
        refreshTokenStorage: {
          get: () => {
            if (reads++ > 0) throw new Error("indexeddb unavailable");
            return new Secret("rt-1");
          },
          set: () => {},
          clear: () => {
            cleared = true;
          },
        },
        fetch: respondingWith(() =>
          jsonResponse({ error: "invalid_grant" }, 400),
        ).fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      await rejection(() => client.refresh(), InvalidGrantError);
      expect(cleared).toBe(true);
      expect(
        events.map((e) => (e.type === "logged_out" ? e.reason : e.type)),
      ).toStrictEqual(["invalid_grant"]);
    });

    it("leaves a sign-in that starts while a dead refresh re-reads storage intact", async () => {
      let reads = 0;
      const reread = Promise.withResolvers<void>();
      const release = Promise.withResolvers<Secret | null>();
      const tokens = new MemoryTokenStorage();
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        tokenStorage: tokens,
        refreshTokenStorage: {
          get: () => {
            if (reads++ === 0) return new Secret("rt-1");
            reread.resolve();
            return release.promise;
          },
          set: () => {},
          clear: () => {},
        },
        fetch: ((_input: RequestInfo | URL, init?: RequestInit) => {
          const grant = new URLSearchParams(String(init?.body)).get(
            "grant_type",
          );
          return Promise.resolve(
            grant === "refresh_token"
              ? jsonResponse({ error: "invalid_grant" }, 400)
              : jsonResponse({
                  access_token: "at-signed-in",
                  token_type: "Bearer",
                  expires_in: 3600,
                }),
          );
        }) as typeof fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      const refreshing = client.refresh();
      await reread.promise;
      const signingIn = client.getClientCredentialsToken();
      release.resolve(new Secret("rt-1"));

      await rejection(() => refreshing, InvalidGrantError, "session changed");
      expect((await signingIn).accessToken.expose()).toBe("at-signed-in");
      expect((await tokens.get())?.accessToken?.expose()).toBe("at-signed-in");
      expect(events.some((e) => e.type === "logged_out")).toBe(false);
    });

    it("retries a lost refresh race once, leaving a token rotated again in place", async () => {
      const shared = new MemoryRefreshTokenStorage();
      await shared.set(new Secret("rt-1"));
      const presented: string[] = [];
      const client = new DirectClient({
        clientId: "spa",
        endpoints: { token: TOKEN_URL },
        refreshTokenStorage: shared,
        fetch: (async (_input: RequestInfo | URL, init?: RequestInit) => {
          const token = String(
            new URLSearchParams(String(init?.body)).get("refresh_token"),
          );
          presented.push(token);
          await shared.set(new Secret(`${token}-rotated-elsewhere`));
          return jsonResponse({ error: "invalid_grant" }, 400);
        }) as typeof fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      await rejection(() => client.refresh(), InvalidGrantError);
      expect(await shared.get()).not.toBe(null);
      expect(presented).toStrictEqual(["rt-1", "rt-1-rotated-elsewhere"]);
      expect((await shared.get())?.expose()).toBe(
        "rt-1-rotated-elsewhere-rotated-elsewhere",
      );
      expect(events.some((e) => e.type === "logged_out")).toBe(false);
    });

    it("refuses the refresh when the refresh token store cannot be read", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
        refreshTokenStorage: {
          get: () => Promise.reject(new Error("indexeddb unavailable")),
          set: () => {},
          clear: () => {},
        },
      });

      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      await rejection(() => client.refresh(), Error, "indexeddb unavailable");
      expect(
        events.filter((e) => e.type === "error").length,
        "a store that cannot be read is reported, not thrown past the client",
      ).toBe(1);
      expect(
        events.some((e) => e.type === "logged_out"),
        "a broken store is not evidence the grant died",
      ).toBe(false);
    });

    it("stays quiet about an unreadable store on the background renew path", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
        refreshTokenStorage: {
          get: () => Promise.reject(new Error("indexeddb unavailable")),
          set: () => {},
          clear: () => {},
        },
      });

      const events: OAuth2ClientEvent[] = [];
      client.subscribe((e) => events.push(e));

      const session = await client.renewSession();
      expect(session.isAuthenticated).toBe(false);
      expect(events.filter((e) => e.type === "error").length).toBe(0);
    });
  });

  describe("client credentials", () => {
    it("issues a token for a confidential client", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
      });
      const tokens = await client.getClientCredentialsToken({ scope: "read" });
      expect(typeof tokens.accessToken.expose()).toBe("string");
      expect(tokens.scope).toBe("read");
    });

    it("rejects without a clientSecret", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
      });
      expect(client.isConfidential).toBe(false);
      await rejection(
        () => client.getClientCredentialsToken(),
        Error,
        "clientSecret",
      );
    });

    it("authenticates a confidential client via Basic only, never duplicating client_id (RFC 6749 §2.3.1)", async () => {
      await fixture.tokenService.saveRefreshToken({
        accessToken: new Secret("at-conf"),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        refreshToken: new Secret("rt-conf"),
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
        client: testClient,
        user: testUser,
      });

      let capturedBody: URLSearchParams | undefined;
      let capturedAuth: string | null = null;
      const spyFetch: typeof fetch = (input, init) => {
        if (urlOf(input) === TOKEN_URL && init?.method === "POST") {
          capturedBody =
            init.body instanceof URLSearchParams
              ? init.body
              : new URLSearchParams(String(init.body));
          capturedAuth = new Headers(init.headers).get("authorization");
        }
        return fixture.fetchImpl(input, init);
      };

      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: spyFetch,
      });

      await client.exchangeRefreshToken("rt-conf");

      expect(capturedAuth ?? "").toContain("Basic ");
      expect(capturedBody?.has("client_id")).toBe(false);
    });

    it("strips a caller-set body client_id for confidential clients (#postToken, RFC 6749 §2.3.1)", async () => {
      // Guards #postToken's body.delete: pollDeviceToken sets a body client_id
      // that must be dropped when authenticating via Basic.
      let capturedBody: URLSearchParams | undefined;
      let capturedAuth: string | null = null;
      const spyFetch: typeof fetch = (input, init) => {
        if (urlOf(input) === TOKEN_URL && init?.method === "POST") {
          capturedBody =
            init.body instanceof URLSearchParams
              ? init.body
              : new URLSearchParams(String(init.body));
          capturedAuth = new Headers(init.headers).get("authorization");
          return Promise.resolve(
            new Response(
              JSON.stringify({ access_token: "dev-at", token_type: "Bearer" }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        return Promise.resolve(new Response(null, { status: 404 }));
      };

      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: spyFetch,
      });

      await client.pollDeviceToken("device-code", { interval: 1 });

      expect(capturedAuth ?? "").toContain("Basic ");
      expect(capturedBody?.has("client_id")).toBe(false);
    });
  });

  describe("introspection and revocation", () => {
    it("introspects an active token and revokes it", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: {
          token: TOKEN_URL,
          introspection: INTROSPECT_URL,
          revocation: REVOKE_URL,
        },
        fetch: fixture.fetchImpl,
      });
      const { accessToken } = await client.getClientCredentialsToken();

      const active = await client.introspect(accessToken.expose());
      expect(active.active).toBe(true);
      expect(active.client_id).toBe(testClient.id);

      await client.revoke(accessToken);
    });
  });

  describe("device authorization", () => {
    it("starts a device authorization request", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL, deviceAuthorization: DEVICE_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const res = await client.startDeviceAuthorization({ scope: "read" });
      expect(typeof res.device_code).toBe("string");
      expect(typeof res.user_code).toBe("string");
      expect(res.verification_uri).toBe(`${ISSUER}/device`);
    });

    it("authenticates a confidential client at the device endpoint (RFC 8628 §3.1)", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL, deviceAuthorization: DEVICE_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const res = await client.startDeviceAuthorization({ scope: "read" });
      expect(typeof res.device_code).toBe("string");
      expect(typeof res.user_code).toBe("string");
    });

    it("polls through authorization_pending and slow_down to a token (RFC 8628 §3.4)", async () => {
      using time = new FakeTime();
      let calls = 0;
      const pendingError = (code: string) =>
        new Response(JSON.stringify({ error: code }), {
          status: 400,
          headers: { "content-type": "application/json" },
        });
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: (input, init) => {
          if (urlOf(input) === TOKEN_URL && init?.method === "POST") {
            const body =
              init.body instanceof URLSearchParams
                ? init.body
                : new URLSearchParams(String(init.body));
            expect(body.get("client_id")).toBe(testPublicClient.id);
            calls++;
            if (calls === 1) {
              return Promise.resolve(pendingError("authorization_pending"));
            }
            if (calls === 2) return Promise.resolve(pendingError("slow_down"));
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  access_token: "device-at",
                  token_type: "Bearer",
                }),
                {
                  status: 200,
                  headers: { "content-type": "application/json" },
                },
              ),
            );
          }
          return Promise.resolve(new Response(null, { status: 404 }));
        },
      });

      const promise = client.pollDeviceToken("device-code", { interval: 2 });
      await time.tickAsync(2000);
      await time.tickAsync(7000);
      const tokens = await promise;

      expect(tokens.accessToken.expose()).toBe("device-at");
      expect(calls).toBe(3);
    });

    it("gives up 30 minutes after it starts when no expiresAt is given", async () => {
      using time = new FakeTime();
      let calls = 0;
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: () => {
          calls++;
          return Promise.resolve(
            Response.json({ error: "authorization_pending" }, { status: 400 }),
          );
        },
      });

      const settled = client
        .pollDeviceToken("device-code", { interval: 600 })
        .then(
          () => null,
          (error: unknown) => error,
        );
      for (let i = 0; i < 3; i++) await time.tickAsync(600_000);
      const error = await settled;

      expect(error).toBeInstanceOf(InvalidGrantError);
      expect((error as Error).message).toBe(
        "device code expired before authorization",
      );
      expect(calls).toBe(3);
    });

    it("rejects with the signal reason when aborted mid-wait", async () => {
      using time = new FakeTime();
      const controller = new AbortController();
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: () =>
          Promise.resolve(
            new Response(JSON.stringify({ error: "authorization_pending" }), {
              status: 400,
              headers: { "content-type": "application/json" },
            }),
          ),
      });

      const promise = client.pollDeviceToken("device-code", {
        interval: 5,
        signal: controller.signal,
      });
      await time.tickAsync(0);
      controller.abort();
      await expect(promise).rejects.toMatchObject({ name: "AbortError" });
    });
  });

  describe("exchangeAuthorizationCode (auth-request TTL)", () => {
    it("rejects and clears a stale pending auth-request", async () => {
      const storage = new MemoryAuthRequestStorage();
      await storage.set("state-1", {
        codeVerifier: new Secret("v".repeat(43)),
        // 11 minutes old — past the 10-minute default TTL.
        createdAt: Date.now() - 11 * 60 * 1000,
      });
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        authRequestStorage: storage,
      });
      await rejection(
        () => client.exchangeAuthorizationCode("code-1", "state-1"),
        InvalidGrantError,
        "authorization request expired",
      );
      expect(await storage.get("state-1")).toStrictEqual(null);
    });

    it("refuses a storage without take at construction, naming it", () => {
      const storage = new MemoryAuthRequestStorage();
      const legacy = {
        get: storage.get.bind(storage),
        set: storage.set.bind(storage),
        delete: storage.delete.bind(storage),
        clear: storage.clear.bind(storage),
      };
      expect(
        () =>
          new DirectClient({
            clientId: "client",
            endpoints: { token: TOKEN_URL },
            authRequestStorage: legacy as never,
          }),
      ).toThrow("authRequestStorage must implement take(state)");
    });
  });

  describe("exchangeAuthorizationCode (configured auth-request TTL)", () => {
    it("keeps a pending login past 10 minutes in a document's memory fallback when authRequestTtlMs allows it", async () => {
      using time = new FakeTime();
      using _document = { [Symbol.dispose]: defineGlobal("document", {}) };
      using _noSessionStorage = {
        [Symbol.dispose]: defineGlobal("sessionStorage", undefined),
      };
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        authRequestTtlMs: 30 * 60_000,
        fetch: respondingWith(() =>
          jsonResponse({ access_token: "at-1", token_type: "Bearer" }),
        ).fetch,
      });
      const { url } = await client.login();
      const state = new URL(url).searchParams.get("state")!;

      time.tick(11 * 60_000);
      await client.login();

      const result = await client.exchangeAuthorizationCode("code-1", state);
      expect(result.tokens.accessToken.expose()).toStrictEqual("at-1");
    });

    it("keeps a pending login past 10 minutes in the default browser store when authRequestTtlMs allows it", async () => {
      using time = new FakeTime();
      using _browser = simulateBrowser(fakeSessionStorage().storage);
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        authRequestTtlMs: 30 * 60_000,
        fetch: respondingWith(() =>
          jsonResponse({ access_token: "at-1", token_type: "Bearer" }),
        ).fetch,
      });
      const { url } = await client.login();
      const state = new URL(url).searchParams.get("state")!;

      time.tick(11 * 60_000);

      const result = await client.exchangeAuthorizationCode("code-1", state);
      expect(result.tokens.accessToken.expose()).toStrictEqual("at-1");
    });
  });

  describe("exchangeAuthorizationCode (single-use state)", () => {
    it("redeems a pending auth request once when two callbacks race on one state", async () => {
      const storage = new MemoryAuthRequestStorage();
      await storage.set("state-1", {
        codeVerifier: new Secret("v".repeat(43)),
        createdAt: Date.now(),
      });
      const sink = respondingWith(() =>
        jsonResponse({ access_token: "at-1", token_type: "Bearer" }),
      );
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        authRequestStorage: storage,
        fetch: sink.fetch,
      });

      const outcomes = await Promise.allSettled([
        client.exchangeAuthorizationCode("code-1", "state-1"),
        client.exchangeAuthorizationCode("code-2", "state-1"),
      ]);

      expect(
        sink.calls,
        "a state must reach the token endpoint at most once",
      ).toStrictEqual([TOKEN_URL]);
      expect(outcomes.map((outcome) => outcome.status).sort()).toStrictEqual([
        "fulfilled",
        "rejected",
      ]);
      const rejected = outcomes.find(
        (outcome) => outcome.status === "rejected",
      ) as PromiseRejectedResult;
      assert(rejected.reason instanceof InvalidGrantError);
    });

    it("consumes the pending auth request even when the token call fails", async () => {
      const storage = new MemoryAuthRequestStorage();
      await storage.set("state-1", {
        codeVerifier: new Secret("v".repeat(43)),
        createdAt: Date.now(),
      });
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        authRequestStorage: storage,
        fetch: respondingWith(() =>
          jsonResponse({ error: "invalid_grant" }, 400),
        ).fetch,
      });

      await rejection(
        () => client.exchangeAuthorizationCode("code-1", "state-1"),
        InvalidGrantError,
      );
      expect(await storage.get("state-1")).toStrictEqual(null);
    });
  });

  describe("wrapped fetch", () => {
    it("attaches Authorization: Bearer and refreshes on 401 invalid_token", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: (input, init) => {
          const url = new URL(
            typeof input === "string" || input instanceof URL
              ? input.toString()
              : input.url,
          );
          if (url.pathname === "/api/me") {
            const auth = new Headers(init?.headers).get("Authorization");
            if (!auth) {
              return Promise.resolve(
                new Response(null, {
                  status: 401,
                  headers: {
                    "WWW-Authenticate":
                      'Bearer realm="Service", error="invalid_token"',
                  },
                }),
              );
            }
            return Promise.resolve(
              new Response(JSON.stringify({ ok: true }), { status: 200 }),
            );
          }
          return fixture.fetchImpl(input, init);
        },
      });

      const begin = await client.login();
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );
      await client.handleAuthorizationCallback(new URL(callback).searchParams);

      const res = await client.fetch(`${ISSUER}/api/me`);
      expect(res.status).toBe(200);
    });

    it("sends the headers a Request input was built with", async () => {
      let sent: Headers | undefined;
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: (input, init) => {
          sent = new Request(input, init).headers;
          return Promise.resolve(new Response(null, { status: 204 }));
        },
      });

      await client.fetch(
        new Request(`${ISSUER}/api/me`, {
          headers: { "x-trace": "abc", accept: "application/json" },
        }),
      );

      expect(sent?.get("x-trace")).toBe("abc");
      expect(sent?.get("accept")).toBe("application/json");
    });

    it("lets init.headers override a same-named Request header, keeping the rest", async () => {
      let sent: Headers | undefined;
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: (input, init) => {
          sent = new Request(input, init).headers;
          return Promise.resolve(new Response(null, { status: 204 }));
        },
      });

      await client.fetch(
        new Request(`${ISSUER}/api/me`, {
          headers: { "x-trace": "from-request", "x-keep": "kept" },
        }),
        { headers: { "x-trace": "from-init" } },
      );

      expect(sent?.get("x-trace")).toBe("from-init");
      expect(sent?.get("x-keep")).toBe("kept");
    });

    it("leaves an Authorization header set on a Request input alone", async () => {
      let sent: Headers | undefined;
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: (input, init) => {
          if (urlOf(input) === `${ISSUER}/api/me`) {
            sent = new Request(input, init).headers;
            return Promise.resolve(new Response(null, { status: 204 }));
          }
          return fixture.fetchImpl(input, init);
        },
      });

      const begin = await client.login();
      await client.handleAuthorizationCallback(
        new URL(await performAuthorizeRedirect(fixture.authServer, begin.url))
          .searchParams,
      );

      await client.fetch(
        new Request(`${ISSUER}/api/me`, {
          headers: { Authorization: "Bearer caller-supplied" },
        }),
      );

      expect(sent?.get("Authorization")).toBe("Bearer caller-supplied");
    });

    it("replays a Request-shaped POST body on the retry after refreshing", async () => {
      const bodies: string[] = [];
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: async (input, init) => {
          if (urlOf(input) !== `${ISSUER}/api/items`) {
            return await fixture.fetchImpl(input, init);
          }
          bodies.push(await new Request(input, init).text());
          if (bodies.length === 1) {
            return new Response(null, {
              status: 401,
              headers: {
                "WWW-Authenticate": 'Bearer error="invalid_token"',
              },
            });
          }
          return new Response(JSON.stringify({ ok: true }), { status: 200 });
        },
      });

      const begin = await client.login();
      await client.handleAuthorizationCallback(
        new URL(await performAuthorizeRedirect(fixture.authServer, begin.url))
          .searchParams,
      );

      const res = await client.fetch(
        new Request(`${ISSUER}/api/items`, {
          method: "POST",
          body: JSON.stringify({ name: "widget" }),
          headers: { "content-type": "application/json" },
        }),
      );

      expect(res.status).toBe(200);
      expect(bodies).toStrictEqual([
        JSON.stringify({ name: "widget" }),
        JSON.stringify({ name: "widget" }),
      ]);
    });

    it("rejects when the retry itself fails rather than reporting the stale 401", async () => {
      let apiCalls = 0;
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: (input, init) => {
          if (urlOf(input) !== `${ISSUER}/api/me`) {
            return fixture.fetchImpl(input, init);
          }
          apiCalls++;
          if (apiCalls === 1) {
            return Promise.resolve(
              new Response(null, {
                status: 401,
                headers: {
                  "WWW-Authenticate": 'Bearer error="invalid_token"',
                },
              }),
            );
          }
          return Promise.reject(new TypeError("network down"));
        },
      });

      const begin = await client.login();
      await client.handleAuthorizationCallback(
        new URL(await performAuthorizeRedirect(fixture.authServer, begin.url))
          .searchParams,
      );

      await rejection(
        () => client.fetch(`${ISSUER}/api/me`),
        TypeError,
        "network down",
      );
    });

    it("reports the original 401 when no new token can be minted", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: () =>
          Promise.resolve(
            new Response(null, {
              status: 401,
              headers: {
                "WWW-Authenticate": 'Bearer error="invalid_token"',
              },
            }),
          ),
      });

      const res = await client.fetch(`${ISSUER}/api/me`);
      expect(res.status).toBe(401);
    });
  });

  describe("session state", () => {
    it("reports signed out before any token is stored", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
      });
      expect(await client.getSession()).toStrictEqual({
        isAuthenticated: false,
        user: null,
        sessionExpiresIn: null,
        logoutUrl: null,
      });
    });

    it("reports authenticated from a stored token even with no id_token or userinfo", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
      });
      await client.getClientCredentialsToken({ scope: "read" });

      const session = await client.getSession();
      expect(session.isAuthenticated).toBe(true);
      expect(session.user).toBe(null);
      expect(session.logoutUrl).toBe(null);
      expect(typeof session.sessionExpiresIn).toBe("number");
    });

    it("renewSession rotates the token and reports the fresh session", async () => {
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const begin = await client.login();
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );
      const { tokens } = await client.handleAuthorizationCallback(
        new URL(callback).searchParams,
      );

      const session = await client.renewSession();
      expect(session.isAuthenticated).toBe(true);
      expect(
        (await client.getAccessToken()) === tokens.accessToken,
        "renewSession must leave a rotated access token behind",
      ).toBe(false);
    });

    it("reports signed out for an expired token with nothing to revive it", async () => {
      const store = new MemoryTokenStorage();
      await store.set({
        accessToken: new Secret("at-stale"),
        tokenType: "Bearer",
        accessTokenExpiresAt: Date.now() - 1_000,
      });
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: store,
        fetch: fixture.fetchImpl,
      });
      expect((await client.getSession()).isAuthenticated).toBe(false);
    });

    it("reports signed in for an expired token a refresh token can revive", async () => {
      const tokens = new MemoryTokenStorage();
      await tokens.set({
        accessToken: new Secret("at-stale"),
        tokenType: "Bearer",
        accessTokenExpiresAt: Date.now() - 1_000,
      });
      const refresh = new MemoryRefreshTokenStorage();
      await refresh.set(new Secret("rt-live"));
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: tokens,
        refreshTokenStorage: refresh,
        fetch: fixture.fetchImpl,
      });
      const session = await client.getSession();
      expect(session.isAuthenticated).toBe(true);
      expect(session.sessionExpiresIn).toBe(0);
    });

    it("reports signed in after a reload when only the refresh token survived, and renews from it", async () => {
      const refresh = new MemoryRefreshTokenStorage();
      const beforeReload = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: refresh,
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const begin = await beforeReload.login();
      const { tokens } = await beforeReload.handleAuthorizationCallback(
        new URL(await performAuthorizeRedirect(fixture.authServer, begin.url))
          .searchParams,
      );

      const afterReload = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: new MemoryTokenStorage(),
        refreshTokenStorage: refresh,
        fetch: fixture.fetchImpl,
      });
      expect(await afterReload.getSession()).toStrictEqual({
        isAuthenticated: true,
        user: null,
        sessionExpiresIn: 0,
        logoutUrl: null,
      });

      const renewed = await afterReload.renewSession();
      expect(renewed.isAuthenticated).toBe(true);
      expect(renewed.sessionExpiresIn).toBeGreaterThan(0);
      const accessToken = await afterReload.getAccessToken();
      expect(accessToken).not.toBe("");
      expect(accessToken).not.toBe(tokens.accessToken);
    });

    it("reports signed out with no token bundle and no stored refresh token", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: new MemoryTokenStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        fetch: fixture.fetchImpl,
      });
      expect((await client.getSession()).isAuthenticated).toBe(false);
    });

    it("reports signed out for a bundle with an empty accessToken", async () => {
      const store = new MemoryTokenStorage();
      await store.set({ accessToken: new Secret(""), tokenType: "Bearer" });
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: store,
        fetch: fixture.fetchImpl,
      });
      expect((await client.getSession()).isAuthenticated).toBe(false);
    });

    it("reports signed out and emits error rather than rejecting on a broken id_token", async () => {
      const store = new MemoryTokenStorage();
      await store.set({
        accessToken: new Secret("at-ok"),
        tokenType: "Bearer",
        accessTokenExpiresAt: Date.now() + 3600_000,
        idToken: new Secret("not-a-jwt"),
      });
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: store,
        fetch: fixture.fetchImpl,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((event) => events.push(event));

      const session = await client.getSession();
      expect(session.isAuthenticated).toBe(false);
      expect(events.filter((e) => e.type === "error").length).toBe(1);
    });

    it("stays quiet about a transport failure during a background renew", async () => {
      const refresh = new MemoryRefreshTokenStorage();
      await refresh.set(new Secret("rt-live"));
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        refreshTokenStorage: refresh,
        fetch: (() => Promise.reject(new TypeError("offline"))) as typeof fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((event) => events.push(event));

      await client.renewSession();
      expect(
        events,
        "a blip on a background timer must not paint a user-visible error",
      ).toStrictEqual([]);

      await rejection(() => client.refresh(), TemporarilyUnavailableError);
      expect(
        events.map((event) => event.type),
        "an explicit refresh still reports the same failure",
      ).toStrictEqual(["error"]);
    });

    it("stays quiet when a background renew cannot resolve the user either", async () => {
      const tokens = new MemoryTokenStorage();
      await tokens.set({
        accessToken: new Secret("at-ok"),
        tokenType: "Bearer",
        accessTokenExpiresAt: Date.now() + 3600_000,
        idToken: new Secret("not-a-jwt"),
      });
      const refresh = new MemoryRefreshTokenStorage();
      await refresh.set(new Secret("rt-live"));
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        tokenStorage: tokens,
        refreshTokenStorage: refresh,
        fetch: (() => Promise.reject(new TypeError("offline"))) as typeof fetch,
      });
      const events: OAuth2ClientEvent[] = [];
      client.subscribe((event) => events.push(event));

      await client.renewSession();
      expect(
        events,
        "the whole background path owes no error event, probe included",
      ).toStrictEqual([]);

      await client.getSession();
      expect(
        events.map((event) => event.type),
        "a foreground probe still reports the same failure",
      ).toStrictEqual(["error"]);
    });

    it("is a documented no-op for a client_credentials-only client", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
      });
      const before = await client.getClientCredentialsToken({ scope: "read" });

      const session = await client.renewSession();
      expect(
        session.isAuthenticated,
        "the still-valid token keeps the session alive",
      ).toBe(true);
      expect(
        await client.getAccessToken(),
        "renewSession never re-runs the grant; that would swap identities",
      ).toBe(before.accessToken);
    });

    it("renewSession reports signed out when the refresh token is dead", async () => {
      const refreshStore = new MemoryRefreshTokenStorage();
      await refreshStore.set(new Secret("bogus-refresh"));
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
        fetch: fixture.fetchImpl,
        refreshTokenStorage: refreshStore,
      });

      const events: OAuth2ClientEvent[] = [];
      client.subscribe((event) => events.push(event));

      const session = await client.renewSession();
      expect(
        session.isAuthenticated,
        "renewSession must not reject; it reports what the failure left",
      ).toBe(false);
      expect(
        events.some(
          (event) =>
            event.type === "logged_out" && event.reason === "invalid_grant",
        ),
      ).toStrictEqual(true);
    });
  });

  describe("decodeIdToken", () => {
    it("decodes a JWT payload without verifying signature", () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
      });
      const payload = { sub: "user-1", name: "Demo" };
      const encoded = [
        base64urlEncode(
          new TextEncoder().encode(
            JSON.stringify({
              alg: "none",
            }),
          ),
        ),
        base64urlEncode(new TextEncoder().encode(JSON.stringify(payload))),
        "signature",
      ].join(".");
      const decoded = client.decodeIdToken(encoded);
      expect(decoded).toStrictEqual(payload);
    });

    it("decodes an unpadded payload segment", () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
      });
      const payload = { sub: "123" };
      const segment = base64urlEncode(
        new TextEncoder().encode(JSON.stringify(payload)),
      );
      expect(segment.length % 4).toStrictEqual(2);
      expect(client.decodeIdToken(`header.${segment}.sig`)).toStrictEqual(
        payload,
      );
    });

    it("decodes non-ASCII claims as UTF-8 (not Latin-1)", () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL },
      });
      const payload = { sub: "user-1", name: "José Müller 日本語" };
      const claims = base64urlEncode(
        new TextEncoder().encode(JSON.stringify(payload)),
      );
      expect(client.decodeIdToken(`header.${claims}.sig`)).toStrictEqual(
        payload,
      );
    });
  });

  describe("default auth-request storage", () => {
    it("keeps a pending authorization readable by the next page load in a browser", async () => {
      const { storage, entries } = fakeSessionStorage();
      using _browser = simulateBrowser(storage);

      const options = {
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      };

      const before = new DirectClient(options);
      const begin = await before.login({ returnTo: "/dashboard" });
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );

      expect(entries.size).toBe(1);

      const afterNavigation = new DirectClient(options);
      const result = await afterNavigation.handleAuthorizationCallback(
        new URL(callback).searchParams,
      );
      expect(result.returnTo).toBe("/dashboard");
    });

    it("refreshes in a browser without a refreshTokenStorage", async () => {
      const { storage } = fakeSessionStorage();
      using _browser = simulateBrowser(storage);
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });

      const begin = await client.login();
      const { tokens } = await client.handleAuthorizationCallback(
        new URL(await performAuthorizeRedirect(fixture.authServer, begin.url))
          .searchParams,
      );

      const refreshed = await client.refresh();
      expect(refreshed).not.toBe(tokens.accessToken);
    });
  });

  describe("storage outside a browser", () => {
    const MISSING_AUTH_REQUEST_STORAGE = new TypeError(
      "DirectClient requires options.authRequestStorage outside a browser " +
        "to start or complete a sign-in. Pass an AuthRequestStorage over " +
        "storage every instance shares, pass one to login() and " +
        "exchangeAuthorizationCode() for each call, or pass " +
        "MemoryAuthRequestStorage for a single process, tests and local " +
        "development.",
    );
    const MISSING_REFRESH_TOKEN_STORAGE = new TypeError(
      "DirectClient requires options.refreshTokenStorage outside a browser " +
        "to keep the refresh token a sign-in returns. Pass a " +
        "RefreshTokenStorage over storage that outlives the process, such " +
        "as a database or the operating system's keychain, or " +
        "MemoryRefreshTokenStorage for a single process, tests and local " +
        "development. Client-credentials use needs neither.",
    );

    function countingFetch(): {
      fetch: typeof globalThis.fetch;
      urls: string[];
    } {
      const urls: string[] = [];
      return {
        urls,
        fetch: (input, init) => {
          urls.push(urlOf(input));
          return fixture.fetchImpl(input, init);
        },
      };
    }

    it("refuses to start a sign-in without authRequestStorage, before any request", async () => {
      const { fetch, urls } = countingFetch();
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        issuer: ISSUER,
        fetch,
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
      });

      await expect(client.login()).rejects.toThrow(
        MISSING_AUTH_REQUEST_STORAGE,
      );
      expect(urls).toStrictEqual([]);
    });

    it("ignores a sessionStorage global when there is no document", async () => {
      const { storage, entries } = fakeSessionStorage();
      using _restore = {
        [Symbol.dispose]: defineGlobal("sessionStorage", storage),
      };
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });

      await expect(client.login()).rejects.toThrow(
        MISSING_AUTH_REQUEST_STORAGE,
      );
      expect(entries.size).toBe(0);
    });

    it("refuses to exchange a code without authRequestStorage", async () => {
      const { fetch, urls } = countingFetch();
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch,
      });

      await expect(
        client.exchangeAuthorizationCode("code", "state"),
      ).rejects.toThrow(MISSING_AUTH_REQUEST_STORAGE);
      expect(urls).toStrictEqual([]);
    });

    it("signs in with per-call authRequestStorage and no client storage", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
      });
      const perRequest = new MemoryAuthRequestStorage();

      const begin = await client.login({
        returnTo: "/home",
        authRequestStorage: perRequest,
      });
      const callback = new URL(
        await performAuthorizeRedirect(fixture.authServer, begin.url),
      );
      const result = await client.exchangeAuthorizationCode(
        callback.searchParams.get("code")!,
        begin.state,
        { authRequestStorage: perRequest },
      );

      expect(result.returnTo).toBe("/home");
      expect(typeof result.refreshToken?.expose()).toBe("string");
    });

    it("refuses to complete a sign-in without refreshTokenStorage, leaving the pending request unclaimed", async () => {
      const authRequestStorage = new MemoryAuthRequestStorage();
      const starter = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
        authRequestStorage,
      });
      const begin = await starter.login();
      const callback = await performAuthorizeRedirect(
        fixture.authServer,
        begin.url,
      );
      const { fetch, urls } = countingFetch();
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch,
        authRequestStorage,
      });

      await expect(
        client.handleAuthorizationCallback(new URL(callback).searchParams),
      ).rejects.toThrow(MISSING_REFRESH_TOKEN_STORAGE);
      expect(urls).toStrictEqual([]);
      expect(authRequestStorage.get(begin.state)).not.toBe(null);
    });

    it("refuses a device authorization without refreshTokenStorage, before any request", async () => {
      const { fetch, urls } = countingFetch();
      const client = new DirectClient({
        clientId: testPublicClient.id,
        endpoints: { token: TOKEN_URL, deviceAuthorization: DEVICE_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch,
      });

      await expect(client.startDeviceAuthorization()).rejects.toThrow(
        MISSING_REFRESH_TOKEN_STORAGE,
      );
      await expect(client.pollDeviceToken("device-code")).rejects.toThrow(
        MISSING_REFRESH_TOKEN_STORAGE,
      );
      expect(urls).toStrictEqual([]);
    });

    it("completes a sign-in and refreshes with explicit storage", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
        idTokenKeys: { keys: [] },
        expectedIssuer: "https://auth.example.com",
        fetch: fixture.fetchImpl,
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
      });

      const begin = await client.login({ returnTo: "/dashboard" });
      const result = await client.handleAuthorizationCallback(
        new URL(await performAuthorizeRedirect(fixture.authServer, begin.url))
          .searchParams,
      );

      expect(result.returnTo).toBe("/dashboard");
      expect(await client.refresh()).not.toBe(result.tokens.accessToken);
    });

    it("runs client credentials with neither storage", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
        fetch: fixture.fetchImpl,
      });

      const tokens = await client.getClientCredentialsToken({ scope: "read" });

      expect(await client.getAccessToken()).toBe(tokens.accessToken);
      expect((await client.getSession()).isAuthenticated).toBe(true);
      expect((await client.renewSession()).isAuthenticated).toBe(true);
      await expect(client.refresh()).rejects.toThrow(
        new InvalidGrantError("no refresh token available"),
      );
      expect(await client.logout()).toStrictEqual({});
      expect((await client.getSession()).isAuthenticated).toBe(false);
    });

    it("drops a refresh token a client-credentials response carries when there is no storage", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: () =>
          Promise.resolve(
            Response.json({
              access_token: "machine-token",
              token_type: "Bearer",
              expires_in: 3600,
              refresh_token: "unexpected",
            }),
          ),
      });

      const tokens = await client.getClientCredentialsToken();

      expect(tokens.accessToken.expose()).toBe("machine-token");
      await expect(client.refresh()).rejects.toThrow(
        new InvalidGrantError("no refresh token available"),
      );
    });
  });

  describe("discovery", () => {
    it("fetches and caches metadata on first endpoint need", async () => {
      const client = new DirectClient({
        clientId: testPublicClient.id,
        issuer: ISSUER,
        fetch: fixture.fetchImpl,
      });
      const meta = await client.discover();
      expect(meta.issuer).toBe(ISSUER);
      expect(meta.token_endpoint).toBe(TOKEN_URL);

      let fetchCount = 0;
      const spyClient = new DirectClient({
        clientId: testPublicClient.id,
        issuer: ISSUER,
        fetch: (input, init) => {
          fetchCount++;
          return fixture.fetchImpl(input, init);
        },
      });
      await spyClient.discover();
      await spyClient.discover();
      expect(fetchCount).toBe(1);
    });

    it("resolves the introspection endpoint from discovery (introspection_endpoint, M2)", async () => {
      const client = new DirectClient({
        clientId: testClient.id,
        clientSecret: CLIENT_SECRET,
        issuer: ISSUER,
        fetch: fixture.fetchImpl,
      });
      const { accessToken } = await client.getClientCredentialsToken();
      const result = await client.introspect(accessToken.expose());
      expect(result.active).toBe(true);
    });

    it("maps userinfo_endpoint and end_session_endpoint, and logout uses end-session (C1)", async () => {
      const USERINFO_URL = `${ISSUER}/userinfo`;
      const END_SESSION_URL = `${ISSUER}/logout`;
      const metadataFetch: typeof fetch = (input) => {
        if (urlOf(input) === METADATA_URL) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                issuer: ISSUER,
                token_endpoint: TOKEN_URL,
                introspection_endpoint: INTROSPECT_URL,
                userinfo_endpoint: USERINFO_URL,
                end_session_endpoint: END_SESSION_URL,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        return Promise.resolve(new Response(null, { status: 404 }));
      };

      const client = new DirectClient({
        clientId: testPublicClient.id,
        issuer: ISSUER,
        fetch: metadataFetch,
      });

      const meta = await client.discover();
      expect(meta.userinfo_endpoint).toBe(USERINFO_URL);
      expect(meta.end_session_endpoint).toBe(END_SESSION_URL);

      const { url } = await client.logout({
        returnTo: "https://app.example/bye",
      });
      expect(typeof url).toStrictEqual("string");
      const logoutUrl = new URL(url!);
      expect(`${logoutUrl.origin}${logoutUrl.pathname}`).toBe(END_SESSION_URL);
      expect(logoutUrl.searchParams.get("post_logout_redirect_uri")).toBe(
        "https://app.example/bye",
      );
    });

    it("falls back to .well-known/openid-configuration when oauth-authorization-server 404s", async () => {
      const OIDC_METADATA_URL = `${ISSUER}/.well-known/openid-configuration`;
      let triedOAuth = false;
      const fetchImpl: typeof fetch = (input) => {
        const url = urlOf(input);
        if (url === METADATA_URL) {
          triedOAuth = true;
          return Promise.resolve(new Response(null, { status: 404 }));
        }
        if (url === OIDC_METADATA_URL) {
          return Promise.resolve(
            new Response(
              JSON.stringify({ issuer: ISSUER, token_endpoint: TOKEN_URL }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        return Promise.resolve(new Response(null, { status: 404 }));
      };
      const client = new DirectClient({
        clientId: testPublicClient.id,
        issuer: ISSUER,
        fetch: fetchImpl,
      });
      const meta = await client.discover();
      expect(triedOAuth).toBe(true);
      expect(meta.token_endpoint).toBe(TOKEN_URL);
    });

    it("getUser falls back to the discovered userinfo endpoint (C1 mapping)", async () => {
      const USERINFO_URL = `${ISSUER}/userinfo`;
      const claims = { sub: "u-1", name: "Alice" };
      let userinfoBearer: string | null = null;
      const json = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "content-type": "application/json" },
        });
      const fetchImpl: typeof fetch = (input, init) => {
        const url = urlOf(input);
        if (url === METADATA_URL) {
          return Promise.resolve(
            json({
              issuer: ISSUER,
              authorization_endpoint: AUTHORIZE_URL,
              token_endpoint: TOKEN_URL,
              userinfo_endpoint: USERINFO_URL,
            }),
          );
        }
        if (url === TOKEN_URL) {
          return Promise.resolve(
            json({
              access_token: "at-userinfo",
              token_type: "Bearer",
              expires_in: 3600,
            }),
          );
        }
        if (url.startsWith(USERINFO_URL)) {
          userinfoBearer = new Headers(init?.headers).get("authorization");
          return Promise.resolve(json(claims));
        }
        return Promise.resolve(new Response(null, { status: 404 }));
      };

      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: testPublicClient.id,
        redirectUri: REDIRECT_URI,
        issuer: ISSUER,
        fetch: fetchImpl,
      });

      const begin = await client.login();
      const state = new URL(begin.url).searchParams.get("state")!;
      await client.handleAuthorizationCallback(
        new URL(`${REDIRECT_URI}?code=abc&state=${state}`).searchParams,
      );

      const user = await client.getUser();
      expect(user).toStrictEqual(claims);
      expect(userinfoBearer ?? "").toContain("Bearer at-userinfo");
    });
  });

  describe("localAuthServerFetch", () => {
    it("dispatches POST /token to handleTokenRequest", async () => {
      const f = fixture.fetchImpl;
      const res = await f(TOKEN_URL, {
        method: "POST",
        headers: {
          Authorization: `Basic ${btoa(`${testClient.id}:${CLIENT_SECRET}`)}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ grant_type: "client_credentials" }),
      });
      expect(res.status).toBe(200);
    });

    it("serves metadata at the .well-known path", async () => {
      const f = fixture.fetchImpl;
      const res = await f(METADATA_URL);
      expect(res.status).toBe(200);
      const meta = await res.json();
      expect(meta.issuer).toBe(ISSUER);
    });

    it("throws on unmapped paths", async () => {
      const f = fixture.fetchImpl;
      await rejection(() => f(`${ISSUER}/unknown`), Error, "no handler");
    });
  });
});

function respondingWith(response: () => Response): {
  fetch: typeof fetch;
  calls: string[];
} {
  const calls: string[] = [];
  const fetchImpl = ((input: RequestInfo | URL) => {
    calls.push(urlOf(input));
    return Promise.resolve(response());
  }) as typeof fetch;
  return { fetch: fetchImpl, calls };
}

function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function publicClient(fetchImpl: typeof fetch): DirectClient {
  return new DirectClient({
    clientId: "spa",
    endpoints: {
      token: TOKEN_URL,
      revocation: REVOKE_URL,
      userInfo: `${ISSUER}/userinfo`,
      deviceAuthorization: DEVICE_URL,
    },
    idTokenKeys: { keys: [] },
    expectedIssuer: "https://auth.example.com",
    fetch: fetchImpl,
    refreshTokenStorage: seededRefreshStore(),
  });
}

function seededRefreshStore(): MemoryRefreshTokenStorage {
  const store = new MemoryRefreshTokenStorage();
  store.set(new Secret("rt-seed"));
  return store;
}

describe("DirectClient response hardening", () => {
  it("refuses an expires_in that is not a non-negative integer (RFC 6749 §5.1)", async () => {
    for (const expiresIn of [
      "soon",
      "",
      -60,
      3600.5,
      true,
      [],
      {},
      null,
      1e306,
      "3600",
      "1e3",
      "Infinity",
    ]) {
      const client = new DirectClient({
        clientId: "spa",
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: respondingWith(() =>
          jsonResponse({
            access_token: "at-1",
            token_type: "Bearer",
            expires_in: expiresIn,
          }),
        ).fetch,
      });
      const error = await rejection(
        () => client.getClientCredentialsToken(),
        ServerError,
      );
      expect(error.message, JSON.stringify(expiresIn)).toContain(
        '"expires_in"',
      );
    }
  });

  it("treats an expires_in of 0 as already expired and counts whole seconds otherwise", async () => {
    const issued = async (expiresIn: number) => {
      const client = new DirectClient({
        clientId: "spa",
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: respondingWith(() =>
          jsonResponse({
            access_token: "at-1",
            token_type: "Bearer",
            expires_in: expiresIn,
          }),
        ).fetch,
      });
      return (await client.getClientCredentialsToken()).accessTokenExpiresAt;
    };
    const before = Date.now();
    const expired = await issued(0);
    expect(expired).toBeGreaterThanOrEqual(before);
    expect(expired).toBeLessThanOrEqual(Date.now());
    const expiresAt = await issued(3600);
    expect(expiresAt).toBeGreaterThanOrEqual(before + 3_600_000);
    expect(expiresAt).toBeLessThanOrEqual(Date.now() + 3_600_000);
  });

  it("refuses a non-string scope and an empty or non-string refresh_token", async () => {
    for (const extra of [
      { scope: ["read"] },
      { scope: null },
      { refresh_token: "" },
      { refresh_token: 7 },
    ]) {
      const client = new DirectClient({
        clientId: "spa",
        clientSecret: CLIENT_SECRET,
        endpoints: { token: TOKEN_URL },
        fetch: respondingWith(() =>
          jsonResponse({
            access_token: "at-1",
            token_type: "Bearer",
            ...extra,
          }),
        ).fetch,
      });
      const error = await rejection(
        () => client.getClientCredentialsToken(),
        ServerError,
      );
      expect(error.message, JSON.stringify(extra)).toContain(
        `"${Object.keys(extra)[0]}"`,
      );
    }
  });

  it("refuses an HTML page where a token response was required", async () => {
    const client = publicClient(
      respondingWith(
        () =>
          new Response("<!doctype html><h1>Gateway</h1>", {
            status: 200,
            headers: { "Content-Type": "text/html" },
          }),
      ).fetch,
    );
    const error = await rejection(() => client.refresh(), ServerError);
    expect(error.message).toContain("text/html");
    expect(error.message).toContain("not valid JSON");
  });

  it("refuses JSON that is not an object", async () => {
    const client = publicClient(
      respondingWith(() => jsonResponse([1, 2])).fetch,
    );
    const error = await rejection(() => client.refresh(), ServerError);
    expect(error.message).toContain("a JSON array");
  });

  it("refuses a 200 that reports an error alongside a token (RFC 6749 §5.2)", async () => {
    const client = publicClient(
      respondingWith(() =>
        jsonResponse({ error: "invalid_grant", access_token: "at-decoy" }),
      ).fetch,
    );
    await rejection(() => client.refresh(), InvalidGrantError);
  });

  it("refuses a 200 carrying no access_token rather than persisting one", async () => {
    const tokens = new MemoryTokenStorage();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL },
      tokenStorage: tokens,
      refreshTokenStorage: seededRefreshStore(),
      fetch: respondingWith(() => jsonResponse({ token_type: "Bearer" })).fetch,
    });
    const error = await rejection(() => client.refresh(), ServerError);
    expect(error.message).toContain('no "access_token"');
    expect(
      await tokens.get(),
      "a response with no access_token must leave nothing persisted",
    ).toBe(null);
  });

  it("refuses to replay a credentialed POST at a redirect target", async () => {
    const sink = respondingWith(
      () =>
        new Response(null, {
          status: 307,
          headers: { Location: "https://attacker.example/token" },
        }),
    );
    const client = publicClient(sink.fetch);
    const error = await rejection(() => client.refresh(), ServerError);
    expect(error.message).toContain("refuses to follow");
    expect(
      sink.calls,
      "the redirect target must never receive the refresh token",
    ).toStrictEqual([TOKEN_URL]);
  });

  it("refuses a token response larger than the byte cap", async () => {
    const oversized = "x".repeat(MAX_RESPONSE_BYTES + 1);
    const client = publicClient(
      respondingWith(
        () =>
          new Response(JSON.stringify({ access_token: oversized }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
      ).fetch,
    );
    const error = await rejection(() => client.refresh(), ServerError);
    expect(error.message).toContain("exceeded");
  });

  it("accepts a token response exactly at the byte cap", async () => {
    const padding = "y".repeat(
      MAX_RESPONSE_BYTES - JSON.stringify({ access_token: "" }).length,
    );
    const body = JSON.stringify({ access_token: padding });
    expect(new TextEncoder().encode(body).byteLength).toBe(MAX_RESPONSE_BYTES);
    const client = publicClient(
      respondingWith(
        () =>
          new Response(body, {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
      ).fetch,
    );
    expect((await client.refresh())?.expose()).toBe(padding);
  });

  it("still reads the OAuth2 code out of an oversized error body", async () => {
    const filler = "z".repeat(MAX_RESPONSE_BYTES);
    const client = publicClient(
      respondingWith(
        () =>
          new Response(
            JSON.stringify({
              error: "invalid_grant",
              error_description: filler,
            }),
            { status: 400, headers: { "Content-Type": "application/json" } },
          ),
      ).fetch,
    );
    const events: OAuth2ClientEvent[] = [];
    client.subscribe((event) => events.push(event));

    await rejection(() => client.refresh(), InvalidGrantError);
    expect(
      events.some(
        (event) =>
          event.type === "logged_out" && event.reason === "invalid_grant",
      ),
      "a dead grant must be recognised even when the body arrives oversized",
    ).toStrictEqual(true);
  });

  it("caps a hostile error_description instead of echoing it whole", async () => {
    const client = publicClient(
      respondingWith(() =>
        jsonResponse(
          {
            error: "invalid_grant",
            error_description: `${"A".repeat(50_000)}\nX\u001b[31m`,
          },
          400,
        ),
      ).fetch,
    );
    const error = await rejection(() => client.refresh(), InvalidGrantError);
    assert(
      error.message.length <= 200,
      `expected a capped message, got ${error.message.length} chars`,
    );
    // oxlint-disable-next-line no-control-regex
    expect(/[\u0000-\u001f]/.test(error.message)).toStrictEqual(false);
  });

  it("gives up on an endpoint that never answers", async () => {
    using timeouts = controlTimeouts();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL },
      refreshTokenStorage: seededRefreshStore(),
      fetch: ((_input: RequestInfo | URL, init?: RequestInit) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => {
            reject(init.signal!.reason);
          });
        })) as typeof fetch,
    });
    const pending = rejection(
      () => client.refresh(),
      TemporarilyUnavailableError,
    );
    await timeouts.expireOnceRequested(1);
    const error = await pending;

    expect(timeouts.requested).toStrictEqual([REQUEST_TIMEOUT_MS]);
    expect(error.message).toContain("timed out");
  });

  it("hardens the introspection endpoint like every other call", async () => {
    const sink = respondingWith(
      () =>
        new Response(null, {
          status: 307,
          headers: { Location: "https://attacker.example/introspect" },
        }),
    );
    const client = new DirectClient({
      clientId: "svc",
      clientSecret: "s3cret",
      endpoints: { token: TOKEN_URL, introspection: INTROSPECT_URL },
      fetch: sink.fetch,
    });
    const error = await rejection(
      () => client.introspect("at-probe"),
      ServerError,
    );
    expect(error.message).toContain("refuses to follow");
    expect(
      sink.calls,
      "the redirect target must never receive the introspected token",
    ).toStrictEqual([INTROSPECT_URL]);
  });

  it("refuses an HTML introspection response", async () => {
    const client = new DirectClient({
      clientId: "svc",
      clientSecret: "s3cret",
      endpoints: { token: TOKEN_URL, introspection: INTROSPECT_URL },
      fetch: respondingWith(
        () =>
          new Response("<html>nope</html>", {
            status: 200,
            headers: { "Content-Type": "text/html" },
          }),
      ).fetch,
    });
    await rejection(
      () => client.introspect("at-probe"),
      ServerError,
      "not valid JSON",
    );
  });

  it("reports an unreachable endpoint as temporarily unavailable, caused by the transport failure", async () => {
    const refused = new TypeError("connection refused");
    const client = publicClient((() =>
      Promise.reject(refused)) as typeof fetch);
    const error = await rejection(
      () => client.refresh(),
      TemporarilyUnavailableError,
    );
    expect(error.message).toContain("could not reach the token endpoint");
    expect(error.cause).toBe(refused);
  });

  it("refuses a device authorization response with no device_code", async () => {
    const client = publicClient(
      respondingWith(() => jsonResponse({ user_code: "ABCD" })).fetch,
    );
    const error = await rejection(
      () => client.startDeviceAuthorization(),
      ServerError,
    );
    expect(error.message).toContain('no "device_code"');
  });

  it("refuses to replay a revocation at a redirect target", async () => {
    const sink = respondingWith(
      () =>
        new Response(null, {
          status: 302,
          headers: { Location: "https://attacker.example/revoke" },
        }),
    );
    const client = publicClient(sink.fetch);
    await rejection(() => client.revoke("rt-seed"), ServerError);
    expect(sink.calls).toStrictEqual([REVOKE_URL]);
  });

  it("reports a token response that stalls past the deadline as temporarily unavailable", async () => {
    using timeouts = controlTimeouts();
    await using endpoint = await serveStalledBody('{"access_token":"at-');
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: endpoint.url },
      refreshTokenStorage: seededRefreshStore(),
    });
    let settled = false;
    const pending = rejection(() => client.refresh()).finally(() => {
      settled = true;
    });
    await vi.waitFor(() => expect(endpoint.requests).toBe(1));
    expect(settled, "the call must not end before the deadline").toBe(false);
    await timeouts.expireOnceRequested(1);
    const error = await pending;

    expect(timeouts.requested).toStrictEqual([REQUEST_TIMEOUT_MS]);
    assert(
      error instanceof TemporarilyUnavailableError,
      `expected a TemporarilyUnavailableError, got ${error}`,
    );
  });

  it("refuses an HTML userinfo response", async () => {
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, userInfo: `${ISSUER}/userinfo` },
      tokenStorage: seededTokenStore(),
      fetch: respondingWith(
        () =>
          new Response("<html>nope</html>", {
            status: 200,
            headers: { "Content-Type": "text/html" },
          }),
      ).fetch,
    });
    const error = await rejection(() => client.getUserInfo(), ServerError);
    expect(error.message).toContain("not valid JSON");
  });

  it("refuses a userinfo response whose sub is not the stored ID token's", async () => {
    const idToken = [
      base64urlEncode(new TextEncoder().encode('{"alg":"none"}')),
      base64urlEncode(new TextEncoder().encode('{"sub":"user-1"}')),
      "",
    ].join(".");
    const clientAnswering = (sub: string) => {
      const tokenStorage = new MemoryTokenStorage();
      tokenStorage.set({
        accessToken: new Secret("at-seed"),
        tokenType: "Bearer",
        accessTokenExpiresAt: Date.now() + 3600_000,
        idToken: new Secret(idToken),
      });
      return new DirectClient({
        clientId: "spa",
        endpoints: { token: TOKEN_URL, userInfo: `${ISSUER}/userinfo` },
        tokenStorage,
        fetch: respondingWith(() => Response.json({ sub, name: "Ada" })).fetch,
      });
    };
    const error = await rejection(
      () => clientAnswering("user-2").getUserInfo(),
      ServerError,
    );
    expect(error.message).toContain("does not match the ID token");
    expect(await clientAnswering("user-1").getUserInfo()).toStrictEqual({
      sub: "user-1",
      name: "Ada",
    });
  });
});

function seededTokenStore(): MemoryTokenStorage {
  const store = new MemoryTokenStorage();
  store.set({
    accessToken: new Secret("at-seed"),
    tokenType: "Bearer",
    accessTokenExpiresAt: Date.now() + 3600_000,
  });
  return store;
}

describe("DirectClient unavailable endpoints", () => {
  it("reports every call whose response headers never arrive as temporarily unavailable, caused by the timeout", async () => {
    using timeouts = controlTimeouts();
    await using endpoint = await serveNoHeaders();
    const confidential = new DirectClient({
      clientId: "svc",
      clientSecret: CLIENT_SECRET,
      endpoints: {
        token: `${endpoint.url}token`,
        introspection: `${endpoint.url}introspect`,
        revocation: `${endpoint.url}revoke`,
        userInfo: `${endpoint.url}userinfo`,
        deviceAuthorization: `${endpoint.url}device_authorization`,
      },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      tokenStorage: seededTokenStore(),
      refreshTokenStorage: seededRefreshStore(),
    });
    const discovering = new DirectClient({
      clientId: "spa",
      issuer: endpoint.url,
    });
    const calls: Record<string, () => Promise<unknown>> = {
      discover: () => discovering.discover(),
      refresh: () => confidential.refresh(),
      exchangeRefreshToken: () => confidential.exchangeRefreshToken("rt"),
      getClientCredentialsToken: () => confidential.getClientCredentialsToken(),
      startDeviceAuthorization: () => confidential.startDeviceAuthorization(),
      pollDeviceToken: () =>
        confidential.pollDeviceToken("device-code", { interval: 1 }),
      introspect: () => confidential.introspect("at-probe"),
      revoke: () => confidential.revoke("rt-seed"),
      getUserInfo: () => confidential.getUserInfo(),
    };
    const pending = Promise.all(
      Object.entries(calls).map(async ([name, call]) => {
        try {
          await call();
          return { name, error: undefined as unknown };
        } catch (error) {
          return { name, error };
        }
      }),
    );
    const callCount = Object.keys(calls).length;
    await vi.waitFor(() => expect(endpoint.requests).toBe(callCount));
    await timeouts.expireOnceRequested(callCount);
    await timeouts.expireOnceRequested(callCount + 1);
    const outcomes = await pending;

    expect(
      timeouts.requested,
      "every request, including discovery's fallback path, is bounded by the request timeout",
    ).toStrictEqual(Array(callCount + 1).fill(REQUEST_TIMEOUT_MS));
    for (const { name, error } of outcomes) {
      assert(
        error instanceof TemporarilyUnavailableError,
        `${name}: expected a TemporarilyUnavailableError, got ${error}`,
      );
      assert(
        error.cause instanceof DOMException &&
          error.cause.name === "TimeoutError",
        `${name}: expected the deadline's TimeoutError as the cause, got ${error.cause}`,
      );
    }
  });
});

describe("DirectClient logout", () => {
  it("revokes the refresh token, clears state, and emits logged_out", async () => {
    const revoked: string[] = [];
    const tokens = seededTokenStore();
    const refresh = seededRefreshStore();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
      tokenStorage: tokens,
      refreshTokenStorage: refresh,
      fetch: ((_input: RequestInfo | URL, init?: RequestInit) => {
        revoked.push(
          String(new URLSearchParams(init?.body as string).get("token")),
        );
        return Promise.resolve(new Response(null, { status: 200 }));
      }) as typeof fetch,
    });
    const events: OAuth2ClientEvent[] = [];
    client.subscribe((event) => events.push(event));

    expect(await client.logout()).toStrictEqual({});
    expect(revoked).toStrictEqual(["rt-seed"]);
    expect(
      events.map((event) =>
        event.type === "logged_out" ? event.reason : event.type,
      ),
    ).toStrictEqual(["user"]);
    expect(await tokens.get()).toBe(null);
    expect(await refresh.get()).toBe(null);
  });

  it("clears the session even when revocation fails", async () => {
    const tokens = seededTokenStore();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
      tokenStorage: tokens,
      refreshTokenStorage: seededRefreshStore(),
      fetch: (() => Promise.reject(new TypeError("offline"))) as typeof fetch,
    });
    expect(await client.logout()).toStrictEqual({});
    expect(await tokens.get()).toBe(null);
  });

  it("revokes the refresh token even when clearing local storage fails", async () => {
    const revoked: string[] = [];
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
      tokenStorage: seededTokenStore(),
      refreshTokenStorage: {
        get: () => new Secret("rt-seed"),
        set: () => {},
        clear: () => Promise.reject(new Error("indexeddb clear failed")),
      },
      fetch: ((_input: RequestInfo | URL, init?: RequestInit) => {
        revoked.push(
          String(new URLSearchParams(init?.body as string).get("token")),
        );
        return Promise.resolve(new Response(null, { status: 200 }));
      }) as typeof fetch,
    });

    await rejection(() => client.logout(), Error, "indexeddb clear failed");
    expect(revoked).toStrictEqual(["rt-seed"]);
  });

  it("signs out locally even when the refresh token store cannot be read", async () => {
    const tokens = seededTokenStore();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
      tokenStorage: tokens,
      refreshTokenStorage: {
        get: () => Promise.reject(new Error("indexeddb unavailable")),
        set: () => {},
        clear: () => {},
      },
      fetch: (() =>
        Promise.reject(new TypeError("unreachable"))) as typeof fetch,
    });
    const events: OAuth2ClientEvent[] = [];
    client.subscribe((event) => events.push(event));

    expect(await client.logout()).toStrictEqual({});
    expect(await tokens.get()).toBe(null);
    expect(events.some((event) => event.type === "logged_out")).toBe(true);
  });

  it("signs out locally even when the token store cannot be read", async () => {
    const refresh = seededRefreshStore();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
      tokenStorage: {
        get: () => Promise.reject(new Error("token store unavailable")),
        set: () => {},
        clear: () => {},
      },
      refreshTokenStorage: refresh,
      fetch: (() =>
        Promise.resolve(new Response(null, { status: 200 }))) as typeof fetch,
    });
    const events: OAuth2ClientEvent[] = [];
    client.subscribe((event) => events.push(event));

    expect(await client.logout()).toStrictEqual({});
    expect(await refresh.get()).toBe(null);
    expect(events.map((event) => event.type)).toStrictEqual(["logged_out"]);
  });

  it("signs out locally even when the token store throws synchronously", async () => {
    const refresh = seededRefreshStore();
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL },
      tokenStorage: {
        get: () => {
          throw new Error("token store unavailable");
        },
        set: () => {},
        clear: () => {},
      },
      refreshTokenStorage: refresh,
    });

    expect(await client.logout()).toStrictEqual({});
    expect(await refresh.get()).toBe(null);
  });

  it("returns the end-session URL with id_token_hint when one is configured", async () => {
    const tokens = new MemoryTokenStorage();
    await tokens.set({
      accessToken: new Secret("at-seed"),
      tokenType: "Bearer",
      idToken: new Secret("hint-token"),
    });
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, endSession: `${ISSUER}/end-session` },
      tokenStorage: tokens,
    });
    const { url } = await client.logout({ returnTo: "https://app.test/" });
    const parsed = new URL(url!);
    expect(parsed.searchParams.get("id_token_hint")).toBe("hint-token");
    expect(parsed.searchParams.get("post_logout_redirect_uri")).toBe(
      "https://app.test/",
    );
  });
});

describe("DirectClient client authentication (RFC 6749 §2.3.1)", () => {
  it("sends no Authorization header for a public client, only a body client_id", async () => {
    let captured: RequestInit | undefined;
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL, revocation: REVOKE_URL },
      refreshTokenStorage: seededRefreshStore(),
      fetch: ((_input: RequestInfo | URL, init?: RequestInit) => {
        captured = init;
        return Promise.resolve(new Response(null, { status: 200 }));
      }) as typeof fetch,
    });
    await client.revoke("rt-seed");

    const headers = new Headers(captured?.headers);
    expect(
      headers.has("Authorization"),
      "a public client must not send Basic credentials it does not have",
    ).toBe(false);
    expect(new URLSearchParams(captured?.body as string).get("client_id")).toBe(
      "spa",
    );
  });
});

describe("DirectClient construction guards", () => {
  it("accepts an omitted clientSecret as a public client", () => {
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: TOKEN_URL },
    });
    expect(client.isConfidential).toBe(false);
  });

  it("reads an explicitly-undefined clientSecret as omitted", () => {
    const client = new DirectClient({
      clientId: "svc",
      clientSecret: undefined,
      endpoints: { token: TOKEN_URL },
    });
    expect(
      client.isConfidential,
      "forwarding an optional secret is how every wrapper spells `public`",
    ).toBe(false);
  });

  it("refuses an empty clientSecret rather than authenticating with a blank", () => {
    thrown(
      () =>
        new DirectClient({
          clientId: "svc",
          clientSecret: "",
          endpoints: { token: TOKEN_URL },
        }),
      TypeError,
      "empty string",
    );
  });

  it("refuses a confidential client in a document context", () => {
    const globals = globalThis as { document?: unknown };
    globals.document = {};
    try {
      thrown(
        () =>
          new DirectClient({
            clientId: "svc",
            clientSecret: "s3cret",
            endpoints: { token: TOKEN_URL },
          }),
        Error,
        "document context",
      );
    } finally {
      delete globals.document;
    }
  });

  it("still allows a public client in a document context", () => {
    const globals = globalThis as { document?: unknown };
    globals.document = {};
    try {
      const client = new DirectClient({
        clientId: "spa",
        endpoints: { token: TOKEN_URL },
      });
      expect(client.isConfidential).toBe(false);
    } finally {
      delete globals.document;
    }
  });
});

describe("DirectClient endpoint URL schemes", () => {
  const endpointNames = [
    "authorization",
    "token",
    "revocation",
    "introspection",
    "deviceAuthorization",
    "userInfo",
    "endSession",
    "jwks",
  ] as const;
  const refusedUrls = [
    "javascript:alert(document.domain)",
    "data:text/html,<script>alert(1)</script>",
    "http://auth.example.com/endpoint",
    "http://127.evil.example/endpoint",
    "http://localhost.evil.example/endpoint",
    "http://foo.localhost.evil.example/endpoint",
    "/relative/endpoint",
  ];

  it.each(
    endpointNames.flatMap((name) => refusedUrls.map((url) => [name, url])),
  )("refuses a configured %s endpoint of %s at construction", (name, url) => {
    thrown(
      () =>
        new DirectClient({
          clientId: "spa",
          endpoints: { token: TOKEN_URL, [name]: url },
        }),
      TypeError,
      `endpoints.${name}`,
    );
  });

  it.each([
    "https://auth.example.com/token",
    "http://localhost:8080/token",
    "http://app.localhost/token",
    "http://127.0.0.1:9000/token",
    "http://[::1]:9000/token",
  ])("accepts a configured endpoint of %s", (url) => {
    const client = new DirectClient({
      clientId: "spa",
      endpoints: { token: url },
    });
    expect(client.isConfidential).toBe(false);
  });

  const metadataNames = [
    ["authorization_endpoint", "authorization"],
    ["token_endpoint", "token"],
    ["revocation_endpoint", "revocation"],
    ["introspection_endpoint", "introspection"],
    ["device_authorization_endpoint", "deviceAuthorization"],
    ["userinfo_endpoint", "userInfo"],
    ["end_session_endpoint", "endSession"],
  ] as const;

  function discoveryFetch(metadata: Record<string, unknown>): {
    fetch: typeof fetch;
    requested: string[];
  } {
    const requested: string[] = [];
    return {
      requested,
      fetch: ((input: RequestInfo | URL) => {
        const url = urlOf(input);
        requested.push(url);
        return Promise.resolve(
          url.startsWith(`${ISSUER}/.well-known/`)
            ? Response.json({ issuer: ISSUER, ...metadata })
            : new Response(null, { status: 404 }),
        );
      }) as typeof fetch,
    };
  }

  it.each(
    metadataNames.flatMap(([field]) => refusedUrls.map((url) => [field, url])),
  )(
    "refuses a discovery document whose %s is %s, adopting none of it",
    async (field, url) => {
      const { fetch, requested } = discoveryFetch({
        authorization_endpoint: AUTHORIZE_URL,
        token_endpoint: TOKEN_URL,
        end_session_endpoint: `${ISSUER}/logout`,
        [field]: url,
      });
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        refreshTokenStorage: new MemoryRefreshTokenStorage(),
        clientId: "spa",
        issuer: ISSUER,
        redirectUri: REDIRECT_URI,
        fetch,
      });
      await rejection(() => client.discover(), ServerError, field);
      await rejection(() => client.login(), ServerError, field);
      expect(client.endSessionEndpoint).toBeUndefined();
      expect(client.metadata).toBeUndefined();
      expect(
        requested.every((seen) => seen.startsWith(`${ISSUER}/.well-known/`)),
        "nothing but discovery may be fetched",
      ).toBe(true);
    },
  );

  it("keeps an unsafe discovery document out of a shared discovery cache", async () => {
    const { fetch, requested } = discoveryFetch({
      authorization_endpoint: "javascript:alert(1)",
      token_endpoint: TOKEN_URL,
    });
    const discoveryCache = new MemoryDiscoveryCache();
    const build = (): DirectClient =>
      new DirectClient({
        clientId: "spa",
        issuer: ISSUER,
        discoveryCache,
        fetch,
      });
    await rejection(() => build().discover(), ServerError);
    await rejection(() => build().discover(), ServerError);
    expect(
      requested.length,
      "a cached copy would be handed to every client sharing the cache",
    ).toBe(2);
  });

  it("refuses unsafe endpoints handed back by a shared discovery cache", async () => {
    const client = new DirectClient({
      authRequestStorage: new MemoryAuthRequestStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      clientId: "spa",
      issuer: ISSUER,
      discoveryCache: {
        resolve: () =>
          Promise.resolve({
            metadata: {
              issuer: ISSUER,
              authorization_endpoint: "javascript:alert(1)",
              token_endpoint: TOKEN_URL,
            },
            expiresAt: Date.now() + 60_000,
          }),
      } as unknown as NonNullable<
        ConstructorParameters<typeof DirectClient>[0]["discoveryCache"]
      >,
    });
    await rejection(
      () => client.login(),
      ServerError,
      "authorization_endpoint",
    );
    expect(client.metadata).toBeUndefined();
  });

  it.each(refusedUrls)(
    "refuses an issuer of %s at construction, before any discovery fetch",
    (issuer) => {
      thrown(
        () => new DirectClient({ clientId: "spa", issuer }),
        TypeError,
        "issuer",
      );
    },
  );

  it.each(["https://auth.example.com", "http://localhost:9000"])(
    "accepts an issuer of %s",
    (issuer) => {
      const client = new DirectClient({ clientId: "spa", issuer });
      expect(client.isConfidential).toBe(false);
    },
  );

  function loginClient(
    options: Partial<ConstructorParameters<typeof DirectClient>[0]> = {},
  ): DirectClient {
    return new DirectClient({
      authRequestStorage: new MemoryAuthRequestStorage(),
      clientId: "spa",
      endpoints: { authorization: "https://auth.example.com/authorize" },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      redirectUri: "https://app.example.com/callback",
      ...options,
    });
  }

  it.each([
    "javascript:alert(document.domain)",
    "data:text/html,x",
    "http://evil.example",
    "http://127.evil.example",
    "ftp://auth.example.com",
    "/relative",
    "not a url",
  ])(
    "refuses a login origin of %s before storing a pending request",
    async (origin) => {
      const authRequestStorage = new MemoryAuthRequestStorage();
      using set = vi.spyOn(authRequestStorage, "set");
      await rejection(
        () => loginClient({ authRequestStorage }).login({ origin }),
        TypeError,
        "origin",
      );
      expect(set).not.toHaveBeenCalled();
    },
  );

  it.each([
    ["https://preview.example.com", "https://preview.example.com/authorize"],
    ["http://localhost:5173", "http://localhost:5173/authorize"],
  ])(
    "retargets the authorize URL at a login origin of %s",
    async (origin, expected) => {
      const { url } = await loginClient().login({ origin });
      expect(url.startsWith(`${expected}?`)).toBe(true);
    },
  );

  describe("allowInsecureEndpoints", () => {
    const privateNetworkUrl = "http://idp:9000/endpoint";

    it("is off by default and the refusal names the opt-in", () => {
      thrown(
        () =>
          new DirectClient({
            clientId: "spa",
            endpoints: { token: privateNetworkUrl },
          }),
        TypeError,
        "allowInsecureEndpoints",
      );
    });

    it.each(endpointNames)(
      "accepts a plain-http %s endpoint on a non-loopback host",
      (name) => {
        const client = new DirectClient({
          clientId: "spa",
          allowInsecureEndpoints: true,
          endpoints: { [name]: privateNetworkUrl },
          ...(name === "jwks" ? {} : { idTokenKeys: { keys: [] } }),
          expectedIssuer: "https://auth.example.com",
        });
        expect(client.isConfidential).toBe(false);
      },
    );

    const stillRefused = [
      "javascript:alert(document.domain)",
      "data:text/html,<script>alert(1)</script>",
      "ftp://idp/endpoint",
      "ws://idp:9000/endpoint",
      "file:///etc/passwd",
      "/relative/endpoint",
      "not a url",
    ];

    it.each(
      endpointNames.flatMap((name) => stillRefused.map((url) => [name, url])),
    )("still refuses a configured %s endpoint of %s", (name, url) => {
      thrown(
        () =>
          new DirectClient({
            clientId: "spa",
            allowInsecureEndpoints: true,
            endpoints: { [name]: url },
          }),
        TypeError,
        `endpoints.${name}`,
      );
    });

    it.each(
      metadataNames.flatMap(([field]) =>
        stillRefused.map((url) => [field, url]),
      ),
    )("still refuses a discovered %s of %s", async (field, url) => {
      const { fetch } = discoveryFetch({
        authorization_endpoint: AUTHORIZE_URL,
        token_endpoint: TOKEN_URL,
        [field]: url,
      });
      const client = new DirectClient({
        clientId: "spa",
        issuer: ISSUER,
        allowInsecureEndpoints: true,
        fetch,
      });
      await rejection(() => client.discover(), ServerError, field);
      expect(client.metadata).toBeUndefined();
    });

    it("adopts a discovery document naming plain-http private-network endpoints", async () => {
      const issuer = "http://idp:9000";
      const privateNetworkFetch = ((input: RequestInfo | URL) =>
        Promise.resolve(
          urlOf(input).startsWith(`${issuer}/.well-known/`)
            ? Response.json({
                issuer,
                authorization_endpoint: `${issuer}/authorize`,
                token_endpoint: `${issuer}/token`,
              })
            : new Response(null, { status: 404 }),
        )) as typeof fetch;
      const client = new DirectClient({
        authRequestStorage: new MemoryAuthRequestStorage(),
        clientId: "spa",
        issuer,
        allowInsecureEndpoints: true,
        redirectUri: "http://app:3000/callback",
        fetch: privateNetworkFetch,
      });
      const { url } = await client.login();
      expect(url.startsWith(`${issuer}/authorize?`)).toBe(true);
    });

    it("accepts a plain-http private-network issuer and refuses other schemes", () => {
      const client = new DirectClient({
        clientId: "spa",
        issuer: "http://idp:9000",
        allowInsecureEndpoints: true,
      });
      expect(client.isConfidential).toBe(false);
      for (const issuer of stillRefused) {
        thrown(
          () =>
            new DirectClient({
              clientId: "spa",
              issuer,
              allowInsecureEndpoints: true,
            }),
          TypeError,
          "issuer",
        );
      }
    });

    it("accepts a plain-http private-network login origin and refuses other schemes", async () => {
      const client = loginClient({ allowInsecureEndpoints: true });
      const { url } = await client.login({ origin: "http://app:3000" });
      expect(url.startsWith("http://app:3000/authorize?")).toBe(true);
      for (const origin of stillRefused) {
        await rejection(() => client.login({ origin }), TypeError, "origin");
      }
    });
  });
});

describe("DirectClient discovery issuer validation (RFC 8414 §3.3)", () => {
  it("refuses metadata that names a different issuer", async () => {
    const client = new DirectClient({
      clientId: "spa",
      issuer: "https://good.example",
      fetch: respondingWith(() =>
        jsonResponse({
          issuer: "https://evil.example",
          token_endpoint: "https://evil.example/token",
        }),
      ).fetch,
    });
    const error = await rejection(() => client.discover(), ServerError);
    expect(error.message).toContain("RFC 8414 §3.3");
  });

  it("refuses metadata with no issuer at all", async () => {
    const client = new DirectClient({
      clientId: "spa",
      issuer: "https://good.example",
      fetch: respondingWith(() =>
        jsonResponse({ token_endpoint: "https://good.example/token" }),
      ).fetch,
    });
    await rejection(() => client.discover(), ServerError, "no `issuer`");
  });

  it("accepts metadata whose issuer differs only by a trailing slash", async () => {
    const client = new DirectClient({
      clientId: "spa",
      issuer: "https://good.example/",
      fetch: respondingWith(() =>
        jsonResponse({
          issuer: "https://good.example",
          token_endpoint: "https://good.example/token",
        }),
      ).fetch,
    });
    const meta = await client.discover();
    expect(meta.issuer).toBe("https://good.example");
  });
});

describe("OAuth2ErrorCode", () => {
  it("includes the RFC 6750 bearer-token error codes (M1)", () => {
    // Type-level guard: compiles only if the union covers both codes.
    const codes: OAuth2ErrorCode[] = ["invalid_token", "insufficient_scope"];
    expect(codes).toStrictEqual(["invalid_token", "insufficient_scope"]);
  });
});

describe("DirectClient authorization response issuer (RFC 9207)", () => {
  const OTHER_ISSUER = "https://evil.example";

  function issuerProvider(metadata: Record<string, unknown> = {}): {
    fetch: typeof fetch;
    tokenCalls: () => number;
  } {
    let tokenCalls = 0;
    const fetchImpl = ((input: RequestInfo | URL) => {
      const url = urlOf(input);
      if (url === METADATA_URL) {
        return Promise.resolve(
          jsonResponse({
            issuer: ISSUER,
            authorization_endpoint: AUTHORIZE_URL,
            token_endpoint: TOKEN_URL,
            ...metadata,
          }),
        );
      }
      if (url === TOKEN_URL) {
        tokenCalls++;
        return Promise.resolve(
          jsonResponse({
            access_token: "at-issuer",
            token_type: "Bearer",
            expires_in: 3600,
          }),
        );
      }
      return Promise.resolve(new Response(null, { status: 404 }));
    }) as typeof fetch;
    return { fetch: fetchImpl, tokenCalls: () => tokenCalls };
  }

  function issuerClient(fetchImpl: typeof fetch): DirectClient {
    return new DirectClient({
      authRequestStorage: new MemoryAuthRequestStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      clientId: testPublicClient.id,
      redirectUri: REDIRECT_URI,
      issuer: ISSUER,
      fetch: fetchImpl,
    });
  }

  async function callbackFor(
    client: DirectClient,
    response: Record<string, string>,
  ): Promise<string> {
    const { state } = await client.login();
    return `${REDIRECT_URI}?${new URLSearchParams({ code: "abc", state, ...response })}`;
  }

  it("accepts the issuer it sent the request to on a full round trip", async () => {
    const fixture = await buildFixture();
    const client = issuerClient(fixture.fetchImpl);
    const { url } = await client.login({ returnTo: "/home" });

    const callback = await performAuthorizeRedirect(fixture.authServer, url);

    expect(new URL(callback).searchParams.get("iss")).toBe(ISSUER);
    expect(
      (await client.discover()).authorization_response_iss_parameter_supported,
    ).toBe(true);
    const result = await client.handleAuthorizationCallback(
      new URL(callback).searchParams,
    );
    expect(result.returnTo).toBe("/home");
    expect(typeof result.tokens.accessToken.expose()).toBe("string");
  });

  it("refuses a response naming another issuer without redeeming the code", async () => {
    const provider = issuerProvider();
    const client = issuerClient(provider.fetch);
    const events: OAuth2ClientEvent[] = [];
    client.subscribe((event) => events.push(event));

    const error = await rejection(
      client.handleAuthorizationCallback(
        new URL(await callbackFor(client, { iss: OTHER_ISSUER })).searchParams,
      ),
      InvalidRequestError,
      "does not match",
    );

    expect(error.extensions.error).toBe("invalid_request");
    expect(provider.tokenCalls()).toBe(0);
    expect(events).toStrictEqual([{ type: "error", error }]);
  });

  it("compares the issuer as an exact string", async () => {
    const provider = issuerProvider();
    const client = issuerClient(provider.fetch);

    await rejection(
      client.handleAuthorizationCallback(
        new URL(await callbackFor(client, { iss: `${ISSUER}/` })).searchParams,
      ),
      InvalidRequestError,
      "does not match",
    );
    expect(provider.tokenCalls()).toBe(0);
  });

  it("refuses a response that repeats iss", async () => {
    const provider = issuerProvider();
    const client = issuerClient(provider.fetch);
    const callback = new URL(await callbackFor(client, { iss: ISSUER }));
    callback.searchParams.append("iss", OTHER_ISSUER);

    await rejection(
      client.handleAuthorizationCallback(callback.searchParams),
      InvalidRequestError,
      "more than one `iss`",
    );
    expect(provider.tokenCalls()).toBe(0);
  });

  it("refuses a response without iss when the issuer advertises it", async () => {
    const provider = issuerProvider({
      authorization_response_iss_parameter_supported: true,
    });
    const client = issuerClient(provider.fetch);

    await rejection(
      client.handleAuthorizationCallback(
        new URL(await callbackFor(client, {})).searchParams,
      ),
      InvalidRequestError,
      "missing `iss`",
    );
    expect(provider.tokenCalls()).toBe(0);
  });

  it("accepts a response without iss when the issuer does not advertise it", async () => {
    for (const advertised of [undefined, false]) {
      const provider = issuerProvider({
        authorization_response_iss_parameter_supported: advertised,
      });
      const client = issuerClient(provider.fetch);

      const { tokens } = await client.handleAuthorizationCallback(
        new URL(await callbackFor(client, {})).searchParams,
      );

      expect(tokens.accessToken.expose()).toBe("at-issuer");
      expect(provider.tokenCalls()).toBe(1);
    }
  });

  it("refuses a mismatched iss even when the issuer does not advertise it", async () => {
    const provider = issuerProvider();
    const client = issuerClient(provider.fetch);

    await rejection(
      client.handleAuthorizationCallback(
        new URL(await callbackFor(client, { iss: OTHER_ISSUER })).searchParams,
      ),
      InvalidRequestError,
      "does not match",
    );
    expect(provider.tokenCalls()).toBe(0);
  });

  it("refuses an error response naming another issuer instead of reporting its error", async () => {
    const client = issuerClient(issuerProvider().fetch);

    await rejection(
      client.handleAuthorizationCallback(
        new URL(
          `${REDIRECT_URI}?error=access_denied&iss=${encodeURIComponent(OTHER_ISSUER)}`,
        ).searchParams,
      ),
      InvalidRequestError,
      "does not match",
    );
  });

  it("refuses an error response without iss when the issuer advertises it", async () => {
    const client = issuerClient(
      issuerProvider({ authorization_response_iss_parameter_supported: true })
        .fetch,
    );

    await rejection(
      client.handleAuthorizationCallback(
        new URL(`${REDIRECT_URI}?error=access_denied`).searchParams,
      ),
      InvalidRequestError,
      "missing `iss`",
    );
  });

  it("reports the issuer's error when an error response names the expected issuer", async () => {
    const client = issuerClient(
      issuerProvider({ authorization_response_iss_parameter_supported: true })
        .fetch,
    );

    const error = await rejection(
      client.handleAuthorizationCallback(
        new URL(
          `${REDIRECT_URI}?error=access_denied&error_description=nope&iss=${encodeURIComponent(ISSUER)}`,
        ).searchParams,
      ),
      Error,
      "nope",
    );
    expect(
      (error as InstanceType<typeof InvalidRequestError>).extensions.error,
    ).toBe("access_denied");
  });

  it("reports an error response's code, URI and default message once its iss matches", async () => {
    const client = issuerClient(issuerProvider().fetch);
    const callback = new URL(REDIRECT_URI);
    callback.searchParams.set("error", "temporarily_unavailable");
    callback.searchParams.set("error_uri", "https://auth.example/errors/1");
    callback.searchParams.set("iss", ISSUER);

    const error = await rejection(
      client.handleAuthorizationCallback(callback.searchParams),
      Error,
      "authorization error",
    );
    const { extensions } = error as InstanceType<typeof InvalidRequestError>;
    expect(extensions.error).toBe("temporarily_unavailable");
    expect(extensions.error_uri).toBe("https://auth.example/errors/1");
    expect(extensions.error_description).toBeUndefined();
  });

  it("does not compare iss for a client configured with endpoints instead of an issuer", async () => {
    const provider = issuerProvider();
    const client = new DirectClient({
      authRequestStorage: new MemoryAuthRequestStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      clientId: testPublicClient.id,
      redirectUri: REDIRECT_URI,
      endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      fetch: provider.fetch,
    });

    const { tokens } = await client.handleAuthorizationCallback(
      new URL(await callbackFor(client, { iss: OTHER_ISSUER })).searchParams,
    );
    expect(tokens.accessToken.expose()).toBe("at-issuer");
  });

  it("accepts the issuer at the origin the login was retargeted at when the callback names it", async () => {
    const provider = issuerProvider();
    const client = issuerClient(provider.fetch);
    const preview = "https://preview.example";
    const { state } = await client.login({ origin: preview });
    const callback = `${REDIRECT_URI}?${new URLSearchParams({
      code: "abc",
      state,
      iss: preview,
    })}`;

    const { tokens } = await client.handleAuthorizationCallback(
      new URL(callback).searchParams,
      {
        origin: preview,
      },
    );

    expect(tokens.accessToken.expose()).toBe("at-issuer");
    await rejection(
      client.handleAuthorizationCallback(
        new URL(await callbackFor(client, { iss: preview })).searchParams,
      ),
      InvalidRequestError,
      "does not match",
    );
  });

  it("checks an error response against the origin the login was retargeted at", async () => {
    const client = issuerClient(issuerProvider().fetch);
    const preview = "https://preview.example";

    const error = await rejection(
      client.handleAuthorizationCallback(
        new URL(
          `${REDIRECT_URI}?error=access_denied&iss=${encodeURIComponent(preview)}`,
        ).searchParams,
        { origin: preview },
      ),
    );
    expect(
      (error as InstanceType<typeof InvalidRequestError>).extensions.error,
    ).toBe("access_denied");
  });

  describe("verifyAuthorizationResponseIssuer", () => {
    it("refuses a callback URL string from an untyped caller", async () => {
      const client = issuerClient(issuerProvider().fetch);
      const url = `${REDIRECT_URI}?code=abc&iss=${ISSUER}` as never;
      await rejection(client.verifyAuthorizationResponseIssuer(url), TypeError);
      await rejection(client.handleAuthorizationCallback(url), TypeError);
    });

    it("accepts the issuer retargeted at the origin the request was sent to", async () => {
      const client = issuerClient(issuerProvider().fetch);

      await client.verifyAuthorizationResponseIssuer(
        new URLSearchParams("?code=abc&iss=https%3A%2F%2Fpreview.example"),
        { origin: "https://preview.example" },
      );
      await client.verifyAuthorizationResponseIssuer(
        new URLSearchParams(`?code=abc&iss=${ISSUER}`),
        {
          origin: "https://preview.example",
        },
      );
      await rejection(
        client.verifyAuthorizationResponseIssuer(
          new URLSearchParams("?code=abc&iss=https%3A%2F%2Fpreview.example"),
        ),
        InvalidRequestError,
        "does not match",
      );
      await rejection(
        client.verifyAuthorizationResponseIssuer(
          new URLSearchParams("?code=abc&iss=https%3A%2F%2Fother.example"),
          { origin: "https://preview.example" },
        ),
        InvalidRequestError,
        "does not match",
      );
    });

    it("keeps the issuer's path when retargeting it at an origin", async () => {
      const tenantIssuer = "https://auth.example/tenants/a";
      const client = new DirectClient({
        clientId: "spa",
        issuer: tenantIssuer,
        fetch: respondingWith(() =>
          jsonResponse({
            issuer: tenantIssuer,
            authorization_endpoint: `${tenantIssuer}/authorize`,
          }),
        ).fetch,
      });

      await client.verifyAuthorizationResponseIssuer(
        new URLSearchParams("?iss=https%3A%2F%2Fpreview.example%2Ftenants%2Fa"),
        { origin: "https://preview.example" },
      );
      await rejection(
        client.verifyAuthorizationResponseIssuer(
          new URLSearchParams("?iss=https%3A%2F%2Fpreview.example"),
          { origin: "https://preview.example" },
        ),
        InvalidRequestError,
        "does not match",
      );
    });
  });
});

describe("DirectClient OpenID Connect authentication errors", () => {
  const cases: [string, OAuth2ErrorClass][] = [
    ["login_required", LoginRequiredError],
    ["consent_required", ConsentRequiredError],
    ["interaction_required", InteractionRequiredError],
    ["account_selection_required", AccountSelectionRequiredError],
    ["request_not_supported", RequestNotSupportedError],
    ["request_uri_not_supported", RequestUriNotSupportedError],
  ];

  function endpointsClient(fetchImpl: typeof fetch): DirectClient {
    return new DirectClient({
      authRequestStorage: new MemoryAuthRequestStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      clientId: testPublicClient.id,
      redirectUri: REDIRECT_URI,
      endpoints: { authorization: AUTHORIZE_URL, token: TOKEN_URL },
      idTokenKeys: { keys: [] },
      expectedIssuer: "https://auth.example.com",
      fetch: fetchImpl,
    });
  }

  it.each(cases)(
    "rejects an authorization response's %s as its typed error",
    async (code, ErrorClass) => {
      const client = endpointsClient(() =>
        Promise.reject(new Error("no request expected")),
      );

      const error = await rejection(
        client.handleAuthorizationCallback(
          new URL(
            `${REDIRECT_URI}?error=${code}&error_description=sign%20in%20again`,
          ).searchParams,
        ),
        ErrorClass,
        "sign in again",
      );
      expect(error.extensions.error).toBe(code);
      expect(error.status).toBe(400);
    },
  );

  it.each(["constructor", "__proto__", "toString", "hasOwnProperty"])(
    "rejects an authorization response's %s as a generic OAuth2Error, never a prototype member",
    async (code) => {
      const client = endpointsClient(() =>
        Promise.reject(new Error("no request expected")),
      );

      const error = await rejection(
        client.handleAuthorizationCallback(
          new URL(`${REDIRECT_URI}?error=${code}`).searchParams,
        ),
        Error,
      );
      expect(isOAuth2Error(error)).toBe(true);
      assert(isOAuth2Error(error));
      expect(error.extensions.error).toBe(code);
      expect(error.status).toBe(500);
    },
  );

  it.each(cases)(
    "maps a token endpoint's %s to its typed error",
    async (code, ErrorClass) => {
      const client = endpointsClient(() =>
        Promise.resolve(jsonResponse({ error: code }, 400)),
      );
      const { state } = await client.login();

      const error = await rejection(
        client.handleAuthorizationCallback(
          new URL(`${REDIRECT_URI}?code=a-code&state=${state}`).searchParams,
        ),
        ErrorClass,
      );
      expect(error.extensions.error).toBe(code);
    },
  );
});
