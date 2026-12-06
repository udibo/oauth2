import { Secret } from "../../models/secret.ts";
import { assert, beforeEach, describe, expect, it } from "vitest";
import { Hono } from "hono";

import { Scope } from "../../models/scope.ts";
import {
  requestTarget,
  requestTargetHttp10,
  serve,
} from "../../_test_server.ts";
import {
  challengeMethods,
  generateCodeChallenge,
  generateCodeVerifier,
} from "../../utils/pkce.ts";
import { AuthorizationCodeGrant } from "../../server/grants/authorization-code.ts";
import { ClientCredentialsGrant } from "../../server/grants/client-credentials.ts";
import {
  basicAuthHeader,
  formRequestInit,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  withServices,
  servicesOf,
} from "../../testing/_test_fixtures.ts";

import {
  ENDPOINT_METHODS,
  ENDPOINT_PATHS,
} from "../../server/authorization-server.ts";

import { HonoAuthorizationServer } from "./authorization-server.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../../server/services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = {
  id: "client-1",
  confidential: true,
  grants: ["client_credentials", "authorization_code"],
  redirectUris: ["https://example.com/callback"],
};
const otherClient: TestClient = {
  id: "client-2",
  confidential: true,
  grants: ["client_credentials"],
  redirectUris: ["https://other.example.com/callback"],
};

function createTestServices() {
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
  return { userService, clientService, tokenService, authorizationCodeService };
}

function createTestServer() {
  const services = createTestServices();

  const clientCredentialsGrant = withServices(new ClientCredentialsGrant(), {
    clientService: services.clientService,
    tokenService: services.tokenService,
    tokenPolicy,
    tokenGenerator,
  });

  const authorizationCodeGrant = withServices(
    new AuthorizationCodeGrant({
      requirePKCE: false,
    }),
    {
      clientService: services.clientService,
      tokenService: services.tokenService,
      authorizationCodeService: services.authorizationCodeService,
      tokenPolicy,
      tokenGenerator,
    },
  );

  const server = new HonoAuthorizationServer({
    resolve: () => ({
      services: {
        clientService: services.clientService,
        tokenService: services.tokenService,
        tokenPolicy,
        tokenGenerator,
        authorizationCodeService: services.authorizationCodeService,
      },
      issuer: "https://auth.example.com",
      tokenEndpoint: "https://auth.example.com/oauth2/token",
      authorizationEndpoint: "https://auth.example.com/oauth2/authorize",
    }),
    grants: {
      clientCredentials: clientCredentialsGrant,
      authorizationCode: authorizationCodeGrant,
    },
    scopesSupported: ["read", "write"],
  });

  return { server, ...services };
}

describe("HonoAuthorizationServer", () => {
  let server: ReturnType<typeof createTestServer>["server"];

  beforeEach(async () => {
    const result = createTestServer();
    server = result.server;
    await result.userService.add(testUser, "password");
    await result.clientService.add(testClient, "secret", testUser.id);
  });

  describe("routes()", () => {
    it("mounts exactly the paths and verbs the endpoint table declares", () => {
      const app = server.routes({
        authenticateUser: () => Promise.resolve({ user: testUser }),
      });
      const expected = Object.entries(ENDPOINT_PATHS)
        .flatMap(([key, path]) =>
          ENDPOINT_METHODS[key as keyof typeof ENDPOINT_PATHS].map(
            (method) => `${method} ${path}`,
          ),
        )
        .sort();
      expect(
        app.routes
          .filter(({ method }) => method !== "ALL")
          .map(({ method, path }) => `${method} ${path}`)
          .sort(),
      ).toStrictEqual(expected);
    });

    it("answers 405 with an Allow header naming an endpoint's methods for any other method", async () => {
      const app = server.routes({
        authenticateUser: () => Promise.resolve({ user: testUser }),
      });
      const token = await app.request("/token");
      expect(token.status).toBe(405);
      expect(token.headers.get("Allow")).toBe("POST");
      const jwks = await app.request("/jwks", { method: "POST" });
      expect(jwks.status).toBe(405);
      expect(jwks.headers.get("Allow")).toBe("GET, HEAD");
      const authorize = await app.request("/authorize", { method: "DELETE" });
      expect(authorize.status).toBe(405);
      expect(authorize.headers.get("Allow")).toBe("GET, POST, HEAD");
      expect((await app.request("/elsewhere")).status).toBe(404);
    });

    it("tables the discovery documents' paths and each endpoint's verbs", () => {
      expect(ENDPOINT_PATHS.metadata).toBe(
        "/.well-known/oauth-authorization-server",
      );
      expect(ENDPOINT_PATHS.oidcMetadata).toBe(
        "/.well-known/openid-configuration",
      );
      expect([...ENDPOINT_METHODS.metadata]).toStrictEqual(["GET"]);
      expect([...ENDPOINT_METHODS.token]).toStrictEqual(["POST"]);
      expect([...ENDPOINT_METHODS.userinfo]).toStrictEqual(["GET", "POST"]);
    });

    it("mounts all standard endpoints under the configured base path", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () =>
            Promise.resolve({
              user: testUser,
              authorizedScope: new Scope("read"),
            }),
        }),
      );

      const metadata = await app.request(
        "/oauth2/.well-known/oauth-authorization-server",
      );
      expect(metadata.status).toBe(200);
      const body = await metadata.json();
      expect(body.issuer).toBe("https://auth.example.com");
      expect(
        body.grant_types_supported.includes("client_credentials"),
      ).toStrictEqual(true);
    });

    it("tokenHandler: issues an access token via client credentials", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );

      const res = await app.request(
        "/oauth2/token",
        formRequestInit(
          { grant_type: "client_credentials" },
          basicAuthHeader("client-1", "secret"),
        ),
      );

      expect(res.status).toBe(200);
      expect(res.headers.get("Cache-Control")).toBe("no-store");
      const body = await res.json();
      expect(body.token_type).toBe("Bearer");
      expect(typeof body.access_token).toBe("string");
    });

    it("authorizeHandler: passes the Hono context to authenticateUser", async () => {
      const app = new Hono();
      let contextSeen = false;
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: (c) => {
            contextSeen =
              typeof c.req.url === "string" &&
              c.req.url.includes("/oauth2/authorize");
            return Promise.resolve({
              user: testUser,
              authorizedScope: new Scope("read"),
            });
          },
        }),
      );

      const url = new URL("http://localhost/oauth2/authorize");
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", "client-1");
      url.searchParams.set("state", "xyz");
      url.searchParams.set("scope", "read");
      url.searchParams.set("redirect_uri", "https://example.com/callback");

      const res = await app.request(url.pathname + url.search);

      expect(res.status).toBe(302);
      const location = res.headers.get("Location");
      expect(
        location?.startsWith("https://example.com/callback?"),
      ).toStrictEqual(true);
      expect(location?.includes("code=")).toStrictEqual(true);
      expect(location?.includes("state=xyz")).toStrictEqual(true);
      expect(contextSeen).toBe(true);
    });

    it("authorizeHandler: passes the validated client, requested scope and redirect URI to authenticateUser", async () => {
      const app = new Hono();
      const seen: unknown[] = [];
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: (_c, authentication) => {
            seen.push({
              client: authentication?.client.id,
              requestedScope: authentication?.requestedScope?.toString(),
              redirectUri: authentication?.redirectUri,
            });
            return Promise.resolve({ user: testUser });
          },
        }),
      );

      const res = await app.request(
        "/oauth2/authorize?response_type=code&client_id=client-1&state=xyz&scope=read%20write",
      );

      expect(res.status).toBe(302);
      expect(seen).toStrictEqual([
        {
          client: "client-1",
          requestedScope: "read write",
          redirectUri: "https://example.com/callback",
        },
      ]);
    });

    it("authorizeHandler: passes the Hono context to handleConsent", async () => {
      const app = new Hono();
      let consentContextSeen = false;
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () =>
            Promise.resolve({
              user: testUser,
              authorizedScope: new Scope("read"),
            }),
          handleConsent: (c, _client, _scope, _user) => {
            consentContextSeen = typeof c.req.url === "string";
            return Promise.resolve({ approved: true });
          },
        }),
      );

      const url = new URL("http://localhost/oauth2/authorize");
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", "client-1");
      url.searchParams.set("state", "xyz");
      url.searchParams.set("scope", "write");
      url.searchParams.set("redirect_uri", "https://example.com/callback");

      const res = await app.request(url.pathname + url.search);
      expect(res.status).toBe(302);
      expect(consentContextSeen).toBe(true);
    });

    it("authorizeHandler: returns Response from authenticateUser as-is", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: (c) => {
            return Promise.resolve(
              c.redirect("/login?return_to=%2Foauth2%2Fauthorize"),
            );
          },
        }),
      );

      const url = new URL("http://localhost/oauth2/authorize");
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", "client-1");
      url.searchParams.set("state", "xyz");
      url.searchParams.set("redirect_uri", "https://example.com/callback");

      const res = await app.request(url.pathname + url.search);
      expect(res.status).toBe(302);
      expect(res.headers.get("Location")).toBe(
        "/login?return_to=%2Foauth2%2Fauthorize",
      );
    });

    it("authorizeHandler: returns Response from handleConsent as-is", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () =>
            Promise.resolve({
              user: testUser,
              authorizedScope: new Scope(""),
            }),
          handleConsent: (c) => Promise.resolve(c.html("<h1>Consent</h1>")),
        }),
      );

      const url = new URL("http://localhost/oauth2/authorize");
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", "client-1");
      url.searchParams.set("state", "xyz");
      url.searchParams.set("scope", "write");
      url.searchParams.set("redirect_uri", "https://example.com/callback");

      const res = await app.request(url.pathname + url.search);
      expect(res.status).toBe(200);
      expect(
        res.headers.get("Content-Type")?.startsWith("text/html"),
      ).toStrictEqual(true);
      expect(await res.text()).toBe("<h1>Consent</h1>");
    });

    it("revocationHandler: returns 200 for unknown token per RFC 7009", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );

      const res = await app.request(
        "/oauth2/revoke",
        formRequestInit(
          { token: "nonexistent" },
          basicAuthHeader("client-1", "secret"),
        ),
      );

      expect(res.status).toBe(200);
    });

    it("introspectionHandler: returns active=false for unknown token", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );

      const res = await app.request(
        "/oauth2/introspect",
        formRequestInit(
          { token: "nope" },
          basicAuthHeader("client-1", "secret"),
        ),
      );

      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.active).toBe(false);
    });
  });

  describe("revocation endpoint (RFC 7009)", () => {
    async function createRevocationApp() {
      const result = createTestServer();
      await result.userService.add(testUser, "password");
      await result.clientService.add(testClient, "secret", testUser.id);
      await result.clientService.add(otherClient, "other-secret", testUser.id);

      const app = new Hono();
      app.route(
        "/oauth2",
        result.server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );
      return { app, ...result };
    }

    function revoke(
      app: Hono,
      fields: Record<string, string>,
      clientId: string,
      clientSecret: string,
    ) {
      return app.request(
        "/oauth2/revoke",
        formRequestInit(fields, basicAuthHeader(clientId, clientSecret)),
      );
    }

    async function saveTokens(
      tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
      client: TestClient,
      prefix: string,
    ) {
      await tokenService.saveRefreshToken({
        accessToken: new Secret(`${prefix}-access`),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        refreshToken: new Secret(`${prefix}-refresh`),
        refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
        client,
        user: testUser,
        scope: new Scope("read"),
      });
    }

    it("leaves another client's access token alone and still answers 200", async () => {
      const { app, tokenService } = await createRevocationApp();
      await saveTokens(tokenService, otherClient, "victim");

      const res = await revoke(
        app,
        { token: "victim-access" },
        "client-1",
        "secret",
      );

      expect(res.status).toBe(200);
      assert.exists(await tokenService.getToken("victim-access"));
    });

    it("leaves another client's refresh token alone and still answers 200", async () => {
      const { app, tokenService } = await createRevocationApp();
      await saveTokens(tokenService, otherClient, "victim");

      const res = await revoke(
        app,
        { token: "victim-refresh", token_type_hint: "refresh_token" },
        "client-1",
        "secret",
      );

      expect(res.status).toBe(200);
      assert.exists(await tokenService.getRefreshToken("victim-refresh"));
    });

    it("revokes the authenticated client's own access token", async () => {
      const { app, tokenService } = await createRevocationApp();
      await saveTokens(tokenService, testClient, "mine");

      const res = await revoke(
        app,
        { token: "mine-access" },
        "client-1",
        "secret",
      );

      expect(res.status).toBe(200);
      expect(await tokenService.getToken("mine-access")).toBe(undefined);
    });

    it("revokes a refresh token presented with the wrong token_type_hint", async () => {
      const { app, tokenService } = await createRevocationApp();
      await saveTokens(tokenService, testClient, "mine");

      const res = await revoke(
        app,
        { token: "mine-refresh", token_type_hint: "access_token" },
        "client-1",
        "secret",
      );

      expect(res.status).toBe(200);
      expect(await tokenService.getRefreshToken("mine-refresh")).toBe(
        undefined,
      );
    });
  });

  describe("introspection endpoint (RFC 7662)", () => {
    async function createIntrospectionApp() {
      const result = createTestServer();
      await result.userService.add(testUser, "password");
      await result.clientService.add(testClient, "secret", testUser.id);

      const app = new Hono();
      app.route(
        "/oauth2",
        result.server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );

      const refreshTokenExpiresAt = new Date(Date.now() + 86_400_000);
      await result.tokenService.saveRefreshToken({
        accessToken: new Secret("expired-access"),
        accessTokenExpiresAt: new Date(Date.now() - 1000),
        refreshToken: new Secret("live-refresh"),
        refreshTokenExpiresAt,
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      });

      return { app, refreshTokenExpiresAt, ...result };
    }

    function introspect(app: Hono, fields: Record<string, string>) {
      return app.request(
        "/oauth2/introspect",
        formRequestInit(fields, basicAuthHeader("client-1", "secret")),
      );
    }

    it("reports a live refresh token as active, expiring on its own expiry", async () => {
      const { app, refreshTokenExpiresAt } = await createIntrospectionApp();

      const res = await introspect(app, {
        token: "live-refresh",
        token_type_hint: "refresh_token",
      });

      expect(res.status).toBe(200);
      const body = await res.json();
      expect(body.active).toBe(true);
      expect(body.client_id).toBe("client-1");
      expect(body.scope).toBe("read");
      expect(body.exp).toBe(Math.floor(refreshTokenExpiresAt.getTime() / 1000));
    });

    it("resolves a refresh token whose token_type_hint names the other type", async () => {
      const { app } = await createIntrospectionApp();

      const res = await introspect(app, {
        token: "live-refresh",
        token_type_hint: "access_token",
      });

      expect((await res.json()).active).toBe(true);
    });

    it("omits token_type for a refresh token and names Bearer for an access token", async () => {
      const { app, tokenService } = await createIntrospectionApp();
      await tokenService.save({
        accessToken: new Secret("live-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600_000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      });

      const refresh = await introspect(app, { token: "live-refresh" });
      const refreshBody = await refresh.json();
      expect(refreshBody.active).toBe(true);
      expect(refreshBody.token_type).toBe(undefined);

      const access = await introspect(app, { token: "live-access" });
      expect((await access.json()).token_type).toBe("Bearer");
    });

    it("reports a revoked refresh token as inactive", async () => {
      const { app, tokenService } = await createIntrospectionApp();
      await tokenService.revoke("live-refresh", "refresh_token");

      const res = await introspect(app, {
        token: "live-refresh",
        token_type_hint: "refresh_token",
      });

      expect((await res.json()).active).toBe(false);
    });

    it("reports an expired access token as inactive", async () => {
      const { app } = await createIntrospectionApp();

      const res = await introspect(app, { token: "expired-access" });

      expect((await res.json()).active).toBe(false);
    });
  });

  describe("code_challenge format (RFC 7636 Section 4.2)", () => {
    function authorizeUrl(params: Record<string, string>): string {
      const url = new URL("http://localhost/oauth2/authorize");
      url.searchParams.set("response_type", "code");
      url.searchParams.set("client_id", "client-1");
      url.searchParams.set("state", "xyz");
      url.searchParams.set("scope", "read");
      url.searchParams.set("redirect_uri", "https://example.com/callback");
      for (const [key, value] of Object.entries(params)) {
        url.searchParams.set(key, value);
      }
      return url.pathname + url.search;
    }

    function authorizeApp(
      authorizationServer: ReturnType<typeof createTestServer>["server"],
    ): Hono {
      const app = new Hono();
      app.route(
        "/oauth2",
        authorizationServer.routes({
          authenticateUser: () =>
            Promise.resolve({
              user: testUser,
              authorizedScope: new Scope("read"),
            }),
        }),
      );
      return app;
    }

    it("refuses an S256 code_challenge outside the 43-128 unreserved characters", async () => {
      const res = await authorizeApp(server).request(
        authorizeUrl({
          code_challenge: "too-short",
          code_challenge_method: "S256",
        }),
      );

      expect(res.status).toBe(302);
      const location = new URL(res.headers.get("Location")!);
      expect(location.searchParams.get("error")).toBe("invalid_request");
      expect(location.searchParams.get("code")).toBe(null);
    });

    it("accepts an S256 code_challenge of the length RFC 7636 fixes", async () => {
      const res = await authorizeApp(server).request(
        authorizeUrl({
          code_challenge: await generateCodeChallenge(generateCodeVerifier()),
          code_challenge_method: "S256",
        }),
      );

      expect(res.status).toBe(302);
      assert.exists(
        new URL(res.headers.get("Location")!).searchParams.get("code"),
      );
    });

    it("leaves the challenge shape to a server that registered its own challenge method", async () => {
      const services = createTestServices();
      await services.userService.add(testUser, "password");
      await services.clientService.add(testClient, "secret", testUser.id);
      const customServer = new HonoAuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            authorizationCodeService: services.authorizationCodeService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
        }),
        grants: {
          authorizationCode: new AuthorizationCodeGrant({
            challengeMethods: {
              "first-8": (verifier) => Promise.resolve(verifier.slice(0, 8)),
            },
          }),
        },
      });

      const res = await authorizeApp(customServer).request(
        authorizeUrl({
          code_challenge: "abcdefgh",
          code_challenge_method: "first-8",
        }),
      );

      expect(res.status).toBe(302);
      assert.exists(
        new URL(res.headers.get("Location")!).searchParams.get("code"),
      );
    });
  });

  describe("omitted code_challenge_method", () => {
    function authorizeApp(): Hono {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () =>
            Promise.resolve({
              user: testUser,
              authorizedScope: new Scope("read"),
            }),
        }),
      );
      return app;
    }

    async function authorize(
      app: Hono,
      params: Record<string, string>,
    ): Promise<URL> {
      const url = new URL("http://localhost/oauth2/authorize");
      for (const [key, value] of Object.entries({
        response_type: "code",
        client_id: "client-1",
        state: "xyz",
        scope: "read",
        redirect_uri: "https://example.com/callback",
        ...params,
      })) {
        url.searchParams.set(key, value);
      }
      const res = await app.request(url.pathname + url.search);
      expect(res.status).toBe(302);
      return new URL(res.headers.get("Location")!);
    }

    async function exchange(
      app: Hono,
      code: string,
      verifier: string,
    ): Promise<Response> {
      return await app.request(
        "/oauth2/token",
        formRequestInit(
          {
            grant_type: "authorization_code",
            code,
            redirect_uri: "https://example.com/callback",
            code_verifier: verifier,
          },
          basicAuthHeader("client-1", "secret"),
        ),
      );
    }

    it("verifies the challenge as S256, not as RFC 7636's plain default", async () => {
      const app = authorizeApp();
      const verifier = generateCodeVerifier();
      const location = await authorize(app, {
        code_challenge: await generateCodeChallenge(verifier),
      });
      const code = location.searchParams.get("code");
      assert.exists(code);

      const res = await exchange(app, code, verifier);

      expect(res.status).toBe(200);
      assert.exists((await res.json()).access_token);
    });

    it("refuses a verifier sent back as its own challenge", async () => {
      const app = authorizeApp();
      const verifier = generateCodeVerifier();
      const location = await authorize(app, { code_challenge: verifier });
      const code = location.searchParams.get("code");
      assert.exists(code);

      const res = await exchange(app, code, verifier);

      expect(res.status).toBe(400);
      const body = await res.json();
      expect(body.error).toBe("invalid_grant");
      expect(body.access_token).toBe(undefined);
    });

    for (const method of ["plain", "S512", "toString", "__proto__"]) {
      it(`refuses ${method} as a code_challenge_method by default`, async () => {
        const location = await authorize(authorizeApp(), {
          code_challenge: await generateCodeChallenge(generateCodeVerifier()),
          code_challenge_method: method,
        });

        expect(location.searchParams.get("error")).toBe("invalid_request");
        expect(location.searchParams.get("error_description")).toBe(
          "unsupported code_challenge_method",
        );
        expect(location.searchParams.get("code")).toBe(null);
      });
    }
  });

  describe("metadata PKCE advertisement (RFC 8414)", () => {
    it("advertises every own challenge method the authorization code grant accepts", async () => {
      const services = createTestServices();
      const plainOnPrototype = {
        plain: (verifier: string) => Promise.resolve(verifier),
      };
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          challengeMethods: Object.assign(Object.create(plainOnPrototype), {
            S256: challengeMethods.S256,
            "S256-alt": challengeMethods.S256,
          }),
        }),
        {
          clientService: services.clientService,
          tokenService: services.tokenService,
          authorizationCodeService: services.authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );
      const metadataServer = new HonoAuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({
          services: servicesOf(grant),
          issuer: "https://auth.example.com",
        }),
        grants: { authorizationCode: grant },
      });

      const res = await metadataServer.handleMetadataRequest(
        new Request(
          "https://auth.example.com/.well-known/oauth-authorization-server",
        ),
      );

      expect((await res.json()).code_challenge_methods_supported).toStrictEqual(
        ["S256", "S256-alt"],
      );
    });

    it("omits code_challenge_methods_supported without an authorization code grant", async () => {
      const services = createTestServices();
      const metadataServer = new HonoAuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
        }),
        grants: {
          clientCredentials: new ClientCredentialsGrant(),
        },
      });

      const res = await metadataServer.handleMetadataRequest(
        new Request(
          "https://auth.example.com/.well-known/oauth-authorization-server",
        ),
      );

      expect((await res.json()).code_challenge_methods_supported).toBe(
        undefined,
      );
    });
  });

  describe("individual handler factories", () => {
    it("can be mounted individually at custom paths", async () => {
      const app = new Hono();
      app.post("/custom/token", server.tokenHandler());
      app.get("/custom/meta", server.metadataHandler());

      const metaRes = await app.request("/custom/meta");
      expect(metaRes.status).toBe(200);
      const meta = await metaRes.json();
      expect(meta.issuer).toBe("https://auth.example.com");

      const tokenRes = await app.request(
        "/custom/token",
        formRequestInit(
          { grant_type: "client_credentials" },
          basicAuthHeader("client-1", "secret"),
        ),
      );
      expect(tokenRes.status).toBe(200);
    });
  });

  describe("protect() on the held resource server", () => {
    it("protects a route on the same Hono app with a token issued here", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );
      app.use("/api/*", server.protect());
      app.get("/api/me", (c) => {
        const ctx = server.getContext(c);
        return c.json({ clientId: ctx.client.id });
      });

      const tokenRes = await app.request(
        "/oauth2/token",
        formRequestInit(
          { grant_type: "client_credentials" },
          basicAuthHeader("client-1", "secret"),
        ),
      );
      const { access_token } = await tokenRes.json();

      const apiRes = await app.request("/api/me", {
        headers: { Authorization: `Bearer ${access_token}` },
      });

      expect(apiRes.status).toBe(200);
      const body = await apiRes.json();
      expect(body.clientId).toBe("client-1");
    });
  });

  describe("authenticate() and handleAuthError()", () => {
    it("authenticates inline and answers a missing token with a 401 challenge", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );
      app.get("/inline", async (c) => {
        try {
          const ctx = await server.authenticate(c);
          return c.json({ clientId: ctx.client.id });
        } catch (error) {
          return server.handleAuthError(error);
        }
      });

      const refused = await app.request("/inline");
      expect(refused.status).toBe(401);
      expect(refused.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service"',
      );

      const tokenRes = await app.request(
        "/oauth2/token",
        formRequestInit(
          { grant_type: "client_credentials" },
          basicAuthHeader("client-1", "secret"),
        ),
      );
      const { access_token } = await tokenRes.json();
      const accepted = await app.request("/inline", {
        headers: { Authorization: `Bearer ${access_token}` },
      });
      expect(await accepted.json()).toStrictEqual({ clientId: "client-1" });
    });
  });

  describe("requireScope() on the held resource server", () => {
    it("enforces per-route scopes after a single protect()", async () => {
      const app = new Hono();
      app.route(
        "/oauth2",
        server.routes({
          authenticateUser: () => Promise.resolve({ user: testUser }),
        }),
      );
      app.use("/api/*", server.protect());
      app.get("/api/read", server.requireScope("read"), (c) => c.text("r"));
      app.post("/api/write", server.requireScope("write"), (c) => c.text("w"));
      app.put(
        "/api/write",
        server.require({ scope: new Scope("write") }),
        (c) => c.text("w"),
      );

      const tokenRes = await app.request(
        "/oauth2/token",
        formRequestInit(
          {
            grant_type: "client_credentials",
            scope: "read",
          },
          basicAuthHeader("client-1", "secret"),
        ),
      );
      const { access_token } = await tokenRes.json();

      const read = await app.request("/api/read", {
        headers: { Authorization: `Bearer ${access_token}` },
      });
      expect(read.status).toBe(200);

      const write = await app.request("/api/write", {
        method: "POST",
        headers: { Authorization: `Bearer ${access_token}` },
      });
      expect(write.status).toBe(403);
      expect(
        write.headers.get("WWW-Authenticate")?.includes("insufficient_scope"),
      ).toStrictEqual(true);

      const put = await app.request("/api/write", {
        method: "PUT",
        headers: { Authorization: `Bearer ${access_token}` },
      });
      expect(put.status).toBe(403);
    });
  });
});

describe("HonoAuthorizationServer request target authority", () => {
  function createRecordingServer() {
    const services = createTestServices();
    const resolved: string[] = [];
    const server = new HonoAuthorizationServer({
      resolve: (request) => {
        resolved.push(request.url);
        return {
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: new URL(request.url).origin,
        };
      },
      grants: {
        clientCredentials: new ClientCredentialsGrant(),
      },
    });
    const app = server.routes({
      authenticateUser: () => Promise.resolve({ user: testUser }),
    });
    app.get("/api/me", server.protect(), (c) => c.text("ok"));
    return { app, resolved };
  }

  const endpoints = Object.entries(ENDPOINT_PATHS).map(([key, path]) => ({
    path,
    method: ENDPOINT_METHODS[key as keyof typeof ENDPOINT_PATHS][0],
  }));

  it.each([...endpoints, { path: "/api/me", method: "GET" }])(
    "refuses $method $path sent as an absolute-form target naming another host",
    async ({ path, method }) => {
      const { app, resolved } = createRecordingServer();
      await using listening = await serve(app.fetch);

      const refused = await requestTarget(
        listening.origin,
        `http://evil.example${path}`,
        { method },
      );

      expect(refused.status, refused.body).toBe(400);
      expect(JSON.parse(refused.body)).toStrictEqual({
        error: "invalid_request",
        error_description:
          "request target names a different host than the Host header",
      });
      expect(resolved).toStrictEqual([]);
    },
  );

  it.each([...endpoints, { path: "/api/me", method: "GET" }])(
    "refuses $method $path sent as an absolute-form target with no Host header",
    async ({ path, method }) => {
      const { app, resolved } = createRecordingServer();
      await using listening = await serve(app.fetch);

      const refused = await requestTargetHttp10(
        listening.origin,
        `http://evil.example${path}`,
        { method },
      );

      expect(refused.status, refused.body).toBe(400);
      expect(JSON.parse(refused.body)).toStrictEqual({
        error: "invalid_request",
        error_description:
          "request target names a host but the request has no Host header",
      });
      expect(resolved).toStrictEqual([]);
    },
  );

  it("serves an origin-form target sent with no Host header for the configured hostname", async () => {
    const { app, resolved } = createRecordingServer();
    await using listening = await serve(app.fetch);

    const served = await requestTargetHttp10(
      listening.origin,
      ENDPOINT_PATHS.metadata,
    );

    expect(served.status, served.body).toBe(200);
    expect(resolved).toHaveLength(1);
    expect(new URL(resolved[0]!).host).not.toBe("evil.example");
  });

  it("serves an in-process request built from a path, which carries no Host header", async () => {
    const { app, resolved } = createRecordingServer();

    const served = await app.request(ENDPOINT_PATHS.metadata);

    expect(served.status).toBe(200);
    expect(resolved).toStrictEqual([
      `http://localhost${ENDPOINT_PATHS.metadata}`,
    ]);
  });

  describe("a middleware that rebuilds the request with the forwarded public URL", () => {
    function behindForwardingMiddleware(setHost: boolean) {
      const { app, resolved } = createRecordingServer();
      const outer = new Hono();
      outer.use(async (c, next) => {
        const forwardedHost = c.req.header("x-forwarded-host");
        if (forwardedHost === "auth.example.com") {
          const { pathname, search } = new URL(c.req.url);
          const publicUrl = new URL(
            pathname + search,
            `https://${forwardedHost}`,
          );
          const { method, headers, body } = c.req.raw;
          const init: RequestInit & { duplex: "half" } = {
            method,
            headers,
            body,
            duplex: "half",
          };
          c.req.raw = new Request(publicUrl, init);
          if (setHost) c.req.raw.headers.set("host", publicUrl.host);
        }
        await next();
      });
      outer.route("/", app);
      return { outer, resolved };
    }

    it("is refused when it leaves the original Host header", async () => {
      const { outer, resolved } = behindForwardingMiddleware(false);
      await using listening = await serve(outer.fetch);

      const refused = await requestTarget(
        listening.origin,
        ENDPOINT_PATHS.metadata,
        { headers: { "x-forwarded-host": "auth.example.com" } },
      );

      expect(refused.status, refused.body).toBe(400);
      expect(resolved).toStrictEqual([]);
    });

    it("is served for the public host when it also sets Host", async () => {
      const { outer, resolved } = behindForwardingMiddleware(true);
      await using listening = await serve(outer.fetch);

      const served = await requestTarget(
        listening.origin,
        ENDPOINT_PATHS.metadata,
        { headers: { "x-forwarded-host": "auth.example.com" } },
      );

      expect(served.status, served.body).toBe(200);
      expect(JSON.parse(served.body).issuer).toBe("https://auth.example.com");
      expect(resolved).toStrictEqual([
        `https://auth.example.com${ENDPOINT_PATHS.metadata}`,
      ]);
    });

    it("is served for a token request with a body when it also sets Host", async () => {
      const { outer } = behindForwardingMiddleware(true);
      await using listening = await serve(outer.fetch);

      const response = await fetch(
        `${listening.origin}${ENDPOINT_PATHS.token}`,
        {
          method: "POST",
          headers: {
            "x-forwarded-host": "auth.example.com",
            "content-type": "application/x-www-form-urlencoded",
          },
          body: "grant_type=client_credentials&client_id=nobody&client_secret=x",
        },
      );

      expect(response.status).toBe(401);
      expect((await response.json()).error).toBe("invalid_client");
    });
  });

  it("serves metadata for the host in the Host header from an absolute-form target that names it", async () => {
    const { app, resolved } = createRecordingServer();
    await using listening = await serve(app.fetch);

    const served = await requestTarget(
      listening.origin,
      `${listening.origin}${ENDPOINT_PATHS.metadata}`,
    );

    expect(served.status).toBe(200);
    expect(JSON.parse(served.body).issuer).toBe(listening.origin);
    expect(resolved).toStrictEqual([
      `${listening.origin}${ENDPOINT_PATHS.metadata}`,
    ]);
  });
});
