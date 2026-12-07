import { Secret, SECRET_PLACEHOLDER } from "../models/secret.ts";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { rejection, thrown } from "../_test_assert.ts";
import { FakeTime } from "../_test_fake-time.ts";
import { Scope } from "../models/scope.ts";
import { OAuth2Error, ServerError } from "../errors.ts";
import { ResourceServer } from "./resource-server.ts";
import type { Token } from "../models/token.ts";
import {
  basicAuthHeader,
  formRequest,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
} from "../testing/_test_fixtures.ts";
import { ClientCredentialsGrant } from "./grants/client-credentials.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import { DeviceAuthorizationGrant } from "./grants/device-authorization.ts";
import type {
  AuthenticateUserFn,
  HandleConsentFn,
} from "./authorization-server.ts";
import {
  AuthorizationServer,
  type AuthorizationServerOptions,
  type RotatedOutRevocationEvent,
} from "./authorization-server.ts";
import type { Grant } from "./grants/grant.ts";
import {
  generateSigningKey,
  StaticSigningKeyProvider,
} from "./signing-keys.ts";
import { isPublicSuffix } from "./public-suffix/mod.ts";
import type { IsPublicSuffix } from "./redirect-uri.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "./services/token.ts";
import type { AuthenticatedClient } from "./client-authentication.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

/** A grant that dispatches token requests but serves no endpoint of its own. */
class TokenOnlyGrant implements Grant<{ client: TestClient; user: TestUser }> {
  readonly grantType: string;

  constructor(grantType: string) {
    this.grantType = grantType;
  }

  readonly issuesIdToken = true;

  authenticateClient(): Promise<AuthenticatedClient<TestClient>> {
    return Promise.resolve({ client: testClient, method: "none" });
  }

  token(): Promise<Token<{ client: TestClient; user: TestUser }>> {
    return Promise.reject(new Error("not implemented"));
  }
}

function createDeviceServer(
  options: { verificationUri?: string } = {
    verificationUri: "https://auth.example.com/device",
  },
) {
  const services = createTestServices();
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService({
    clientService: services.clientService,
    userService: services.userService,
  });
  const deviceGrant = withServices(new DeviceAuthorizationGrant(), {
    clientService: services.clientService,
    tokenService: services.tokenService,
    deviceAuthorizationService,
    tokenPolicy,
    tokenGenerator,
  });
  const server = new AuthorizationServer({
    resolve: () => ({
      services: {
        clientService: services.clientService,
        tokenService: services.tokenService,
        deviceAuthorizationService,
        tokenPolicy,
        tokenGenerator,
      },
      issuer: "https://auth.example.com",
      verificationUri: options.verificationUri,
    }),
    grants: { deviceCode: deviceGrant },
  });
  return { server, ...services, deviceAuthorizationService };
}

function deviceRequest(
  body: Record<string, string>,
  headers: Record<string, string> = {},
): Request {
  return formRequest("http://localhost/device_authorization", body, headers);
}

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = {
  id: "client-1",
  confidential: true,
  grants: ["client_credentials", "authorization_code", "refresh_token"],
  redirectUris: ["https://example.com/callback"],
};

function createTestServices() {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
    authorizationCodeService,
  });
  return { userService, clientService, tokenService, authorizationCodeService };
}

function createTestServer(
  options: {
    isPublicSuffix?: IsPublicSuffix;
    canIntrospectToken?: AuthorizationServerOptions<{
      client: TestClient;
      user: TestUser;
    }>["canIntrospectToken"];
    introspectionClaims?: (
      token: Token<{ client: TestClient; user: TestUser }>,
    ) => Record<string, unknown>;
    claimsSupported?: string[];
    maxBodyBytes?: number;
    discoveryCacheControl?: string;
    resolveExtra?: () => {
      claimsSupported?: string[];
    };
  } = { isPublicSuffix },
) {
  const services = createTestServices();

  const clientCredentialsGrant = withServices(new ClientCredentialsGrant(), {
    clientService: services.clientService,
    tokenService: services.tokenService,
    tokenPolicy,
    tokenGenerator,
  });

  const refreshTokenGrant = withServices(new RefreshTokenGrant(), {
    clientService: services.clientService,
    tokenService: services.tokenService,
    tokenPolicy,
    tokenGenerator,
  });

  const authorizationCodeGrant = withServices(
    new AuthorizationCodeGrant({
      allowRefreshToken: true,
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

  const server = new AuthorizationServer({
    resolve: () => ({
      services: {
        clientService: services.clientService,
        tokenService: services.tokenService,
        authorizationCodeService: services.authorizationCodeService,
        tokenPolicy,
        tokenGenerator,
      },
      issuer: "https://auth.example.com",
      ...options.resolveExtra?.(),
    }),
    grants: {
      clientCredentials: clientCredentialsGrant,
      refreshToken: refreshTokenGrant,
      authorizationCode: authorizationCodeGrant,
    },
    claimsSupported: options.claimsSupported,
    discoveryCacheControl: options.discoveryCacheControl,
    isPublicSuffix: options.isPublicSuffix,
    introspectionClaims: options.introspectionClaims,
    canIntrospectToken: options.canIntrospectToken,
    maxBodyBytes: options.maxBodyBytes,
  });

  return {
    server,
    ...services,
    authorizationCodeGrant,
  };
}

async function setupTestData(services: ReturnType<typeof createTestServices>) {
  await services.userService.add(testUser, "password");
  await services.clientService.add(testClient, "secret", testUser.id);
}

describe("AuthorizationServer", () => {
  describe("constructor", () => {
    it("holds a resource server built from its own options", () => {
      const { server } = createTestServer();
      expect(server.resourceServer).toBeInstanceOf(ResourceServer);
      server.throwOnError = true;
      expect(server.resourceServer.throwOnError).toBe(true);
    });

    it("should set issuer", async () => {
      const { server } = createTestServer();
      const context = await server.authorizationContext(
        new Request("http://localhost/token"),
      );
      expect(context.issuer).toBe("https://auth.example.com");
    });

    it("should copy grants", () => {
      const { server } = createTestServer();
      expect(typeof server.grants.clientCredentials).toBe("object");
    });

    function grantServerServices() {
      const services = createTestServices();
      return {
        clientService: services.clientService,
        tokenService: services.tokenService,
        tokenPolicy,
        tokenGenerator,
      };
    }

    it("refuses the removed subjectOf option instead of ignoring it", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services, issuer: "https://auth.example.com" }),
            grants: {},
            subjectOf: (user: { id: string }) => `acct:${user.id}`,
          } as never),
        TypeError,
        "AuthorizationServer no longer takes subjectOf",
      );
    });

    it("refuses services and resolve together", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            services,
            resolve: () => ({ services }),
            grants: {},
          }),
        TypeError,
        "give either services or resolve, not both",
      );
    });

    it("refuses options with neither services nor resolve", () => {
      thrown(
        () => new AuthorizationServer({ grants: {} } as never),
        TypeError,
        "give services or resolve",
      );
    });

    it("refuses a resolve that is not a function", () => {
      thrown(
        () =>
          new AuthorizationServer({
            resolve: "nope" as never,
            grants: {},
          }),
        TypeError,
        "resolve must be a function",
      );
    });

    it("refuses an issuer or endpoint option beside resolve", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services }),
            issuer: "https://auth.example.com",
            tokenEndpoint: "https://auth.example.com/oauth/token",
            grants: {},
          }),
        TypeError,
        "with resolve, return issuer, tokenEndpoint from resolve",
      );
    });

    it("serves every request from services given directly", async () => {
      const services = grantServerServices();
      const server = new AuthorizationServer({
        services,
        issuer: "https://auth.example.com",
        tokenEndpoint: "https://auth.example.com/oauth/token",
        grants: {},
      });
      const response = await server.handleMetadataRequest(
        new Request(
          "https://auth.example.com/.well-known/oauth-authorization-server",
        ),
      );
      const metadata = (await response.json()) as Record<string, unknown>;
      expect(metadata.issuer).toBe("https://auth.example.com");
      expect(metadata.token_endpoint).toBe(
        "https://auth.example.com/oauth/token",
      );
    });

    it("throws when a slot holds a grant of another grant type", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services, issuer: "https://auth.example.com" }),
            grants: {
              clientCredentials: new RefreshTokenGrant() as never,
            },
          }),
        Error,
        'the clientCredentials slot serves "client_credentials" but its grant uses "refresh_token"',
      );
    });

    it("throws when an extra grant's grant type is not visible ASCII", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services, issuer: "https://auth.example.com" }),
            grants: { extra: [new TokenOnlyGrant("urn:example:my grant")] },
          }),
        Error,
        'the extra grant\'s grant type "urn:example:my grant" is not a non-empty string of visible ASCII',
      );
    });

    it("throws when an extra grant uses a built-in grant type", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services, issuer: "https://auth.example.com" }),
            grants: { extra: [new ClientCredentialsGrant()] },
          }),
        Error,
        'the extra grant "client_credentials" uses a built-in grant type; register it in its own slot',
      );
    });

    it("throws when two extra grants use one grant type", () => {
      const services = grantServerServices();
      const grant = (): TokenOnlyGrant =>
        new TokenOnlyGrant("urn:example:grant-type:custom");
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services, issuer: "https://auth.example.com" }),
            grants: { extra: [grant(), grant()] },
          }),
        Error,
        'two grants use the grant type "urn:example:grant-type:custom"; register one',
      );
    });

    it("refuses a request whose services lack one a slotted grant needs", async () => {
      const services = createTestServices();
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
        }),
        grants: { authorizationCode: new AuthorizationCodeGrant() },
      });
      await rejection(
        () =>
          server.authorizationContext(
            new Request("https://auth.example.com/token"),
          ),
        ServerError,
        "the authorization_code grant needs authorizationCodeService, which the services do not provide",
      );
    });

    it("refuses a request whose token store lacks a method a grant calls", async () => {
      const services = createTestServices();
      const { exchangeCode: _exchangeCode, ...withoutExchange } =
        Object.fromEntries(
          [
            ...Object.getOwnPropertyNames(
              Object.getPrototypeOf(services.tokenService),
            ),
          ].map((name) => [
            name,
            (services.tokenService as unknown as Record<string, unknown>)[name],
          ]),
        );
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: withoutExchange as never,
            authorizationCodeService: services.authorizationCodeService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
        }),
        grants: { authorizationCode: new AuthorizationCodeGrant() },
      });
      await rejection(
        () =>
          server.authorizationContext(
            new Request("https://auth.example.com/token"),
          ),
        ServerError,
        "the authorization_code grant needs tokenService.exchangeCode, which the services do not provide",
      );
    });

    it("refuses a request whose services hold null for one an extra grant needs", async () => {
      const services = grantServerServices();
      const custom = Object.assign(
        new TokenOnlyGrant("urn:example:grant-type:custom"),
        { requiredServices: { auditLog: ["record"] } },
      );
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({
          services: { ...services, auditLog: null } as never,
          issuer: "https://auth.example.com",
        }),
        grants: { extra: [custom] },
      });
      await rejection(
        () =>
          server.authorizationContext(
            new Request("https://auth.example.com/token"),
          ),
        ServerError,
        "the urn:example:grant-type:custom grant needs auditLog, which the services do not provide",
      );
    });

    it("refuses a custom grant whose client authentication names no method", async () => {
      const services = createTestServices();
      await setupTestData(services);
      const custom = new TokenOnlyGrant("urn:example:grant-type:custom");
      custom.authenticateClient = () =>
        Promise.resolve({
          client: testClient,
        } as AuthenticatedClient<TestClient>);
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
        }),
        grants: { extra: [custom] },
        throwOnError: true,
      });
      await rejection(
        () =>
          server.handleTokenRequest(
            formRequest("https://auth.example.com/token", {
              grant_type: "urn:example:grant-type:custom",
            }),
          ),
        ServerError,
        "the urn:example:grant-type:custom client authentication returned no method",
      );
    });

    it("freezes the grants it serves", () => {
      const { server } = createTestServer();
      expect(Object.isFrozen(server.grants)).toBe(true);
    });

    it("refuses a grants slot that does not exist", () => {
      const services = grantServerServices();
      thrown(
        () =>
          new AuthorizationServer({
            resolve: () => ({ services, issuer: "https://auth.example.com" }),
            grants: { clientCredential: new ClientCredentialsGrant() } as never,
          }),
        Error,
        "grants has no clientCredential slot; register a grant of another type in grants.extra",
      );
    });

    it("lists grant_types_supported in the built-in order, then extra", async () => {
      const services = grantServerServices();
      const server = new AuthorizationServer({
        resolve: () => ({ services, issuer: "https://auth.example.com" }),
        grants: {
          extra: [new TokenOnlyGrant("urn:example:grant-type:custom")],
          clientCredentials: new ClientCredentialsGrant(),
          refreshToken: new RefreshTokenGrant(),
        },
      });
      const metadata = server.getMetadata(
        await server.authorizationContext(
          new Request("https://auth.example.com/token"),
        ),
      );
      expect(metadata.grant_types_supported).toEqual([
        "refresh_token",
        "client_credentials",
        "urn:example:grant-type:custom",
      ]);
    });
  });

  describe("bearerToken", () => {
    it("should create bearer token response body", () => {
      const { server } = createTestServer();
      const token: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      };

      const body = server.bearerToken(token);

      expect(body.token_type).toBe("Bearer");
      expect(body.access_token).toBe("access-123");
      expect(body.expires_in).toBe(3600);
    });

    it("derives expires_in from the token's own expiry, not the service default", () => {
      const { server } = createTestServer();
      const token: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 120000),
        client: testClient,
        user: testUser,
      };

      const body = server.bearerToken(token);

      expect(body.expires_in).toBe(120);
    });

    it("omits expires_in when the token has no expiry", () => {
      const { server } = createTestServer();
      const token: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("access-123"),
        client: testClient,
        user: testUser,
      };

      const body = server.bearerToken(token);

      expect(body.expires_in).toBeUndefined();
    });

    it("should include refresh-token when present", () => {
      const { server } = createTestServer();
      const token = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
      };

      const body = server.bearerToken(token);

      expect(body.refresh_token).toBe("refresh-123");
    });

    it("should include scope when present", () => {
      const { server } = createTestServer();
      const token: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write"),
      };

      const body = server.bearerToken(token);

      expect(body.scope).toBe("read write");
    });
  });

  describe("createTokenResponse", () => {
    it("should create JSON response with correct headers", async () => {
      const { server, clientService, tokenService } = createTestServer();
      const token: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      };

      const response = await server.createTokenResponse(token, {
        services: { clientService, tokenService },
      });

      expect(response.status).toBe(200);
      expect(response.headers.get("Content-Type")).toBe(
        "application/json;charset=UTF-8",
      );
      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("Pragma")).toBe("no-cache");

      const body = await response.json();
      expect(body.access_token).toBe("access-123");
    });
  });

  describe("createErrorResponse", () => {
    it("should create error response using configured format", async () => {
      const { server } = createTestServer();
      const error = new Error("test error");

      const response = server.resourceServer.createErrorResponse(error);

      expect(response.status).toBe(500);
      const body = await response.json();
      expect(body.error).toBe("server_error");
    });

    it("should create Problem Details response when errorFormat is problem-details", async () => {
      const services = createTestServices();
      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
        }),
        grants: {},
        errorFormat: "problem-details",
      });
      const error = new OAuth2Error("test error");

      const response = server.resourceServer.createErrorResponse(error);

      expect(response.status).toBe(500);
      expect(response.headers.get("content-type")).toBe(
        "application/problem+json",
      );
      const body = await response.json();
      expect(body.error).toBe("server_error");
      expect(body.status).toBe(500);
      expect(body.title).toBe("OAuth2 Error");
    });
  });

  describe("handleTokenRequest", () => {
    let server: ReturnType<typeof createTestServer>["server"];
    let clientService: MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>;
    let tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>;
    let authorizationCodeService: MemoryAuthorizationCodeService<{
      client: TestClient;
      user: TestUser;
    }>;

    beforeEach(async () => {
      const result = createTestServer();
      server = result.server;
      clientService = result.clientService;
      tokenService = result.tokenService;
      authorizationCodeService = result.authorizationCodeService;
      await setupTestData(result);
    });

    it("should reject non-POST requests", async () => {
      const request = new Request("http://localhost/token", {
        method: "GET",
      });

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error).toBe("invalid_request");
      expect(body.error_description).toBe("method must be POST");
    });

    it("should reject wrong content type", async () => {
      const request = new Request("http://localhost/token", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      });

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description?.includes("content-type")).toBe(true);
    });

    it("should require grant_type parameter", async () => {
      const request = tokenRequest({});

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("grant_type parameter required");
    });

    it("leaves the request body unread for the caller", async () => {
      const request = tokenRequest(
        { grant_type: "client_credentials" },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(200);
      expect(request.bodyUsed).toBe(false);
      const body = await request.formData();
      expect(body.get("grant_type")).toBe("client_credentials");
    });

    it("refuses introspection by a public client with invalid_client", async () => {
      const result = createTestServer();
      await setupTestData(result);
      await result.clientService.add({ id: "public-client", grants: [] });
      const token = await result.tokenService.saveRefreshToken({
        accessToken: new Secret("owned-access"),
        refreshToken: new Secret("owned-refresh"),
        accessTokenExpiresAt: new Date(Date.now() + 300_000),
        refreshTokenExpiresAt: new Date(Date.now() + 600_000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      });
      const response = await result.server.handleIntrospectionRequest(
        formRequest("http://localhost/introspect", {
          token: token.accessToken.expose(),
          client_id: "public-client",
        }),
      );
      expect(response.status).toBe(401);
      expect((await response.json()).error).toBe("invalid_client");
    });

    it("answers invalid_client when a public client presents a secret it was never issued", async () => {
      const publicClient: TestClient = {
        id: "stray-secret-client",
        grants: ["refresh_token"],
      };
      await clientService.add(publicClient);

      const asPublic = await server.handleTokenRequest(
        tokenRequest({
          grant_type: "refresh_token",
          client_id: publicClient.id,
          refresh_token: "unknown",
        }),
      );
      expect(asPublic.status).toBe(400);
      expect((await asPublic.json()).error).toBe("invalid_grant");

      const response = await server.handleTokenRequest(
        tokenRequest({
          grant_type: "refresh_token",
          client_id: publicClient.id,
          client_secret: "never-issued",
          refresh_token: "unknown",
        }),
      );

      expect(response.status).toBe(401);
      const body = await response.json();
      expect(body.error).toBe("invalid_client");
      expect(body.error_description).toBe("client authentication failed");
    });

    it("should reject unsupported grant type", async () => {
      const request = tokenRequest({ grant_type: "unknown" });

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(400);
      const responseBody = await response.json();
      expect(responseBody.error).toBe("unsupported_grant_type");
    });

    it("should reject client not authorized for grant type", async () => {
      const limitedClient: TestClient = {
        id: "limited-client",
        confidential: true,
        grants: ["authorization_code"],
      };
      await clientService.add(limitedClient, "secret");

      const request = tokenRequest(
        { grant_type: "client_credentials" },
        basicAuthHeader("limited-client", "secret"),
      );

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(400);
      expect(response.headers.get("WWW-Authenticate")).toBeNull();
      const responseBody = await response.json();
      expect(responseBody.error).toBe("unauthorized_client");
    });

    describe("a grant issued to another client", () => {
      const otherClient: TestClient = {
        id: "other-client",
        confidential: true,
        grants: ["authorization_code", "refresh_token"],
        redirectUris: ["https://other.example.com/callback"],
      };

      beforeEach(async () => {
        await clientService.add(otherClient, "other-secret");
      });

      it("answers invalid_grant, not a client authentication failure, for another client's code", async () => {
        await authorizationCodeService.save({
          code: new Secret("their-code"),
          expiresAt: new Date(Date.now() + 300000),
          client: otherClient,
          user: testUser,
        });

        const response = await server.handleTokenRequest(
          tokenRequest(
            { grant_type: "authorization_code", code: "their-code" },
            basicAuthHeader("client-1", "secret"),
          ),
        );

        expect(response.status).toBe(400);
        expect(response.headers.get("WWW-Authenticate")).toBeNull();
        expect(await response.json()).toStrictEqual({
          error: "invalid_grant",
          error_description: "code was issued to another client",
        });
      });

      it("answers invalid_grant for another client's refresh token and leaves it live", async () => {
        await tokenService.saveRefreshToken({
          accessToken: new Secret("their-access"),
          refreshToken: new Secret("their-refresh"),
          client: otherClient,
          user: testUser,
        });

        const response = await server.handleTokenRequest(
          tokenRequest(
            { grant_type: "refresh_token", refresh_token: "their-refresh" },
            basicAuthHeader("client-1", "secret"),
          ),
        );

        expect(response.status).toBe(400);
        expect(response.headers.get("WWW-Authenticate")).toBeNull();
        expect(await response.json()).toStrictEqual({
          error: "invalid_grant",
          error_description: "refresh_token was issued to another client",
        });
        expect(
          (await tokenService.getRefreshToken("their-refresh"))?.client.id,
        ).toBe("other-client");
      });
    });

    it("sends WWW-Authenticate on 401 when Basic credentials are invalid", async () => {
      const request = tokenRequest(
        { grant_type: "client_credentials" },
        basicAuthHeader("client-1", "wrong-secret"),
      );

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(401);
      const responseBody = await response.json();
      expect(responseBody.error).toBe("invalid_client");
      expect(response.headers.get("WWW-Authenticate") ?? "").toContain("Basic");
    });

    it("should handle client-credentials grant", async () => {
      const request = tokenRequest(
        { grant_type: "client_credentials" },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(200);
      const responseBody = await response.json();
      expect(responseBody.token_type).toBe("Bearer");
      expect(typeof responseBody.access_token).toBe("string");
    });

    it("should handle refresh-token grant", async () => {
      const existingToken = {
        accessToken: new Secret("old-access"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-123"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(existingToken);

      const request = tokenRequest(
        {
          grant_type: "refresh_token",
          refresh_token: "refresh-123",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(200);
      const responseBody = await response.json();
      expect(typeof responseBody.access_token).toBe("string");
    });

    it("should handle authorization-code grant", async () => {
      const authCode = {
        code: new Secret("auth-code-123"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(authCode);

      const request = tokenRequest(
        {
          grant_type: "authorization_code",
          code: "auth-code-123",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleTokenRequest(request);

      expect(response.status).toBe(200);
      const responseBody = await response.json();
      expect(typeof responseBody.access_token).toBe("string");
      expect(typeof responseBody.refresh_token).toBe("string");
    });
  });

  describe("parseAuthorizeParameters", () => {
    it("should parse all authorization parameters", () => {
      const { server } = createTestServer();
      const url =
        "http://localhost/authorize?response_type=code&client_id=client-1&redirect_uri=https://example.com/callback&state=xyz&scope=read%20write&code_challenge=challenge&code_challenge_method=S256";
      const request = new Request(url);

      const params = server.parseAuthorizeParameters(request);

      expect(params.responseType).toBe("code");
      expect(params.clientId).toBe("client-1");
      expect(params.redirectUri).toBe("https://example.com/callback");
      expect(params.state).toBe("xyz");
      expect(params.scope).toBe("read write");
      expect(params.challenge).toBe("challenge");
      expect(params.challengeMethod).toBe("S256");
    });

    it("should return undefined for missing parameters", () => {
      const { server } = createTestServer();
      const request = new Request("http://localhost/authorize");

      const params = server.parseAuthorizeParameters(request);

      expect(params.responseType).toBe(undefined);
      expect(params.clientId).toBe(undefined);
    });
  });

  describe("handleAuthorizeRequest", () => {
    let server: ReturnType<typeof createTestServer>["server"];
    let clientService: MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>;
    let authorizationCodeService: MemoryAuthorizationCodeService<{
      client: TestClient;
      user: TestUser;
    }>;

    const authenticateUser = () =>
      Promise.resolve({
        user: testUser,
        authorizedScope: new Scope("read write"),
      });

    beforeEach(async () => {
      const result = createTestServer();
      server = result.server;
      clientService = result.clientService;
      authorizationCodeService = result.authorizationCodeService;
      await setupTestData(result);
    });

    it("forbids storing the redirect that carries the code", async () => {
      const response = await server.handleAuthorizeRequest(
        new Request(
          "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
        ),
        authenticateUser,
      );

      expect(response.status).toBe(302);
      expect(
        new URL(response.headers.get("Location")!).searchParams.has("code"),
      ).toBe(true);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    });

    it("forbids storing the redirect that carries an error", async () => {
      const response = await server.handleAuthorizeRequest(
        new Request(
          "http://localhost/authorize?response_type=token&client_id=client-1&state=xyz",
        ),
        authenticateUser,
      );

      expect(response.status).toBe(302);
      expect(
        new URL(response.headers.get("Location")!).searchParams.get("error"),
      ).toBe("unsupported_response_type");
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    });

    describe("what authenticateUser is told about the request", () => {
      const trusted: TestClient = {
        id: "trusted",
        grants: ["authorization_code"],
        redirectUris: ["https://trusted.example.com/callback"],
      };
      const other: TestClient = {
        id: "other",
        grants: ["authorization_code"],
        redirectUris: [
          "https://other.example.com/callback",
          "https://other.example.com/second",
        ],
      };

      type SignIn = AuthenticateUserFn<{ client: TestClient; user: TestUser }>;

      beforeEach(async () => {
        await clientService.add(trusted);
        await clientService.add(other);
      });

      it("passes the validated client, requested scope and redirect URI", async () => {
        const signIn = vi.fn<SignIn>(authenticateUser);
        const response = await server.handleAuthorizeRequest(
          new Request(
            "http://localhost/authorize?response_type=code&client_id=other&state=xyz&scope=write%20read&redirect_uri=https%3A%2F%2Fother.example.com%2Fsecond",
          ),
          signIn,
        );

        expect(response.status).toBe(302);
        const authentication = signIn.mock.calls[0]?.[1];
        expect(authentication?.client).toStrictEqual(other);
        expect(authentication?.requestedScope?.toString()).toBe("write read");
        expect(authentication?.redirectUri).toBe(
          "https://other.example.com/second",
        );
      });

      it("names the registered redirect URI the code will go to when the request omits it, and no scope when none was asked", async () => {
        const signIn = vi.fn<SignIn>(authenticateUser);
        await server.handleAuthorizeRequest(
          new Request(
            "http://localhost/authorize?response_type=code&client_id=trusted&state=xyz",
          ),
          signIn,
        );

        const authentication = signIn.mock.calls[0]?.[1];
        expect(authentication?.redirectUri).toBe(
          "https://trusted.example.com/callback",
        );
        expect(authentication?.requestedScope).toBeUndefined();
      });

      it("names the client and scope the code is issued for when bracketed look-alike parameters lead the query", async () => {
        const filler = Array.from(
          { length: 998 },
          (_, index) => `f${index}=x`,
        ).join("&");
        const signIn = vi.fn<SignIn>(authenticateUser);
        const response = await server.handleAuthorizeRequest(
          new Request(
            `http://localhost/authorize?client_id%5B%5D=trusted&scope%5B%5D=read&${filler}&response_type=code&client_id=other&redirect_uri=https%3A%2F%2Fother.example.com%2Fcallback&scope=read%20write&state=xyz`,
          ),
          signIn,
        );

        const authentication = signIn.mock.calls[0]?.[1];
        expect(authentication?.client.id).toBe("other");
        expect(authentication?.requestedScope?.toString()).toBe("read write");
        const code = new URL(
          response.headers.get("Location")!,
        ).searchParams.get("code");
        const issued = await authorizationCodeService.get(code ?? "");
        expect(issued?.client.id).toBe("other");
        expect(issued?.scope?.toString()).toBe("read write");
        expect(issued?.redirectUri).toBe(authentication?.redirectUri);
      });

      it.each([
        ["response_type", "response_type=code"],
        ["client_id", "client_id=trusted"],
        [
          "redirect_uri",
          "redirect_uri=https%3A%2F%2Ftrusted.example.com%2Fcallback",
        ],
        ["state", "state=other"],
        ["scope", "scope=write"],
        ["code_challenge", `code_challenge=${"b".repeat(43)}`],
        ["code_challenge_method", "code_challenge_method=S256"],
        ["nonce", "nonce=other"],
      ])(
        "refuses a repeated %s with invalid_request before anyone signs in (RFC 6749 §3.1)",
        async (name, repeat) => {
          const signIn = vi.fn<SignIn>(authenticateUser);
          const response = await server.handleAuthorizeRequest(
            new Request(
              `http://localhost/authorize?response_type=code&state=xyz&client_id=other&scope=read&redirect_uri=https%3A%2F%2Fother.example.com%2Fsecond&code_challenge=${"a".repeat(43)}&code_challenge_method=S256&nonce=n&${repeat}`,
            ),
            signIn,
          );

          expect(response.status).toBe(400);
          expect(response.headers.get("Location")).toBe(null);
          expect(await response.json()).toMatchObject({
            error: "invalid_request",
            error_description: `${name} parameter must not be repeated`,
          });
          expect(signIn).not.toHaveBeenCalled();
        },
      );

      it("refuses a repeat spelled with a percent-encoded name, which some router parsers read as another key", async () => {
        const signIn = vi.fn<SignIn>(authenticateUser);
        const response = await server.handleAuthorizeRequest(
          new Request(
            "http://localhost/authorize?response_type=code&state=xyz&client%5Fid=other&client_id=trusted&scope=read",
          ),
          signIn,
        );

        expect(response.status).toBe(400);
        expect((await response.json()).error_description).toBe(
          "client_id parameter must not be repeated",
        );
        expect(signIn).not.toHaveBeenCalled();
      });
    });

    describe("an authorization request sent as a form POST (OpenID Connect Core §3.1.2.1)", () => {
      type SignIn = AuthenticateUserFn<{ client: TestClient; user: TestUser }>;

      function formPost(
        body: string,
        init: { url?: string; contentType?: string } = {},
      ): Request {
        return new Request(init.url ?? "http://localhost/authorize", {
          method: "POST",
          headers: {
            "content-type":
              init.contentType ?? "application/x-www-form-urlencoded",
            cookie: "session=abc",
          },
          body,
        });
      }

      it("issues a code that redeems at the token endpoint", async () => {
        const signIn = vi.fn<SignIn>(authenticateUser);
        const response = await server.handleAuthorizeRequest(
          formPost(
            "response_type=code&client_id=client-1&redirect_uri=https%3A%2F%2Fexample.com%2Fcallback&state=xyz&scope=read",
          ),
          signIn,
        );

        expect(response.status).toBe(302);
        const location = new URL(response.headers.get("Location")!);
        expect(location.origin + location.pathname).toBe(
          "https://example.com/callback",
        );
        expect(location.searchParams.get("state")).toBe("xyz");
        const code = location.searchParams.get("code");
        const issued = await authorizationCodeService.get(code ?? "");
        expect(issued?.client.id).toBe("client-1");
        expect(issued?.scope?.toString()).toBe("read");

        const token = await server.handleTokenRequest(
          new Request("http://localhost/token", {
            method: "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              ...basicAuthHeader("client-1", "secret"),
            },
            body: new URLSearchParams({
              grant_type: "authorization_code",
              code: code ?? "",
              redirect_uri: "https://example.com/callback",
            }),
          }),
        );
        expect(token.status).toBe(200);
        expect((await token.json()).scope).toBe("read");
      });

      it("gives authenticateUser the GET form, whose URL carries the parameters and whose headers are the original's", async () => {
        const signIn = vi.fn<SignIn>(authenticateUser);
        await server.handleAuthorizeRequest(
          formPost("response_type=code&client_id=client-1&state=xyz", {
            url: "http://localhost/authorize?ui_locales=fr",
          }),
          signIn,
        );

        const seen = signIn.mock.calls[0]?.[0];
        expect(seen?.method).toBe("GET");
        expect(seen?.url).toBe(
          "http://localhost/authorize?ui_locales=fr&response_type=code&client_id=client-1&state=xyz",
        );
        expect(seen?.headers.get("cookie")).toBe("session=abc");
        expect(seen?.headers.has("content-type")).toBe(false);
      });

      it("drops the body's framing headers from the GET form", async () => {
        const body = "response_type=code&client_id=client-1&state=xyz";
        const signIn = vi.fn<SignIn>(authenticateUser);
        await server.handleAuthorizeRequest(
          new Request("http://localhost/authorize", {
            method: "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              "content-length": String(body.length),
              "transfer-encoding": "chunked",
              "content-encoding": "identity",
              "x-forwarded-for": "203.0.113.7",
            },
            body,
          }),
          signIn,
        );

        const headers = signIn.mock.calls[0]?.[0].headers;
        for (const name of [
          "content-type",
          "content-length",
          "transfer-encoding",
          "content-encoding",
        ]) {
          expect(headers?.has(name), name).toBe(false);
        }
        expect(headers?.get("x-forwarded-for")).toBe("203.0.113.7");
      });

      it("keeps the client's abort signal on the GET form", async () => {
        const controller = new AbortController();
        const signIn = vi.fn<SignIn>(async (request) => {
          controller.abort();
          expect(request.signal.aborted).toBe(true);
          return await authenticateUser();
        });
        const response = await server.handleAuthorizeRequest(
          new Request("http://localhost/authorize", {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: "response_type=code&client_id=client-1&state=xyz",
            signal: controller.signal,
          }),
          signIn,
        );

        expect(signIn).toHaveBeenCalledOnce();
        expect(response.status).toBe(302);
      });

      it("refuses a parameter given in both the query and the body as repeated", async () => {
        const signIn = vi.fn<SignIn>(authenticateUser);
        const response = await server.handleAuthorizeRequest(
          formPost("response_type=code&client_id=client-1&state=xyz", {
            url: "http://localhost/authorize?state=other",
          }),
          signIn,
        );

        expect(response.status).toBe(400);
        expect(await response.json()).toMatchObject({
          error: "invalid_request",
          error_description: "state parameter must not be repeated",
        });
        expect(signIn).not.toHaveBeenCalled();
      });

      it("leaves the original body readable", async () => {
        const request = formPost(
          "response_type=code&client_id=client-1&state=xyz",
        );
        const response = await server.handleAuthorizeRequest(
          request,
          authenticateUser,
        );

        expect(response.status).toBe(302);
        expect(await request.text()).toBe(
          "response_type=code&client_id=client-1&state=xyz",
        );
      });

      it("serves a POST whose URL names client_id from its query, leaving a consent form's body to the callbacks", async () => {
        const consentForm = "consent=approve&scope=read&state=form";
        let seenBody: string | undefined;
        const signIn = vi.fn<SignIn>(async (request) => {
          seenBody = await request.text();
          return await authenticateUser();
        });
        const original = formPost(consentForm, {
          url: "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&scope=read%20write",
        });
        const response = await server.handleAuthorizeRequest(original, signIn);

        expect(signIn.mock.calls[0]?.[0]).toBe(original);
        expect(seenBody).toBe(consentForm);
        expect(response.status).toBe(302);
        const location = new URL(response.headers.get("Location")!);
        expect(location.searchParams.get("state")).toBe("xyz");
        const issued = await authorizationCodeService.get(
          location.searchParams.get("code") ?? "",
        );
        expect(issued?.scope?.toString()).toBe("read write");
      });

      it.each([
        ["multipart/form-data; boundary=x", "--x--"],
        ["application/json", '{"client_id":"client-1"}'],
        [
          "text/plain;a=application/x-www-form-urlencoded",
          "client_id=client-1",
        ],
      ])(
        "refuses a %s body with invalid_request before anyone signs in",
        async (contentType, body) => {
          const signIn = vi.fn<SignIn>(authenticateUser);
          const response = await server.handleAuthorizeRequest(
            formPost(body, { contentType }),
            signIn,
          );

          expect(response.status).toBe(400);
          expect(await response.json()).toMatchObject({
            error: "invalid_request",
            error_description:
              "content-type header must be application/x-www-form-urlencoded",
          });
          expect(signIn).not.toHaveBeenCalled();
        },
      );

      it("accepts the form content type with a charset in any case", async () => {
        const response = await server.handleAuthorizeRequest(
          formPost("response_type=code&client_id=client-1&state=xyz", {
            contentType: "Application/X-WWW-Form-Urlencoded; charset=UTF-8",
          }),
          authenticateUser,
        );

        expect(response.status).toBe(302);
        expect(
          new URL(response.headers.get("Location")!).searchParams.has("code"),
        ).toBe(true);
      });

      it("refuses a body past maxBodyBytes with 413", async () => {
        const limited = createTestServer({ isPublicSuffix, maxBodyBytes: 64 });
        await setupTestData(limited);
        const signIn = vi.fn<SignIn>(authenticateUser);
        const response = await limited.server.handleAuthorizeRequest(
          formPost(
            `response_type=code&client_id=client-1&state=${"x".repeat(64)}`,
          ),
          signIn,
        );

        expect(response.status).toBe(413);
        expect((await response.json()).error).toBe("invalid_request");
        expect(signIn).not.toHaveBeenCalled();
      });
    });

    describe("an authorization request carrying a request object (OpenID Connect Core §6)", () => {
      type SignIn = AuthenticateUserFn<{ client: TestClient; user: TestUser }>;
      const unsignedObject =
        "eyJhbGciOiJub25lIn0.eyJzdGF0ZSI6Inh5eiIsIm5vbmNlIjoibiJ9.";

      it.each([
        ["request", "request_not_supported", unsignedObject],
        [
          "request_uri",
          "request_uri_not_supported",
          "https%3A%2F%2Fclient.example%2Frequest.jwt",
        ],
      ])(
        "refuses %s with %s at the redirect URI, echoing the outer state, before anyone signs in",
        async (name, error, value) => {
          const signIn = vi.fn<SignIn>(authenticateUser);
          const response = await server.handleAuthorizeRequest(
            new Request(
              `http://localhost/authorize?response_type=code&client_id=client-1&scope=openid&state=outer&${name}=${value}`,
            ),
            signIn,
          );

          expect(response.status).toBe(302);
          const location = new URL(response.headers.get("Location")!);
          expect(location.origin + location.pathname).toBe(
            "https://example.com/callback",
          );
          expect(location.searchParams.get("error")).toBe(error);
          expect(location.searchParams.get("state")).toBe("outer");
          expect(location.searchParams.has("code")).toBe(false);
          expect(signIn).not.toHaveBeenCalled();
        },
      );

      it("refuses a request object whose state is only inside it with request_not_supported, not a missing state", async () => {
        const response = await server.handleAuthorizeRequest(
          new Request(
            `http://localhost/authorize?response_type=code&client_id=client-1&scope=openid&request=${unsignedObject}`,
          ),
          authenticateUser,
        );

        const location = new URL(response.headers.get("Location")!);
        expect(location.searchParams.get("error")).toBe(
          "request_not_supported",
        );
        expect(location.searchParams.has("state")).toBe(false);
      });

      it("refuses a request object sent in a form POST body", async () => {
        const response = await server.handleAuthorizeRequest(
          new Request("http://localhost/authorize", {
            method: "POST",
            headers: { "content-type": "application/x-www-form-urlencoded" },
            body: `response_type=code&client_id=client-1&state=xyz&request=${unsignedObject}`,
          }),
          authenticateUser,
        );

        expect(
          new URL(response.headers.get("Location")!).searchParams.get("error"),
        ).toBe("request_not_supported");
      });
    });

    it("should require client_id", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("client_id parameter required");
    });

    it("should validate client has redirect URIs", async () => {
      const noRedirectClient: TestClient = {
        id: "no-redirect",
        grants: ["authorization_code"],
      };
      await clientService.add(noRedirectClient);

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=no-redirect&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("no authorized redirect_uri");
    });

    it("should validate redirect_uri is authorized", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&redirect_uri=https://evil.com/callback&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("redirect_uri not authorized");
    });

    it("should authorize a redirect_uri covered by a wildcard registration", async () => {
      await clientService.add({
        id: "preview-client",
        grants: ["authorization_code"],
        redirectUris: ["https://myapp-*.myorg.deno.net/auth/callback"],
      });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=preview-client&redirect_uri=https://myapp-a1b2.myorg.deno.net/auth/callback&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const url = new URL(response.headers.get("Location")!);
      expect(url.origin).toBe("https://myapp-a1b2.myorg.deno.net");
      expect(url.pathname).toBe("/auth/callback");
      expect(url.searchParams.has("code")).toBe(true);
    });

    it("should refuse a wildcard registration when no public suffix list is configured", async () => {
      const listless = createTestServer({});
      await setupTestData(listless);
      await listless.clientService.add({
        id: "preview-client-listless",
        grants: ["authorization_code"],
        redirectUris: ["https://myapp-*.myorg.deno.net/auth/callback"],
      });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=preview-client-listless&redirect_uri=https://myapp-a1b2.myorg.deno.net/auth/callback&state=xyz",
      );

      const response = await listless.server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("redirect_uri not authorized");
    });

    it("should refuse a host a wildcard registration cannot reach", async () => {
      await clientService.add({
        id: "preview-client-2",
        grants: ["authorization_code"],
        redirectUris: ["https://myapp-*.myorg.deno.net/auth/callback"],
      });

      for (const redirectUri of [
        "https://myapp-a1.evil.myorg.deno.net/auth/callback",
        "http://myapp-a1.myorg.deno.net/auth/callback",
        "https://myapp-a1.myorg.deno.net/auth/callback?next=x",
      ]) {
        const request = new Request(
          `http://localhost/authorize?response_type=code&client_id=preview-client-2&redirect_uri=${encodeURIComponent(
            redirectUri,
          )}&state=xyz`,
        );

        const response = await server.handleAuthorizeRequest(
          request,
          authenticateUser,
        );

        expect(response.status, redirectUri).toBe(400);
        const body = await response.json();
        expect(body.error_description, redirectUri).toBe(
          "redirect_uri not authorized",
        );
      }
    });

    it("should never redirect to a wildcard pattern as the default redirect_uri", async () => {
      await clientService.add({
        id: "preview-client-3",
        grants: ["authorization_code"],
        redirectUris: ["https://myapp-*.myorg.deno.net/auth/callback"],
      });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=preview-client-3&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe(
        "redirect_uri required when every registered redirect_uri is a pattern",
      );
    });

    it("should require redirect_uri when a client registers more than one", async () => {
      await clientService.add({
        id: "preview-client-4",
        grants: ["authorization_code"],
        redirectUris: [
          "https://myapp-*.myorg.deno.net/auth/callback",
          "https://myapp.myorg.deno.net/auth/callback",
        ],
      });
      await clientService.add({
        id: "two-literal-client",
        grants: ["authorization_code"],
        redirectUris: [
          "https://app.example.com/callback",
          "https://admin.example.com/callback",
        ],
      });

      for (const clientId of ["preview-client-4", "two-literal-client"]) {
        const request = new Request(
          `http://localhost/authorize?response_type=code&client_id=${clientId}&state=xyz`,
        );

        const response = await server.handleAuthorizeRequest(
          request,
          authenticateUser,
        );

        expect(response.status, clientId).toBe(400);
        const body = await response.json();
        expect(body.error_description, clientId).toBe(
          "redirect_uri required when more than one redirect_uri is registered",
        );
      }
    });

    it("should default to the only registered redirect_uri when it is omitted", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const url = new URL(response.headers.get("Location")!);
      expect(`${url.origin}${url.pathname}`).toBe(
        "https://example.com/callback",
      );
    });

    it("should require state parameter", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error")).toBe("invalid_request");
    });

    it("should require response_type parameter", async () => {
      const request = new Request(
        "http://localhost/authorize?client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error")).toBe("invalid_request");
      expect(url.searchParams.get("state")).toBe("xyz");
    });

    it("should validate response_type is 'code'", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=token&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error")).toBe("unsupported_response_type");
      expect(url.searchParams.get("error_description")).toBe(
        "response_type not supported",
      );
    });

    it("should require authentication", async () => {
      const unauthenticatedUser = () => Promise.resolve(null);
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        unauthenticatedUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error")).toBe("access_denied");
    });

    it("should generate authorization code on success", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.has("code")).toBe(true);
      expect(url.searchParams.get("state")).toBe("xyz");
      expect(url.origin).toBe("https://example.com");
    });

    it("should use provided redirect_uri", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&redirect_uri=https://example.com/callback&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      expect(location.startsWith("https://example.com/callback")).toBe(true);
    });

    it("should validate PKCE challenge_method", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&code_challenge=challenge&code_challenge_method=plain",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error_description")).toBe(
        "unsupported code_challenge_method",
      );
    });

    it("should require code_challenge when code_challenge_method set", async () => {
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&code_challenge_method=S256",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(
        url.searchParams
          .get("error_description")
          ?.includes("code_challenge required"),
      ).toBe(true);
    });

    it("refuses a missing code_challenge before signing the user in when PKCE is required", async () => {
      const result = createTestServer();
      result.authorizationCodeGrant.requirePKCE = true;
      await setupTestData(result);
      const signIn = vi.fn(authenticateUser);

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );
      const response = await result.server.handleAuthorizeRequest(
        request,
        signIn,
      );

      expect(signIn).not.toHaveBeenCalled();

      expect(response.status).toBe(302);
      const url = new URL(response.headers.get("Location")!);
      expect(url.searchParams.get("error")).toBe("invalid_request");
      expect(url.searchParams.get("error_description") ?? "").toContain(
        "PKCE is required",
      );
      expect(url.searchParams.has("code")).toBe(false);
    });

    it("does not leak an internal server_error message into the redirect", async () => {
      const leakyAuth = () =>
        Promise.reject(new ServerError("db dsn=postgres://secret@host"));
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );
      const response = await server.handleAuthorizeRequest(request, leakyAuth);

      expect(response.status).toBe(302);
      const url = new URL(response.headers.get("Location")!);
      expect(url.searchParams.get("error")).toBe("server_error");
      expect(
        (url.searchParams.get("error_description") ?? "").includes("secret"),
      ).toStrictEqual(false);
    });

    it("should handle consent flow", async () => {
      const limitedAuth = () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope("read"),
        });

      const handleConsent = () =>
        Promise.resolve({
          approved: true,
          scope: new Scope("read write"),
        });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&scope=read%20write",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        limitedAuth,
        handleConsent,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.has("code")).toBe(true);
    });

    it("should reject when user denies consent", async () => {
      const limitedAuth = () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope("read"),
        });

      const handleConsent = () =>
        Promise.resolve({
          approved: false,
        });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&scope=write",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        limitedAuth,
        handleConsent,
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error")).toBe("access_denied");
    });

    it("should return Response from authenticateUser directly", async () => {
      const loginRedirect = () =>
        Promise.resolve(
          new Response(null, {
            status: 302,
            headers: { Location: "/login?return_to=%2Fauthorize" },
          }),
        );

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        loginRedirect,
      );

      expect(response.status).toBe(302);
      expect(response.headers.get("Location")).toBe(
        "/login?return_to=%2Fauthorize",
      );
    });

    it("should return Response from handleConsent directly", async () => {
      const limitedAuth = () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope(""),
        });
      const renderConsent = () =>
        Promise.resolve(
          new Response("<html>consent</html>", {
            status: 200,
            headers: { "Content-Type": "text/html" },
          }),
        );

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&scope=write",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        limitedAuth,
        renderConsent,
      );

      expect(response.status).toBe(200);
      expect(response.headers.get("Content-Type")).toBe("text/html");
      expect(await response.text()).toBe("<html>consent</html>");
    });

    it("asks for consent on a request without scope when the user has authorized nothing", async () => {
      const handleConsent = vi.fn<HandleConsentFn<TestClient>>(() =>
        Promise.resolve(new Response("<html>consent</html>")),
      );
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        () => Promise.resolve({ user: testUser }),
        handleConsent,
      );

      expect(handleConsent).toHaveBeenCalledOnce();
      expect(response.status).toBe(200);
      expect(await response.text()).toBe("<html>consent</html>");
    });

    it("issues a code once the user approves a request without scope", async () => {
      const handleConsent = vi.fn<HandleConsentFn<TestClient>>(() =>
        Promise.resolve({ approved: true }),
      );
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        () => Promise.resolve({ user: testUser }),
        handleConsent,
      );

      expect(handleConsent).toHaveBeenCalledOnce();
      expect(handleConsent.mock.calls[0][1]).toBeUndefined();
      expect(
        new URL(response.headers.get("Location")!).searchParams.has("code"),
      ).toBe(true);
    });

    it("answers consent_required for a request without scope under prompt=none", async () => {
      const handleConsent = vi.fn<HandleConsentFn<TestClient>>(() =>
        Promise.resolve(new Response("<html>consent</html>")),
      );
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&prompt=none",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        () => Promise.resolve({ user: testUser }),
        handleConsent,
      );

      const url = new URL(response.headers.get("Location")!);
      expect(url.searchParams.get("error")).toBe("consent_required");
      expect(url.searchParams.has("code")).toBe(false);
    });

    it("skips consent on a request without scope when the user already authorized the client", async () => {
      const handleConsent = vi.fn<HandleConsentFn<TestClient>>();
      const priorAuth = () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope("read"),
        });
      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        priorAuth,
        handleConsent,
      );

      expect(handleConsent).not.toHaveBeenCalled();
      expect(
        new URL(response.headers.get("Location")!).searchParams.has("code"),
      ).toBe(true);
    });

    it("auto-grants when no consent handler is configured (assumes consent)", async () => {
      const result = createTestServer();
      await setupTestData(result);
      const limitedAuth = () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope("read"),
        });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz&scope=write",
      );

      const response = await result.server.handleAuthorizeRequest(
        request,
        limitedAuth,
      );

      expect(response.status).toBe(302);
      const url = new URL(response.headers.get("Location")!);
      const code = url.searchParams.get("code");
      expect(typeof code).toBe("string");
      expect(url.searchParams.get("error")).toBe(null);

      const saved = await result.authorizationCodeService.get(code!);
      expect(saved?.scope?.toString()).toBe("write");
    });

    it("should reject client not authorized for authorization_code grant", async () => {
      const noAuthCodeClient: TestClient = {
        id: "no-auth-code",
        grants: ["client_credentials"],
        redirectUris: ["https://example.com/callback"],
      };
      await clientService.add(noAuthCodeClient);

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=no-auth-code&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(
        request,
        authenticateUser,
      );

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error).toBe("unauthorized_client");
      expect(body.error_description).toBe(
        "client is not authorized to use the authorization_code grant type",
      );
    });
  });

  describe("handleRevocationRequest", () => {
    let server: ReturnType<typeof createTestServer>["server"];
    let tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>;

    beforeEach(async () => {
      const result = createTestServer();
      server = result.server;
      tokenService = result.tokenService;
      await setupTestData(result);
    });

    it("should reject non-POST requests", async () => {
      const request = new Request("http://localhost/revoke", {
        method: "GET",
      });

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error).toBe("invalid_request");
    });

    it("should reject wrong content type", async () => {
      const request = new Request("http://localhost/revoke", {
        method: "POST",
        headers: {
          ...basicAuthHeader("client-1", "secret"),
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ token: "revoke-me" }),
      });

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error).toBe("invalid_request");
      expect(body.error_description?.includes("content-type")).toBe(true);
    });

    it("should require client authentication per RFC 7009", async () => {
      const request = formRequest("http://localhost/revoke", { token: "test" });

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(401);
      const body = await response.json();
      expect(body.error).toBe("invalid_client");
    });

    it("should require token parameter", async () => {
      const request = formRequest(
        "http://localhost/revoke",
        {},
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("token parameter required");
    });

    it("should revoke token and return 200", async () => {
      const token: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("revoke-me"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(token);

      const request = formRequest(
        "http://localhost/revoke",
        {
          token: "revoke-me",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(200);

      const revokedToken = await tokenService.getToken("revoke-me");
      expect(revokedToken).toBe(undefined);
    });

    it("should return 200 even for non-existent token", async () => {
      const request = formRequest(
        "http://localhost/revoke",
        {
          token: "non-existent",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(200);
    });

    it("should pass token_type_hint to service", async () => {
      const token = {
        accessToken: new Secret("access-123"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        refreshToken: new Secret("refresh-revoke"),
        refreshTokenExpiresAt: new Date(Date.now() + 86400000),
        client: testClient,
        user: testUser,
      };
      await tokenService.saveRefreshToken(token);

      const request = formRequest(
        "http://localhost/revoke",
        {
          token: "refresh-revoke",
          token_type_hint: "refresh_token",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleRevocationRequest(request);

      expect(response.status).toBe(200);
    });

    describe("a refresh token that rotation already replaced", () => {
      const otherClient: TestClient = {
        id: "client-2",
        confidential: true,
        grants: ["refresh_token"],
      };
      const publicClient: TestClient = {
        id: "public-1",
        grants: ["refresh_token"],
      };
      const otherPublicClient: TestClient = {
        id: "public-2",
        grants: ["refresh_token"],
      };

      async function rotatingServer(
        options: {
          replayGraceSeconds?: number;
          onRotatedOutRevocation?: () => void;
        } = {},
      ) {
        const services = createTestServices();
        const { tokenService } = services;
        await setupTestData(services);
        await services.clientService.add(otherClient, "other-secret");
        await services.clientService.add(publicClient);
        await services.clientService.add(otherPublicClient);
        const reuseEvents: string[] = [];
        const revocationEvents: RotatedOutRevocationEvent<{
          client: TestClient;
          user: TestUser;
        }>[] = [];
        const rotating = new AuthorizationServer({
          resolve: () => ({
            services: {
              clientService: services.clientService,
              tokenService,
              tokenPolicy,
              tokenGenerator,
            },
            issuer: "https://auth.example.com",
          }),
          onRotatedOutRevocation:
            options.onRotatedOutRevocation ??
            ((event) => {
              revocationEvents.push(event);
            }),
          grants: {
            refreshToken: new RefreshTokenGrant({
              replayGraceSeconds: options.replayGraceSeconds,
              onTokenReuse: (event) => {
                reuseEvents.push(event.familyId);
              },
            }),
          },
        });
        return {
          server: rotating,
          tokenService,
          reuseEvents,
          revocationEvents,
        };
      }

      async function issueFamily(
        tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
        client: TestClient = testClient,
        familyId: string = crypto.randomUUID(),
      ) {
        const original = {
          accessToken: new Secret(crypto.randomUUID()),
          accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
          refreshToken: new Secret(crypto.randomUUID()),
          refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
          familyId,
          client,
          user: testUser,
        };
        await tokenService.saveRefreshToken(original);
        return original;
      }

      async function refresh(
        rotating: AuthorizationServer<{ client: TestClient; user: TestUser }>,
        refreshToken: string,
        credentials: [string, string] = ["client-1", "secret"],
      ): Promise<Response> {
        return await rotating.handleTokenRequest(
          tokenRequest(
            { grant_type: "refresh_token", refresh_token: refreshToken },
            basicAuthHeader(...credentials),
          ),
        );
      }

      async function rotate(
        rotating: AuthorizationServer<{ client: TestClient; user: TestUser }>,
        refreshToken: string,
        credentials?: [string, string],
      ): Promise<{ access_token: string; refresh_token: string }> {
        const response = await refresh(rotating, refreshToken, credentials);
        expect(response.status).toBe(200);
        return await response.json();
      }

      async function revoke(
        rotating: AuthorizationServer<{ client: TestClient; user: TestUser }>,
        fields: Record<string, string>,
        credentials: [string, string] = ["client-1", "secret"],
      ): Promise<Response> {
        return await rotating.handleRevocationRequest(
          formRequest(
            "http://localhost/revoke",
            fields,
            basicAuthHeader(...credentials),
          ),
        );
      }

      for (const hint of [undefined, "refresh_token", "access_token"]) {
        it(`revokes the live successor when given hint ${hint ?? "(none)"}`, async () => {
          const { server: rotating, tokenService } = await rotatingServer();
          const original = await issueFamily(tokenService);
          const successor = await rotate(
            rotating,
            original.refreshToken.expose(),
          );

          const response = await revoke(rotating, {
            token: original.refreshToken.expose(),
            ...(hint ? { token_type_hint: hint } : {}),
          });

          expect(response.status).toBe(200);
          expect(await response.text()).toBe("");
          expect(
            await tokenService.getRefreshToken(successor.refresh_token),
            "a sign-out that presents the rotated-out token must still end " +
              "the session its successor carries",
          ).toBe(undefined);
          expect(await tokenService.getToken(successor.access_token)).toBe(
            undefined,
          );
          const refused = await refresh(rotating, successor.refresh_token);
          expect(refused.status).toBe(400);
          expect((await refused.json()).error).toBe("invalid_grant");
        });
      }

      it("revokes the successor when rotation claims the token between lookup and revoke", async () => {
        const { server: rotating, tokenService } = await rotatingServer();
        const original = await issueFamily(tokenService);
        const revokeToken = tokenService.revoke.bind(tokenService);
        let successor: { access_token: string; refresh_token: string } | null =
          null;
        using _ = vi
          .spyOn(tokenService, "revoke")
          .mockImplementation(async (token, hint) => {
            if (
              token === original.refreshToken.expose() &&
              successor === null
            ) {
              successor = await rotate(
                rotating,
                original.refreshToken.expose(),
              );
            }
            return await revokeToken(token, hint);
          });

        const response = await revoke(rotating, {
          token: original.refreshToken.expose(),
          token_type_hint: "refresh_token",
        });

        expect(response.status).toBe(200);
        expect(successor).not.toBe(null);
        const { refresh_token, access_token } = successor as unknown as {
          access_token: string;
          refresh_token: string;
        };
        expect(
          await tokenService.getRefreshToken(refresh_token),
          "a revoke that lost the race to rotation must still end the family",
        ).toBe(undefined);
        expect(await tokenService.getToken(access_token)).toBe(undefined);
      });

      it("reports the family it revoked to onRotatedOutRevocation once, and never as reuse", async () => {
        const {
          server: rotating,
          tokenService,
          reuseEvents,
          revocationEvents,
        } = await rotatingServer();
        const original = await issueFamily(tokenService);
        await rotate(rotating, original.refreshToken.expose());

        await revoke(rotating, { token: original.refreshToken.expose() });

        expect(
          revocationEvents.map((event) => ({
            familyId: event.familyId,
            clientId: event.client.id,
            userId: event.user?.id,
            familyRevoked: event.familyRevoked,
          })),
        ).toStrictEqual([
          {
            familyId: original.familyId,
            clientId: testClient.id,
            userId: testUser.id,
            familyRevoked: true,
          },
        ]);
        expect(
          reuseEvents,
          "a sign-out that races a refresh is not a replay",
        ).toStrictEqual([]);
      });

      it("reports familyRevoked false when the family had no live member left", async () => {
        const {
          server: rotating,
          tokenService,
          revocationEvents,
        } = await rotatingServer();
        const original = await issueFamily(tokenService);
        await rotate(rotating, original.refreshToken.expose());
        await tokenService.revokeFamily(original.familyId);

        await revoke(rotating, { token: original.refreshToken.expose() });

        expect(
          revocationEvents.map((event) => event.familyRevoked),
        ).toStrictEqual([false]);
      });

      it("does not call onRotatedOutRevocation for a live token, another client's token, or one revoked other than by rotation", async () => {
        const {
          server: rotating,
          tokenService,
          revocationEvents,
        } = await rotatingServer();
        const live = await issueFamily(tokenService);
        const foreign = await issueFamily(tokenService, otherClient);
        await rotate(rotating, foreign.refreshToken.expose(), [
          "client-2",
          "other-secret",
        ]);
        const revoked = await issueFamily(tokenService);
        await tokenService.revoke(
          revoked.refreshToken.expose(),
          "refresh_token",
        );

        await revoke(rotating, { token: live.refreshToken.expose() });
        await revoke(rotating, { token: foreign.refreshToken.expose() });
        await revoke(rotating, { token: revoked.refreshToken.expose() });

        expect(revocationEvents).toStrictEqual([]);
      });

      it("still revokes the family and answers 200 when onRotatedOutRevocation throws", async () => {
        using logged = vi.spyOn(console, "error").mockImplementation(() => {});
        const { server: rotating, tokenService } = await rotatingServer({
          onRotatedOutRevocation: () => {
            throw new Error("audit sink down");
          },
        });
        const original = await issueFamily(tokenService);
        const successor = await rotate(
          rotating,
          original.refreshToken.expose(),
        );

        const response = await revoke(rotating, {
          token: original.refreshToken.expose(),
        });

        expect(response.status).toBe(200);
        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
        ).toBe(undefined);
        expect(logged).toHaveBeenCalledOnce();
      });

      it("revokes every generation after the presented one", async () => {
        const { server: rotating, tokenService } = await rotatingServer();
        const original = await issueFamily(tokenService);
        const second = await rotate(rotating, original.refreshToken.expose());
        const third = await rotate(rotating, second.refresh_token);

        await revoke(rotating, { token: original.refreshToken.expose() });

        expect(await tokenService.getRefreshToken(third.refresh_token)).toBe(
          undefined,
        );
      });

      it("revokes the family inside the refresh grant's replay grace", async () => {
        const {
          server: rotating,
          tokenService,
          reuseEvents,
        } = await rotatingServer({ replayGraceSeconds: 30 });
        const original = await issueFamily(tokenService);
        const successor = await rotate(
          rotating,
          original.refreshToken.expose(),
        );

        await revoke(rotating, { token: original.refreshToken.expose() });

        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
          "the grace excuses a straggling refresh, never a sign-out",
        ).toBe(undefined);
        expect(
          reuseEvents,
          "a sign-out is not a replay, so it raises no token-reuse event",
        ).toStrictEqual([]);
      });

      it("revokes the family after the store's own replay grace excused a straggler", async () => {
        const {
          server: rotating,
          tokenService,
          reuseEvents,
        } = await rotatingServer({ replayGraceSeconds: 30 });
        const original = await issueFamily(tokenService);
        const successor = await rotate(
          rotating,
          original.refreshToken.expose(),
        );
        const tombstone = await tokenService.getRevokedRefreshToken(
          original.refreshToken.expose(),
        );
        expect(
          tombstone && (await tokenService.isWithinReplayGrace(tombstone, 30)),
        ).toBe(true);

        const straggler = await refresh(
          rotating,
          original.refreshToken.expose(),
        );
        expect(straggler.status).toBe(400);
        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
          "the store judged the straggler inside its grace",
        ).not.toBe(undefined);

        await revoke(rotating, { token: original.refreshToken.expose() });

        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
          "a store that judges the grace still returns the tombstone, so " +
            "a sign-out inside the window ends the successor",
        ).toBe(undefined);
        expect(reuseEvents).toStrictEqual([]);
      });

      it("leaves the family of a token rotated for another client alone", async () => {
        const { server: rotating, tokenService } = await rotatingServer();
        const original = await issueFamily(tokenService, otherClient);
        const successor = await rotate(
          rotating,
          original.refreshToken.expose(),
          ["client-2", "other-secret"],
        );

        const response = await revoke(rotating, {
          token: original.refreshToken.expose(),
          token_type_hint: "refresh_token",
        });

        expect(response.status).toBe(200);
        expect(await response.text()).toBe("");
        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
          "a client that saw another client's old refresh token must not " +
            "be able to end that client's session",
        ).not.toBe(undefined);
        const next = await refresh(rotating, successor.refresh_token, [
          "client-2",
          "other-secret",
        ]);
        expect(next.status).toBe(200);
      });

      it("does not cascade from a token revoked other than by rotation", async () => {
        const { server: rotating, tokenService } = await rotatingServer();
        const revoked = await issueFamily(tokenService);
        const sibling = await issueFamily(
          tokenService,
          testClient,
          revoked.familyId,
        );
        await tokenService.revoke(
          revoked.refreshToken.expose(),
          "refresh_token",
        );

        const response = await revoke(rotating, {
          token: revoked.refreshToken.expose(),
          token_type_hint: "refresh_token",
        });

        expect(response.status).toBe(200);
        expect(
          await tokenService.getRefreshToken(sibling.refreshToken.expose()),
          "only a token rotation replaced has a successor to end",
        ).not.toBe(undefined);
      });

      it("leaves the family of a token rotated for another public client alone", async () => {
        const { server: rotating, tokenService } = await rotatingServer();
        const original = await issueFamily(tokenService, publicClient);
        const rotated = await rotating.handleTokenRequest(
          tokenRequest({
            grant_type: "refresh_token",
            refresh_token: original.refreshToken.expose(),
            client_id: publicClient.id,
          }),
        );
        expect(rotated.status).toBe(200);
        const successor: { refresh_token: string } = await rotated.json();

        const response = await rotating.handleRevocationRequest(
          formRequest("http://localhost/revoke", {
            token: original.refreshToken.expose(),
            client_id: otherPublicClient.id,
          }),
        );

        expect(response.status).toBe(200);
        expect(await response.text()).toBe("");
        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
          "a public client names itself without a secret, so the binding to " +
            "the token's own client is all that keeps another app's session",
        ).not.toBe(undefined);
      });

      it("does not cascade from a rotated-out token that has no family", async () => {
        const { server: rotating, tokenService } = await rotatingServer();
        const familyless = {
          accessToken: new Secret(crypto.randomUUID()),
          accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
          refreshToken: new Secret(crypto.randomUUID()),
          refreshTokenExpiresAt: new Date(Date.now() + 86_400_000),
          client: testClient,
          user: testUser,
        };
        const bystander = {
          ...familyless,
          accessToken: new Secret(crypto.randomUUID()),
          refreshToken: new Secret(crypto.randomUUID()),
          client: otherClient,
        };
        await tokenService.saveRefreshToken(familyless);
        await tokenService.saveRefreshToken(bystander);
        const successor = await rotate(
          rotating,
          familyless.refreshToken.expose(),
        );
        const tombstone = await tokenService.getRevokedRefreshToken(
          familyless.refreshToken.expose(),
        );
        expect(tombstone?.rotatedAt).toBeInstanceOf(Date);
        expect(tombstone?.familyId).toBe(undefined);

        await revoke(rotating, { token: familyless.refreshToken.expose() });

        expect(
          await tokenService.getRefreshToken(bystander.refreshToken.expose()),
          "a tombstone without a family names no family to end; treating " +
            "the missing id as one ends every family-less token",
        ).not.toBe(undefined);
        expect(
          await tokenService.getRefreshToken(successor.refresh_token),
        ).not.toBe(undefined);
      });
    });
  });

  describe("getMetadata", () => {
    it("should return server metadata", async () => {
      const result = createTestServer();
      await setupTestData(result);

      const context = await result.server.authorizationContext(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      );
      const metadata = result.server.getMetadata(context);

      expect(metadata.issuer).toBe("https://auth.example.com");
      expect(metadata.grant_types_supported).toStrictEqual([
        "authorization_code",
        "refresh_token",
        "client_credentials",
      ]);
      expect(metadata.token_endpoint_auth_methods_supported).toStrictEqual([
        "client_secret_basic",
        "client_secret_post",
        "none",
      ]);
      expect(metadata.code_challenge_methods_supported).toStrictEqual(["S256"]);
      expect(metadata.response_types_supported).toStrictEqual(["code"]);
    });

    it("advertises `none`, the method it accepts from a client with no secret", async () => {
      const result = createTestServer();
      await setupTestData(result);
      const publicClient: TestClient = {
        id: "public-client",
        confidential: false,
        grants: ["authorization_code"],
        redirectUris: ["https://example.com/callback"],
      };
      await result.clientService.add(publicClient);
      await result.authorizationCodeService.save({
        code: new Secret("public-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicClient,
        user: testUser,
      });

      const context = await result.server.authorizationContext(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      );
      const metadata = result.server.getMetadata(context);

      expect(metadata.token_endpoint_auth_methods_supported).toStrictEqual([
        "client_secret_basic",
        "client_secret_post",
        "none",
      ]);

      const response = await result.server.handleTokenRequest(
        tokenRequest({
          grant_type: "authorization_code",
          code: "public-code",
          client_id: "public-client",
        }),
      );

      expect(response.status).toBe(200);
      expect(typeof (await response.json()).access_token).toBe("string");
    });

    describe("claims_supported", () => {
      const request = new Request(
        "http://localhost/.well-known/oauth-authorization-server",
      );

      it("is left out when neither the server nor the request context names claims", async () => {
        const { server } = createTestServer();
        expect(
          server.getMetadata(await server.authorizationContext(request)),
        ).not.toHaveProperty("claims_supported");
      });

      it("advertises the server-wide claimsSupported option", async () => {
        const { server } = createTestServer({
          claimsSupported: ["sub", "email", "auth_time"],
        });
        expect(
          server.getMetadata(await server.authorizationContext(request))
            .claims_supported,
        ).toStrictEqual(["sub", "email", "auth_time"]);
      });

      it("prefers the request context's claimsSupported, including an empty list", async () => {
        let claimsSupported = ["sub", "acr"];
        const { server } = createTestServer({
          claimsSupported: ["sub", "email"],
          resolveExtra: () => ({ claimsSupported }),
        });
        expect(
          server.getMetadata(await server.authorizationContext(request))
            .claims_supported,
        ).toStrictEqual(["sub", "acr"]);
        claimsSupported = [];
        expect(
          server.getMetadata(await server.authorizationContext(request))
            .claims_supported,
        ).toStrictEqual([]);
      });
    });

    describe("device_authorization_endpoint", () => {
      const metadataRequest = new Request(
        "http://localhost/.well-known/oauth-authorization-server",
      );

      it("is left out when no device grant is registered", async () => {
        const { server } = createTestServer();
        const metadata = server.getMetadata(
          await server.authorizationContext(metadataRequest),
        );

        expect(metadata).not.toHaveProperty("device_authorization_endpoint");
        expect(metadata.revocation_endpoint).toBe(
          "https://auth.example.com/revoke",
        );
        expect(metadata.introspection_endpoint).toBe(
          "https://auth.example.com/introspect",
        );
      });

      it("defaults to the issuer path when a device grant is registered", async () => {
        const { server } = createDeviceServer();
        const metadata = server.getMetadata(
          await server.authorizationContext(metadataRequest),
        );

        expect(metadata.device_authorization_endpoint).toBe(
          "https://auth.example.com/device_authorization",
        );
      });

      it("is advertised without a device grant when deviceAuthorizationEndpoint is configured", async () => {
        const { server } = createTestServer();
        const metadata = server.getMetadata({
          ...(await server.authorizationContext(metadataRequest)),
          deviceAuthorizationEndpoint: "https://devices.example.com/start",
        });

        expect(metadata.device_authorization_endpoint).toBe(
          "https://devices.example.com/start",
        );
      });

      it("keeps a configured URL when a device grant is registered", async () => {
        const { server } = createDeviceServer();
        const metadata = server.getMetadata({
          ...(await server.authorizationContext(metadataRequest)),
          deviceAuthorizationEndpoint: "https://devices.example.com/start",
        });

        expect(metadata.device_authorization_endpoint).toBe(
          "https://devices.example.com/start",
        );
      });
    });

    it("should return empty response_types when no authorization-code grant", async () => {
      const services = createTestServices();

      const clientCredentialsGrant = withServices(
        new ClientCredentialsGrant(),
        {
          clientService: services.clientService,
          tokenService: services.tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
        }),
        grants: { clientCredentials: clientCredentialsGrant },
      });

      const context = await server.authorizationContext(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      );
      const metadata = server.getMetadata(context);

      expect(metadata.response_types_supported).toStrictEqual([]);
    });

    it("throws when issuer is not configured (RFC 8414)", async () => {
      const services = createTestServices();
      const clientCredentialsGrant = withServices(
        new ClientCredentialsGrant(),
        {
          clientService: services.clientService,
          tokenService: services.tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );
      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
        }),
        grants: { clientCredentials: clientCredentialsGrant },
      });

      const context = await server.authorizationContext(
        new Request("http://localhost/.well-known/oauth-authorization-server"),
      );
      thrown(
        () => server.getMetadata(context),
        Error,
        "issuer must be configured",
      );
    });
  });

  describe("handleDeviceAuthorizationRequest", () => {
    it("authenticates a public client with client_id only", async () => {
      const { server, clientService } = createDeviceServer();
      const publicClient: TestClient = {
        id: "device-public",
        confidential: false,
        grants: [DEVICE_GRANT_TYPE],
      };
      await clientService.add(publicClient);

      const response = await server.handleDeviceAuthorizationRequest(
        deviceRequest({ client_id: "device-public" }),
      );

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(typeof body.device_code).toBe("string");
      expect(typeof body.user_code).toBe("string");
      expect(body.verification_uri).toBe("https://auth.example.com/device");
    });

    it("shows the user the code it stored, not the placeholder a secret prints", async () => {
      const { server, clientService, deviceAuthorizationService } =
        createDeviceServer();
      await clientService.add({
        id: "device-public",
        confidential: false,
        grants: [DEVICE_GRANT_TYPE],
      });

      const body = await (
        await server.handleDeviceAuthorizationRequest(
          deviceRequest({ client_id: "device-public" }),
        )
      ).json();

      expect(body.user_code).not.toBe(SECRET_PLACEHOLDER);
      expect(body.device_code).not.toBe(SECRET_PLACEHOLDER);
      const stored = await deviceAuthorizationService.getByUserCode(
        body.user_code,
      );
      expect(stored?.userCode.expose()).toBe(body.user_code);
      expect(
        (
          await deviceAuthorizationService.getByDeviceCode(body.device_code)
        )?.deviceCode.expose(),
      ).toBe(body.device_code);
    });

    it("rejects a confidential client that does not authenticate (RFC 8628 Section 3.1)", async () => {
      const { server, clientService } = createDeviceServer();
      const confidentialClient: TestClient = {
        id: "device-confidential",
        confidential: true,
        grants: [DEVICE_GRANT_TYPE],
      };
      await clientService.add(confidentialClient, "device-secret");

      const response = await server.handleDeviceAuthorizationRequest(
        deviceRequest({ client_id: "device-confidential" }),
      );

      expect(response.status).toBe(401);
      const body = await response.json();
      expect(body.error).toBe("invalid_client");
    });

    it("accepts a confidential client with valid Basic credentials", async () => {
      const { server, clientService } = createDeviceServer();
      const confidentialClient: TestClient = {
        id: "device-confidential-2",
        confidential: true,
        grants: [DEVICE_GRANT_TYPE],
      };
      await clientService.add(confidentialClient, "device-secret");

      const response = await server.handleDeviceAuthorizationRequest(
        deviceRequest(
          {},
          basicAuthHeader("device-confidential-2", "device-secret"),
        ),
      );

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(typeof body.device_code).toBe("string");
    });

    it("challenges with WWW-Authenticate when Basic credentials are wrong", async () => {
      const { server, clientService } = createDeviceServer();
      const confidentialClient: TestClient = {
        id: "device-confidential-3",
        confidential: true,
        grants: [DEVICE_GRANT_TYPE],
      };
      await clientService.add(confidentialClient, "device-secret");

      const response = await server.handleDeviceAuthorizationRequest(
        deviceRequest({}, basicAuthHeader("device-confidential-3", "wrong")),
      );

      expect(response.status).toBe(401);
      expect(response.headers.get("WWW-Authenticate") ?? "").toContain("Basic");
    });

    it("fails fast when verificationUri is not configured (RFC 8628)", async () => {
      const { server, clientService } = createDeviceServer({});
      const publicClient: TestClient = {
        id: "device-no-vuri",
        confidential: false,
        grants: [DEVICE_GRANT_TYPE],
      };
      await clientService.add(publicClient);

      const response = await server.handleDeviceAuthorizationRequest(
        deviceRequest({ client_id: "device-no-vuri" }),
      );

      expect(response.status).toBe(500);
      const body = await response.json();
      expect(body.error).toBe("server_error");
    });
  });

  describe("device_code token requests", () => {
    it("answers a denied device code with 400 access_denied and no challenge to an authenticated client", async () => {
      const { server, clientService, deviceAuthorizationService } =
        createDeviceServer();
      const deviceClient: TestClient = {
        id: "device-denied",
        confidential: true,
        grants: [DEVICE_GRANT_TYPE],
      };
      await clientService.add(deviceClient, "device-secret");
      await deviceAuthorizationService.save({
        deviceCode: new Secret("denied-at-endpoint"),
        userCode: new Secret("DENY-0001"),
        expiresAt: new Date(Date.now() + 300000),
        client: deviceClient,
        interval: 5,
        denied: true,
      });

      const response = await server.handleTokenRequest(
        tokenRequest(
          { grant_type: DEVICE_GRANT_TYPE, device_code: "denied-at-endpoint" },
          basicAuthHeader("device-denied", "device-secret"),
        ),
      );

      expect(response.status).toBe(400);
      expect(response.headers.get("WWW-Authenticate")).toBeNull();
      expect(await response.json()).toStrictEqual({
        error: "access_denied",
        error_description: "authorization request was denied",
      });
    });
  });

  describe("client-authenticated endpoints", () => {
    const endpointClient: TestClient = {
      id: "endpoint-client",
      confidential: true,
      grants: [
        "client_credentials",
        "authorization_code",
        "refresh_token",
        DEVICE_GRANT_TYPE,
      ],
    };

    function createEndpointServer() {
      const services = createTestServices();
      const deviceAuthorizationService = new MemoryDeviceAuthorizationService({
        clientService: services.clientService,
        userService: services.userService,
      });
      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
            deviceAuthorizationService,
          },
          issuer: "https://auth.example.com",
          verificationUri: "https://auth.example.com/device",
        }),
        grants: {
          clientCredentials: new ClientCredentialsGrant(),
          refreshToken: new RefreshTokenGrant(),
          deviceCode: new DeviceAuthorizationGrant(),
        },
      });
      return { server, ...services };
    }

    type EndpointServer = ReturnType<typeof createEndpointServer>["server"];

    const endpoints: {
      name: string;
      url: string;
      body: Record<string, string>;
      handle: (server: EndpointServer, request: Request) => Promise<Response>;
    }[] = [
      {
        name: "token",
        url: "http://localhost/token",
        body: { grant_type: "client_credentials" },
        handle: (server, request) => server.handleTokenRequest(request),
      },
      {
        name: "revocation",
        url: "http://localhost/revoke",
        body: { token: "unknown-token" },
        handle: (server, request) => server.handleRevocationRequest(request),
      },
      {
        name: "introspection",
        url: "http://localhost/introspect",
        body: { token: "unknown-token" },
        handle: (server, request) => server.handleIntrospectionRequest(request),
      },
      {
        name: "device authorization",
        url: "http://localhost/device_authorization",
        body: {},
        handle: (server, request) =>
          server.handleDeviceAuthorizationRequest(request),
      },
    ];

    for (const endpoint of endpoints) {
      describe(endpoint.name, () => {
        let server: EndpointServer;

        beforeEach(async () => {
          const result = createEndpointServer();
          server = result.server;
          await result.userService.add(testUser, "password");
          await result.clientService.add(endpointClient, "secret", testUser.id);
        });

        function request(
          init: { method?: string; headers?: Record<string, string> } = {},
          body: Record<string, string> = endpoint.body,
        ): Request {
          return new Request(endpoint.url, {
            method: init.method ?? "POST",
            headers: {
              "content-type": "application/x-www-form-urlencoded",
              ...init.headers,
            },
            body: init.method === "GET" ? undefined : new URLSearchParams(body),
          });
        }

        function authenticated(
          body: Record<string, string> = endpoint.body,
        ): Request {
          return request(
            {
              headers: basicAuthHeader("endpoint-client", "secret"),
            },
            body,
          );
        }

        it("rejects a request that is not POST", async () => {
          const response = await endpoint.handle(
            server,
            request({ method: "GET" }),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe("method must be POST");
        });

        it("rejects a content type that is not form-urlencoded", async () => {
          const response = await endpoint.handle(
            server,
            new Request(endpoint.url, {
              method: "POST",
              headers: {
                "content-type": "application/json",
                ...basicAuthHeader("endpoint-client", "secret"),
              },
              body: JSON.stringify(endpoint.body),
            }),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "content-type header must be application/x-www-form-urlencoded",
          );
        });

        it("rejects a body that cannot be parsed as a form", async () => {
          const response = await endpoint.handle(
            server,
            new Request(endpoint.url, {
              method: "POST",
              headers: {
                "content-type":
                  "multipart/form-data; boundary=application/x-www-form-urlencoded",
                ...basicAuthHeader("endpoint-client", "secret"),
              },
              body: "not a form",
            }),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "body must be application/x-www-form-urlencoded",
          );
        });

        it("rejects a request presenting no client credentials", async () => {
          const response = await endpoint.handle(server, request());

          expect(response.status).toBe(401);
          const body = await response.json();
          expect(body.error).toBe("invalid_client");
          expect(body.error_description).toBe("client authentication required");
        });

        it("rejects wrong Basic credentials with a challenge", async () => {
          const response = await endpoint.handle(
            server,
            request({
              headers: basicAuthHeader("endpoint-client", "wrong"),
            }),
          );

          expect(response.status).toBe(401);
          const body = await response.json();
          expect(body.error).toBe("invalid_client");
          expect(body.error_description).toBe("client authentication failed");
          expect(response.headers.get("WWW-Authenticate") ?? "").toContain(
            "Basic",
          );
        });

        it("rejects wrong body credentials", async () => {
          const response = await endpoint.handle(
            server,
            request(
              {},
              {
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "wrong",
              },
            ),
          );

          expect(response.status).toBe(401);
          const body = await response.json();
          expect(body.error).toBe("invalid_client");
          expect(body.error_description).toBe("client authentication failed");
        });

        it("rejects an unsupported Authorization header", async () => {
          const response = await endpoint.handle(
            server,
            request({ headers: { authorization: "Bearer some-token" } }),
          );

          expect(response.status).toBe(401);
          const body = await response.json();
          expect(body.error).toBe("invalid_client");
          expect(body.error_description).toBe(
            "unsupported authorization header",
          );
        });

        it("falls back to body credentials when the Authorization header is not Basic", async () => {
          const response = await endpoint.handle(
            server,
            request(
              { headers: { authorization: "Bearer some-token" } },
              {
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "secret",
              },
            ),
          );

          expect(response.status).toBe(200);
        });

        it("accepts client_id and client_secret in the body as the only method", async () => {
          const response = await endpoint.handle(
            server,
            request(
              {},
              {
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "secret",
              },
            ),
          );

          expect(response.status).toBe(200);
        });

        for (const [name, extra] of [
          [
            "body client credentials",
            { client_id: "endpoint-client", client_secret: "secret" },
          ],
          ["a body client_secret", { client_secret: "secret" }],
          [
            "a client assertion",
            {
              client_assertion_type:
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              client_assertion: "header.payload.signature",
            },
          ],
        ] as const) {
          it(`refuses Basic credentials together with ${name}`, async () => {
            const response = await endpoint.handle(
              server,
              authenticated({ ...endpoint.body, ...extra }),
            );

            expect(response.status).toBe(400);
            const body = await response.json();
            expect(body.error).toBe("invalid_request");
            expect(body.error_description).toBe(
              "multiple client authentication methods",
            );
          });
        }

        it("refuses a client_assertion_type alone together with Basic credentials", async () => {
          const response = await endpoint.handle(
            server,
            authenticated({
              ...endpoint.body,
              client_assertion_type:
                "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
            }),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "multiple client authentication methods",
          );
        });

        it("refuses a client_assertion_type alone together with a body client_secret", async () => {
          const response = await endpoint.handle(
            server,
            request(
              {},
              {
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "secret",
                client_assertion_type:
                  "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
              },
            ),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "multiple client authentication methods",
          );
        });

        for (const [name, authorization] of [
          [
            "a lowercase basic scheme",
            `basic ${btoa("endpoint-client:secret")}`,
          ],
          [
            "an uppercase BASIC scheme",
            `BASIC ${btoa("endpoint-client:secret")}`,
          ],
          [
            "a Basic scheme followed by a tab",
            `Basic\t${btoa("endpoint-client:secret")}`,
          ],
        ] as const) {
          it(`refuses ${name} together with body client credentials`, async () => {
            const response = await endpoint.handle(
              server,
              request(
                { headers: { authorization } },
                {
                  ...endpoint.body,
                  client_id: "endpoint-client",
                  client_secret: "secret",
                },
              ),
            );

            expect(response.status).toBe(400);
            const body = await response.json();
            expect(body.error).toBe("invalid_request");
            expect(body.error_description).toBe(
              "multiple client authentication methods",
            );
          });
        }

        it("refuses Basic credentials sent as a second Authorization header together with body client credentials", async () => {
          const headers = new Headers({
            "content-type": "application/x-www-form-urlencoded",
          });
          headers.append("authorization", "Bearer some-token");
          headers.append(
            "authorization",
            basicAuthHeader("endpoint-client", "secret").authorization,
          );
          const response = await endpoint.handle(
            server,
            new Request(endpoint.url, {
              method: "POST",
              headers,
              body: new URLSearchParams({
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "secret",
              }),
            }),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "multiple client authentication methods",
          );
        });

        it("refuses body client credentials together with a client assertion", async () => {
          const response = await endpoint.handle(
            server,
            request(
              {},
              {
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "secret",
                client_assertion: "header.payload.signature",
              },
            ),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "multiple client authentication methods",
          );
        });

        it("refuses a malformed Basic header together with a body client_secret", async () => {
          const response = await endpoint.handle(
            server,
            request(
              { headers: { authorization: "Basic invalid!!!" } },
              {
                ...endpoint.body,
                client_id: "endpoint-client",
                client_secret: "secret",
              },
            ),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "multiple client authentication methods",
          );
        });

        it("refuses Basic credentials alongside a body client_id naming another client", async () => {
          const response = await endpoint.handle(
            server,
            authenticated({ ...endpoint.body, client_id: "other-client" }),
          );

          expect(response.status).toBe(400);
          const body = await response.json();
          expect(body.error).toBe("invalid_request");
          expect(body.error_description).toBe(
            "client_id does not match the Basic credentials",
          );
        });

        it("accepts Basic credentials alongside a body client_id naming the same client", async () => {
          const response = await endpoint.handle(
            server,
            authenticated({ ...endpoint.body, client_id: "endpoint-client" }),
          );

          expect(response.status).toBe(200);
        });

        it("answers a malformed Basic header with invalid_client even when the body names a client", async () => {
          const response = await endpoint.handle(
            server,
            request(
              { headers: { authorization: "Basic invalid!!!" } },
              { ...endpoint.body, client_id: "endpoint-client" },
            ),
          );

          expect(response.status).toBe(401);
          const body = await response.json();
          expect(body.error).toBe("invalid_client");
          expect(body.error_description).toBe(
            "unsupported authorization header",
          );
          expect(response.headers.get("WWW-Authenticate") ?? "").toContain(
            "Basic",
          );
        });

        it("accepts a well-formed authenticated request", async () => {
          const response = await endpoint.handle(server, authenticated());

          expect(response.status).toBe(200);
        });
      });
    }
  });

  describe("handleAuthorizeRequest - edge cases", () => {
    it("should return error when no authorization_code grant configured", async () => {
      const services = createTestServices();
      await setupTestData(services);

      const clientCredentialsGrant = withServices(
        new ClientCredentialsGrant(),
        {
          clientService: services.clientService,
          tokenService: services.tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            tokenPolicy,
            tokenGenerator,
          },
        }),
        grants: { clientCredentials: clientCredentialsGrant },
      });

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=client-1&state=xyz",
      );

      const response = await server.handleAuthorizeRequest(request, () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope("read"),
        }),
      );

      expect(response.status).toBe(500);
      const body = await response.json();
      expect(body.error).toBe("server_error");
      expect(body.error_description).toBe(
        "The server encountered an unexpected condition.",
      );
    });

    it("should include error_uri in redirect when present", async () => {
      const result = createTestServer();
      await setupTestData(result);

      const errorClient: TestClient = {
        id: "error-uri-client",
        grants: ["authorization_code"],
        redirectUris: ["https://example.com/callback"],
      };
      await result.clientService.add(errorClient);

      result.authorizationCodeGrant.validateChallengeMethod = (
        _method?: string | null,
      ) => {
        const error = new OAuth2Error("test error with uri", {
          status: 400,
          extensions: {
            error: "test_error",
            error_uri: "https://example.com/docs/error",
          },
        });
        throw error;
      };

      const request = new Request(
        "http://localhost/authorize?response_type=code&client_id=error-uri-client&state=xyz&code_challenge=test",
      );

      const response = await result.server.handleAuthorizeRequest(request, () =>
        Promise.resolve({
          user: testUser,
          authorizedScope: new Scope("read"),
        }),
      );

      expect(response.status).toBe(302);
      const location = response.headers.get("Location")!;
      const url = new URL(location);
      expect(url.searchParams.get("error")).toBe("test_error");
      expect(url.searchParams.get("error_uri")).toBe(
        "https://example.com/docs/error",
      );
    });
  });

  describe("handleIntrospectionRequest", () => {
    for (const kind of ["accessToken", "refreshToken"] as const) {
      for (const hint of [undefined, "access_token", "refresh_token"]) {
        it(`applies introspection policy to ${kind} with hint ${hint}`, async () => {
          let claimCalls = 0;
          const decisions: string[] = [];
          const result = createTestServer({
            canIntrospectToken: (client, token, tokenType) => {
              decisions.push(`${client.id}:${tokenType}`);
              return Promise.resolve(
                client.id.toString() === token.client.id.toString(),
              );
            },
            introspectionClaims: () => {
              claimCalls++;
              return { private_claim: "owner-only" };
            },
          });
          await setupTestData(result);
          await result.clientService.add({ id: "public-client", grants: [] });
          await result.clientService.add(
            { id: "other-client", confidential: true, grants: [] },
            "other-secret",
          );
          const token = await result.tokenService.saveRefreshToken({
            accessToken: new Secret("owned-access"),
            refreshToken: new Secret("owned-refresh"),
            accessTokenExpiresAt: new Date(Date.now() + 300_000),
            refreshTokenExpiresAt: new Date(Date.now() + 600_000),
            client: testClient,
            user: testUser,
            scope: new Scope("read"),
          });
          const fields = {
            token: token[kind].expose(),
            ...(hint ? { token_type_hint: hint } : {}),
          };
          const denied = await result.server.handleIntrospectionRequest(
            formRequest(
              "http://localhost/introspect",
              fields,
              basicAuthHeader("other-client", "other-secret"),
            ),
          );
          expect(denied.status).toBe(200);
          expect(await denied.json()).toStrictEqual({ active: false });
          expect(claimCalls).toBe(0);
          expect(denied.headers.get("Cache-Control")).toBe("no-store");
          const allowed = await result.server.handleIntrospectionRequest(
            formRequest(
              "http://localhost/introspect",
              fields,
              basicAuthHeader("client-1", "secret"),
            ),
          );
          expect(allowed.status).toBe(200);
          const body = await allowed.json();
          expect(body.active).toBe(true);
          expect(body.private_claim).toBe("owner-only");
          expect(claimCalls).toBe(1);
          const tokenType =
            kind === "accessToken" ? "access_token" : "refresh_token";
          expect(decisions).toStrictEqual([
            `other-client:${tokenType}`,
            `client-1:${tokenType}`,
          ]);
          const revoked = await result.server.handleRevocationRequest(
            formRequest("http://localhost/revoke", {
              ...fields,
              client_id: "public-client",
            }),
          );
          expect(revoked.status).toBe(200);
          expect(await revoked.text()).toBe("");
          expect(
            (await result.tokenService.getToken(token.accessToken.expose()))
              ?.accessToken,
          ).toStrictEqual(token.accessToken);
          expect(
            (
              await result.tokenService.getRefreshToken(
                token.refreshToken.expose(),
              )
            )?.refreshToken,
          ).toStrictEqual(token.refreshToken);
        });
      }
    }

    for (const explicitPolicy of [false, true]) {
      it(`allows authorized cross-client resource-server introspection with explicit policy ${explicitPolicy}`, async () => {
        const result = createTestServer({
          canIntrospectToken: explicitPolicy
            ? (client, _token, tokenType) =>
                client.id === "resource-server" && tokenType === "access_token"
            : undefined,
        });
        await setupTestData(result);
        await result.clientService.add(
          { id: "resource-server", grants: [] },
          "resource-secret",
        );
        await result.tokenService.save({
          accessToken: new Secret("api-token"),
          client: testClient,
          user: testUser,
        });
        const response = await result.server.handleIntrospectionRequest(
          formRequest(
            "http://localhost/introspect",
            { token: "api-token" },
            basicAuthHeader("resource-server", "resource-secret"),
          ),
        );
        expect(response.status).toBe(200);
        expect((await response.json()).active).toBe(true);
      });
    }

    it("returns no token claims when the policy rejects with an error", async () => {
      const result = createTestServer({
        canIntrospectToken: () =>
          Promise.reject(new Error("policy unavailable")),
      });
      await setupTestData(result);
      await result.tokenService.save({
        accessToken: new Secret("policy-token"),
        client: testClient,
        user: testUser,
      });
      const response = await result.server.handleIntrospectionRequest(
        formRequest(
          "http://localhost/introspect",
          { token: "policy-token" },
          basicAuthHeader("client-1", "secret"),
        ),
      );
      expect(response.status).toBe(500);
      const body = await response.json();
      expect(body.error).toBe("server_error");
      expect(body.active).toBe(undefined);
      expect(body.sub).toBe(undefined);
    });

    let server: ReturnType<typeof createTestServer>["server"];
    let tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>;

    beforeEach(async () => {
      const result = createTestServer();
      server = result.server;
      tokenService = result.tokenService;
      await setupTestData(result);
    });

    it("should reject non-POST requests", async () => {
      const request = new Request("http://localhost/introspect", {
        method: "GET",
      });

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error).toBe("invalid_request");
    });

    it("should reject wrong content type", async () => {
      const request = new Request("http://localhost/introspect", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: "test" }),
      });

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description?.includes("content-type")).toBe(true);
    });

    it("should require client authentication", async () => {
      const request = formRequest("http://localhost/introspect", {
        token: "test-token",
      });

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(401);
      const body = await response.json();
      expect(body.error).toBe("invalid_client");
    });

    it("should require token parameter", async () => {
      const request = formRequest(
        "http://localhost/introspect",
        {},
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(400);
      const body = await response.json();
      expect(body.error_description).toBe("token parameter required");
    });

    it("should return inactive for non-existent token", async () => {
      const request = formRequest(
        "http://localhost/introspect",
        {
          token: "non-existent",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body.active).toBe(false);
    });

    it("should return inactive for expired token", async () => {
      const expiredToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("expired-token"),
        accessTokenExpiresAt: new Date(Date.now() - 1000),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(expiredToken);

      const request = formRequest(
        "http://localhost/introspect",
        {
          token: "expired-token",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body.active).toBe(false);
    });

    it("answers inactive for a token at the instant it expires (spec/expiry.yaml)", async () => {
      using time = new FakeTime(Date.UTC(2030, 0, 1));
      await tokenService.save({
        accessToken: new Secret("boundary-token"),
        accessTokenExpiresAt: new Date(time.now),
        client: testClient,
        user: testUser,
      });

      const response = await server.handleIntrospectionRequest(
        formRequest(
          "http://localhost/introspect",
          { token: "boundary-token" },
          basicAuthHeader("client-1", "secret"),
        ),
      );

      expect(response.status).toBe(200);
      expect((await response.json()).active).toBe(false);
    });

    it("should return active with token info for valid token", async () => {
      const validToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("valid-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write"),
      };
      await tokenService.save(validToken);

      const request = formRequest(
        "http://localhost/introspect",
        {
          token: "valid-token",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body.active).toBe(true);
      expect(body.client_id).toBe("client-1");
      expect(body.token_type).toBe("Bearer");
      expect(body.scope).toBe("read write");
      expect(body.iss).toBe("https://auth.example.com");
      expect(body.sub).toBe("user-1");
      expect(body.username).toBe("testuser");
      expect(typeof body.exp).toBe("number");
    });

    it("merges introspectionClaims into an active response, protocol fields winning", async () => {
      const result = createTestServer({
        isPublicSuffix,
        introspectionClaims: (token) => ({
          permissions: ["posts:write"],
          org_id: "org-1",
          org_roles: ["admin"],
          subject_marker: token.user?.id,
          active: false,
          scope: "forged",
          client_id: "forged",
          sub: "forged",
        }),
      });
      await setupTestData(result);
      const validToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("claimed-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      };
      await result.tokenService.save(validToken);

      const request = formRequest(
        "http://localhost/introspect",
        {
          token: "claimed-token",
        },
        basicAuthHeader("client-1", "secret"),
      );
      const response = await result.server.handleIntrospectionRequest(request);

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body.permissions).toStrictEqual(["posts:write"]);
      expect(body.org_id).toBe("org-1");
      expect(body.org_roles).toStrictEqual(["admin"]);
      expect(body.subject_marker).toBe("user-1");
      expect(body.active).toBe(true);
      expect(body.scope).toBe("read");
      expect(body.client_id).toBe("client-1");
      expect(body.sub).toBe("user-1");
    });

    it("keeps sub and username off a token with no user even when introspectionClaims supplies them", async () => {
      const result = createTestServer({
        isPublicSuffix,
        introspectionClaims: () => ({
          sub: "forged",
          username: "forged",
          permissions: ["posts:write"],
        }),
      });
      await setupTestData(result);
      await result.tokenService.save({
        accessToken: new Secret("machine-token-with-hook"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        scope: new Scope("read"),
      });

      const response = await result.server.handleIntrospectionRequest(
        formRequest(
          "http://localhost/introspect",
          {
            token: "machine-token-with-hook",
          },
          basicAuthHeader("client-1", "secret"),
        ),
      );

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body.active).toBe(true);
      expect(body.permissions).toStrictEqual(["posts:write"]);
      expect(
        body.sub,
        "a hook must not make a machine token look like it has a resource owner",
      ).toBe(undefined);
      expect(body.username).toBe(undefined);
    });

    it("should omit sub and username for a token with no user, identifying it by client_id alone", async () => {
      const machineToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("machine-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        scope: new Scope("read"),
      };
      await tokenService.save(machineToken);

      const request = new Request("http://localhost/introspect", {
        method: "POST",
        headers: {
          Authorization: `Basic ${btoa("client-1:secret")}`,
          "Content-Type": "application/x-www-form-urlencoded",
        },
        body: new URLSearchParams({ token: "machine-token" }),
      });

      const response = await server.handleIntrospectionRequest(request);

      expect(response.status).toBe(200);
      const body = await response.json();
      expect(body.active).toBe(true);
      expect(body.client_id).toBe("client-1");
      expect(body.sub).toBe(undefined);
      expect(body.username).toBe(undefined);
    });

    it("should include cache headers", async () => {
      const request = formRequest(
        "http://localhost/introspect",
        {
          token: "any-token",
        },
        basicAuthHeader("client-1", "secret"),
      );

      const response = await server.handleIntrospectionRequest(request);

      expect(response.headers.get("Cache-Control")).toBe("no-store");
      expect(response.headers.get("Pragma")).toBe("no-cache");
    });
  });

  describe("handleMetadataRequest", () => {
    const metadataRequest = new Request(
      "http://localhost/.well-known/oauth-authorization-server",
    );

    it("forbids storing the document unless the host chooses a policy", async () => {
      const { server } = createTestServer();
      const response = await server.handleMetadataRequest(metadataRequest);

      expect(response.status).toBe(200);
      expect(response.headers.get("Cache-Control")).toBe("no-store");
    });

    it("sends the discoveryCacheControl the host configured, with the document as built", async () => {
      const { server } = createTestServer({
        claimsSupported: ["sub", "auth_time"],
        discoveryCacheControl: "public, max-age=300, must-revalidate",
      });
      const response = await server.handleMetadataRequest(metadataRequest);

      expect(response.headers.get("Cache-Control")).toBe(
        "public, max-age=300, must-revalidate",
      );
      expect((await response.json()).claims_supported).toStrictEqual([
        "sub",
        "auth_time",
      ]);
    });

    it("should return server metadata", async () => {
      const services = createTestServices();
      await setupTestData(services);

      const clientCredentialsGrant = withServices(
        new ClientCredentialsGrant(),
        {
          clientService: services.clientService,
          tokenService: services.tokenService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const authorizationCodeGrant = withServices(
        new AuthorizationCodeGrant(),
        {
          clientService: services.clientService,
          tokenService: services.tokenService,
          authorizationCodeService: services.authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const server = new AuthorizationServer({
        resolve: () => ({
          services: {
            clientService: services.clientService,
            tokenService: services.tokenService,
            authorizationCodeService: services.authorizationCodeService,
            tokenPolicy,
            tokenGenerator,
          },
          issuer: "https://auth.example.com",
          authorizationEndpoint: "https://auth.example.com/authorize",
          tokenEndpoint: "https://auth.example.com/token",
          revocationEndpoint: "https://auth.example.com/revoke",
          introspectionEndpoint: "https://auth.example.com/introspect",
        }),
        grants: {
          clientCredentials: clientCredentialsGrant,
          authorizationCode: authorizationCodeGrant,
        },
        scopesSupported: ["read", "write", "admin"],
      });

      const request = new Request(
        "http://localhost/.well-known/oauth-authorization-server",
      );

      const response = await server.handleMetadataRequest(request);

      expect(response.status).toBe(200);
      expect(response.headers.get("Content-Type")).toBe(
        "application/json;charset=UTF-8",
      );

      const body = await response.json();
      expect(body.issuer).toBe("https://auth.example.com");
      expect(body.authorization_endpoint).toBe(
        "https://auth.example.com/authorize",
      );
      expect(body.token_endpoint).toBe("https://auth.example.com/token");
      expect(body.revocation_endpoint).toBe("https://auth.example.com/revoke");
      expect(body.introspection_endpoint).toBe(
        "https://auth.example.com/introspect",
      );
      expect(body.grant_types_supported).toStrictEqual([
        "authorization_code",
        "client_credentials",
      ]);
      expect(body.response_types_supported).toStrictEqual(["code"]);
      expect(body.scopes_supported).toStrictEqual(["read", "write", "admin"]);
    });
  });

  describe("resolve (single instance, per-request services)", () => {
    function tenantServices(accessTokenLifetime: number) {
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const tokenService = new MemoryTokenStore({ clientService, userService });
      const tenantPolicy = defaultTokenPolicy<{
        client: TestClient;
        user: TestUser;
      }>({
        accessTokenLifetime,
      });
      const authorizationCodeService = new MemoryAuthorizationCodeService({
        clientService,
        userService,
      });
      return {
        userService,
        clientService,
        tokenService,
        tenantPolicy,
        authorizationCodeService,
      };
    }

    const sharedClient: TestClient = {
      id: "shared",
      confidential: true,
      grants: ["client_credentials"],
    };

    async function seed(
      services: ReturnType<typeof tenantServices>,
      ownerId: string,
    ) {
      await services.userService.add({ id: ownerId, username: ownerId }, "pw");
      await services.clientService.add(sharedClient, "secret", ownerId);
    }

    async function buildServer() {
      const tenantA = tenantServices(1111);
      const tenantB = tenantServices(2222);
      await seed(tenantA, "owner-a");
      await seed(tenantB, "owner-b");

      const server = new AuthorizationServer({
        grants: { clientCredentials: new ClientCredentialsGrant() },
        resolve: (request) => {
          const t =
            new URL(request.url).searchParams.get("tenant") === "b"
              ? tenantB
              : tenantA;
          return {
            services: {
              clientService: t.clientService,
              tokenService: t.tokenService,
              tokenPolicy: t.tenantPolicy,
              tokenGenerator,
            },
            issuer:
              t === tenantB ? "https://b.example.com" : "https://a.example.com",
          };
        },
      });
      return server;
    }

    function tenantTokenRequest(tenant: string): Request {
      return formRequest(`http://localhost/token?tenant=${tenant}`, {
        grant_type: "client_credentials",
        client_id: "shared",
        client_secret: "secret",
      });
    }

    it("routes token issuance through the per-request resolved services", async () => {
      const server = await buildServer();

      const resB = await server.handleTokenRequest(tenantTokenRequest("b"));
      expect(resB.status).toBe(200);
      expect((await resB.json()).expires_in).toBe(2222);

      const resA = await server.handleTokenRequest(tenantTokenRequest("a"));
      expect(resA.status).toBe(200);
      expect((await resA.json()).expires_in).toBe(1111);
    });

    it("serves metadata with the per-request issuer", async () => {
      const server = await buildServer();
      const metaRequest = (tenant: string) =>
        new Request(
          `http://localhost/.well-known/oauth-authorization-server?tenant=${tenant}`,
        );

      const resB = await server.handleMetadataRequest(metaRequest("b"));
      expect((await resB.json()).issuer).toBe("https://b.example.com");

      const resA = await server.handleMetadataRequest(metaRequest("a"));
      expect((await resA.json()).issuer).toBe("https://a.example.com");
    });
  });
});

describe("discovery scopes from per-request context", () => {
  for (const oidc of [false, true]) {
    it(`isolates concurrent ${oidc ? "OIDC" : "OAuth2"} scope vocabularies and keeps the option default`, async () => {
      const services = createTestServices();
      const defaults = ["read", "write", "admin"];
      const scopesByHost: Record<string, string[] | undefined> = {
        "a.example.com": ["openid", "profile"],
        "b.example.com": ["openid", "email"],
        "empty.example.com": [],
      };
      const resolved = Promise.withResolvers<void>();
      let resolving = 0;
      const server = new AuthorizationServer({
        scopesSupported: defaults,
        signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
        grants: {},
        resolve: async (request) => {
          const url = new URL(request.url);
          const context = {
            services: {
              clientService: services.clientService,
              tokenService: services.tokenService,
              tokenPolicy,
              tokenGenerator,
            },
            issuer: url.origin,
            scopesSupported: scopesByHost[url.hostname],
          };
          if (++resolving === 4) resolved.resolve();
          await resolved.promise;
          return context;
        },
      });
      const request = (host: string) =>
        new Request(
          `https://${host}/.well-known/${
            oidc ? "openid-configuration" : "oauth-authorization-server"
          }`,
        );
      const metadata = async (host: string) => {
        const response = oidc
          ? await server.handleOidcMetadataRequest(request(host))
          : await server.handleMetadataRequest(request(host));
        expect(response.status).toStrictEqual(200);
        return await response.json();
      };
      const hosts = [
        "default.example.com",
        "a.example.com",
        "b.example.com",
        "empty.example.com",
      ];
      const documents = await Promise.all(hosts.map(metadata));

      expect(documents.map((document) => document.issuer)).toStrictEqual(
        hosts.map((host) => `https://${host}`),
      );
      expect(
        documents.map((document) => document.scopes_supported),
      ).toStrictEqual([
        defaults,
        ["openid", "profile"],
        ["openid", "email"],
        [],
      ]);
      expect(server.scopesSupported).toStrictEqual(defaults);
      expect(
        (await metadata("default.example.com")).scopes_supported,
      ).toStrictEqual(defaults);
    });
  }

  it("omits scopes when neither the request nor the options advertise them", async () => {
    const services = createTestServices();
    const server = new AuthorizationServer({
      grants: {},
      resolve: () => ({
        services: {
          clientService: services.clientService,
          tokenService: services.tokenService,
          tokenPolicy,
          tokenGenerator,
        },
        issuer: "https://auth.example.com",
      }),
    });

    const response = await server.handleMetadataRequest(
      new Request(
        "https://auth.example.com/.well-known/oauth-authorization-server",
      ),
    );
    expect(response.status).toStrictEqual(200);
    expect("scopes_supported" in (await response.json())).toStrictEqual(false);
  });
});

describe("authorization response issuer (RFC 9207)", () => {
  const authenticated = () =>
    Promise.resolve({
      user: testUser,
      authorizedScope: new Scope("read write"),
    });

  async function issuerServer(
    issuerFor: (request: Request) => string | undefined,
  ) {
    const services = createTestServices();
    await setupTestData(services);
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
    const server = new AuthorizationServer({
      resolve: (request) => ({
        services: {
          clientService: services.clientService,
          tokenService: services.tokenService,
          authorizationCodeService: services.authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
        issuer: issuerFor(request),
      }),
      grants: { authorizationCode: authorizationCodeGrant },
    });
    return { server, ...services };
  }

  function authorizeRequest(
    query: Record<string, string>,
    origin = "https://auth.example.com",
  ): Request {
    return new Request(`${origin}/authorize?${new URLSearchParams(query)}`);
  }

  function redirectParams(response: Response): URLSearchParams {
    expect(response.status).toBe(302);
    return new URL(response.headers.get("Location")!).searchParams;
  }

  it("sends the issuer with the code on a successful redirect", async () => {
    const { server } = await issuerServer(() => "https://auth.example.com");

    const params = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({
          response_type: "code",
          client_id: "client-1",
          state: "xyz",
        }),
        authenticated,
      ),
    );

    expect(params.has("code")).toBe(true);
    expect(params.get("state")).toBe("xyz");
    expect(params.getAll("iss")).toStrictEqual(["https://auth.example.com"]);
  });

  it("sends the issuer on an error redirect for an invalid request", async () => {
    const { server } = await issuerServer(() => "https://auth.example.com");

    const params = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({ client_id: "client-1", state: "xyz" }),
        authenticated,
      ),
    );

    expect(params.get("error")).toBe("invalid_request");
    expect(params.get("state")).toBe("xyz");
    expect(params.getAll("iss")).toStrictEqual(["https://auth.example.com"]);
  });

  it("sends the issuer on an error redirect when the user is not authenticated", async () => {
    const { server } = await issuerServer(() => "https://auth.example.com");

    const params = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({
          response_type: "code",
          client_id: "client-1",
          state: "xyz",
        }),
        () => Promise.resolve(null),
      ),
    );

    expect(params.get("error")).toBe("access_denied");
    expect(params.getAll("iss")).toStrictEqual(["https://auth.example.com"]);
  });

  it("sends the issuer on an error redirect that has no state to echo", async () => {
    const { server } = await issuerServer(() => "https://auth.example.com");

    const params = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({ response_type: "code", client_id: "client-1" }),
        authenticated,
      ),
    );

    expect(params.get("error")).toBe("invalid_request");
    expect(params.has("state")).toBe(false);
    expect(params.getAll("iss")).toStrictEqual(["https://auth.example.com"]);
  });

  it("sends the issuer resolved for each request", async () => {
    const { server } = await issuerServer(
      (request) => new URL(request.url).origin,
    );
    const query = {
      response_type: "code",
      client_id: "client-1",
      state: "xyz",
    };

    const [first, second] = await Promise.all([
      server.handleAuthorizeRequest(
        authorizeRequest(query, "https://a.example.com"),
        authenticated,
      ),
      server.handleAuthorizeRequest(
        authorizeRequest(query, "https://b.example.com"),
        authenticated,
      ),
    ]);

    expect(redirectParams(first).get("iss")).toBe("https://a.example.com");
    expect(redirectParams(second).get("iss")).toBe("https://b.example.com");
  });

  it("replaces an iss parameter carried by the registered redirect URI", async () => {
    const { server, clientService } = await issuerServer(
      () => "https://auth.example.com",
    );
    await clientService.add({
      id: "query-client",
      grants: ["authorization_code"],
      redirectUris: ["https://example.com/callback?iss=https://evil.example"],
    });

    const params = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({
          response_type: "code",
          client_id: "query-client",
          state: "xyz",
        }),
        authenticated,
      ),
    );

    expect(params.getAll("iss")).toStrictEqual(["https://auth.example.com"]);
  });

  it("omits iss when the request resolves no issuer", async () => {
    const { server } = await issuerServer(() => undefined);

    const success = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({
          response_type: "code",
          client_id: "client-1",
          state: "xyz",
        }),
        authenticated,
      ),
    );
    const failure = redirectParams(
      await server.handleAuthorizeRequest(
        authorizeRequest({ client_id: "client-1", state: "xyz" }),
        authenticated,
      ),
    );

    expect(success.has("code")).toBe(true);
    expect(success.has("iss")).toBe(false);
    expect(failure.get("error")).toBe("invalid_request");
    expect(failure.has("iss")).toBe(false);
  });

  it("advertises authorization_response_iss_parameter_supported with an authorization code grant", async () => {
    const { server } = await issuerServer(() => "https://auth.example.com");

    const response = await server.handleMetadataRequest(
      new Request(
        "https://auth.example.com/.well-known/oauth-authorization-server",
      ),
    );

    expect(
      (await response.json()).authorization_response_iss_parameter_supported,
    ).toBe(true);
  });

  it("does not advertise authorization_response_iss_parameter_supported without an authorization endpoint", async () => {
    const services = createTestServices();
    const server = new AuthorizationServer({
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

    const context = await server.authorizationContext(
      new Request(
        "https://auth.example.com/.well-known/oauth-authorization-server",
      ),
    );

    const metadata = server.getMetadata(context);
    expect(metadata.authorization_response_iss_parameter_supported).toBe(
      undefined,
    );
    expect(metadata.request_parameter_supported).toBe(undefined);
    expect(metadata.request_uri_parameter_supported).toBe(undefined);
  });

  it("advertises that the authorization endpoint refuses request and request_uri, since Discovery reads an absent request_uri_parameter_supported as true", async () => {
    const { server } = await issuerServer(() => "https://auth.example.com");

    const response = await server.handleMetadataRequest(
      new Request(
        "https://auth.example.com/.well-known/oauth-authorization-server",
      ),
    );

    const metadata = await response.json();
    expect(metadata.request_parameter_supported).toBe(false);
    expect(metadata.request_uri_parameter_supported).toBe(false);
  });
});
