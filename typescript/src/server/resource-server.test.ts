import { Secret } from "../models/secret.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import { beforeEach, describe, expect, it } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import { rejection, thrown } from "../_test_assert.ts";
import { Scope } from "../models/scope.ts";
import {
  AccessDeniedError,
  InsufficientScopeError,
  InvalidDpopProofError,
  InvalidRequestError,
  InvalidTokenError,
  type OAuth2Error,
  ServerError,
  UnauthorizedClientError,
} from "../errors.ts";
import {
  formRequest,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
} from "../testing/_test_fixtures.ts";
import type { Token } from "../models/token.ts";
import { MemoryDpopReplayStore } from "./dpop.ts";
import { BEARER_TOKEN, ResourceServer } from "./resource-server.ts";

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = { id: "client-1" };

function createTestServices() {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService({ userService });
  const tokenService = new MemoryTokenStore({ clientService, userService });
  return { userService, clientService, tokenService };
}

function createTestServer() {
  const services = createTestServices();
  const server = new ResourceServer<{ client: TestClient; user: TestUser }>({
    services: { tokenService: services.tokenService },
  });
  return { server, ...services };
}

async function setupTestData(services: ReturnType<typeof createTestServices>) {
  await services.userService.add(testUser, "password");
  await services.clientService.add(testClient);
}

describe("BEARER_TOKEN", () => {
  it("should match valid Bearer token", () => {
    const match = BEARER_TOKEN.exec("Bearer abc123");
    expect(match?.[1]).toBe("abc123");
  });

  it("should match case-insensitive Bearer", () => {
    const match = BEARER_TOKEN.exec("bearer abc123");
    expect(match?.[1]).toBe("abc123");
  });

  it("should match BEARER in uppercase", () => {
    const match = BEARER_TOKEN.exec("BEARER abc123");
    expect(match?.[1]).toBe("abc123");
  });

  it("should handle leading whitespace", () => {
    const match = BEARER_TOKEN.exec("  Bearer abc123");
    expect(match?.[1]).toBe("abc123");
  });

  it("should handle trailing whitespace", () => {
    const match = BEARER_TOKEN.exec("Bearer abc123  ");
    expect(match?.[1]).toBe("abc123");
  });

  it("should match token with special chars", () => {
    const match = BEARER_TOKEN.exec("Bearer abc-123_456.789~+/==");
    expect(match?.[1]).toBe("abc-123_456.789~+/==");
  });

  it("should not match Basic auth", () => {
    const match = BEARER_TOKEN.exec("Basic abc123");
    expect(match).toBe(null);
  });

  it("should not match missing token", () => {
    const match = BEARER_TOKEN.exec("Bearer ");
    expect(match).toBe(null);
  });
});

describe("ResourceServer", () => {
  describe("constructor", () => {
    it("refuses services and resolve together", () => {
      const { tokenService } = createTestServices();
      thrown(
        () =>
          new ResourceServer({
            services: { tokenService },
            resolve: () => ({ services: { tokenService } }),
          }),
        TypeError,
        "give either services or resolve, not both",
      );
    });

    it("refuses options with neither services nor resolve", () => {
      thrown(
        () => new ResourceServer({}),
        TypeError,
        "give services or resolve",
      );
    });

    it("refuses a resolve that is not a function", () => {
      thrown(
        () => new ResourceServer({ resolve: "nope" as never }),
        TypeError,
        "resolve must be a function",
      );
    });

    it("accepts an origin beside services", () => {
      const { tokenService } = createTestServices();
      const server = new ResourceServer({
        services: { tokenService },
        origin: "https://api.example.com",
      });
      expect(server).toBeInstanceOf(ResourceServer);
    });

    it("refuses an origin option beside resolve", () => {
      const { tokenService } = createTestServices();
      thrown(
        () =>
          new ResourceServer({
            resolve: () => ({ services: { tokenService } }),
            origin: "https://api.example.com",
          }),
        TypeError,
        "with resolve, return origin from resolve",
      );
    });

    for (const clockSkewSeconds of [
      NaN,
      Infinity,
      -Infinity,
      -1,
      Number.MAX_VALUE,
    ]) {
      it(`rejects invalid clock skew ${clockSkewSeconds} at construction`, () => {
        const services = createTestServices();
        thrown(
          () =>
            new ResourceServer<{ client: TestClient; user: TestUser }>({
              resolve: () => ({
                services: { tokenService: services.tokenService },
              }),
              clockSkewSeconds,
            }),
          RangeError,
          "clockSkewSeconds",
        );
      });

      it(`refuses assigning invalid clock skew ${clockSkewSeconds} and retains its previous value`, () => {
        const { server } = createTestServer();
        server.clockSkewSeconds = 0.5;
        thrown(
          () => {
            server.clockSkewSeconds = clockSkewSeconds;
          },
          RangeError,
          "clockSkewSeconds",
        );
        expect(server.clockSkewSeconds).toBe(0.5);
      });
    }

    it("preserves zero default and valid mutable clock skew", () => {
      const { server } = createTestServer();
      expect(server.clockSkewSeconds).toBe(0);
      for (const clockSkewSeconds of [0, 0.5, Number.MAX_VALUE / 1000]) {
        server.clockSkewSeconds = clockSkewSeconds;
        expect(server.clockSkewSeconds).toBe(clockSkewSeconds);
        const services = createTestServices();
        const configured = new ResourceServer<{
          client: TestClient;
          user: TestUser;
        }>({
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          clockSkewSeconds,
        });
        expect(configured.clockSkewSeconds).toBe(clockSkewSeconds);
      }
    });

    it("should use default realm", () => {
      const { server } = createTestServer();
      expect(server.realm).toBe("Service");
    });

    it("should allow custom realm", () => {
      const services = createTestServices();
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          realm: "MyAPI",
        },
      );
      expect(server.realm).toBe("MyAPI");
    });

    it.each([
      ["a character outside Latin-1", "Łódź Projects"],
      ["a trademark sign", "Acme Portal™"],
      ["a typographic apostrophe", "Kyle’s Notes"],
      ["an emoji", "Keys 🔑"],
      ["a Latin-1 letter outside ASCII", "Café"],
      ["a line break", "Acme\nPortal"],
      ["a tab", "Acme\tPortal"],
      ["DEL", "Acme\x7f"],
    ])("rejects a realm containing %s at construction", (_label, realm) => {
      const services = createTestServices();
      thrown(
        () =>
          new ResourceServer<{ client: TestClient; user: TestUser }>({
            resolve: () => ({
              services: { tokenService: services.tokenService },
            }),
            realm,
          }),
        TypeError,
        "realm must contain only printable ASCII",
      );
    });

    it("rejects reassigning realm to a non-ASCII value and keeps the previous realm", () => {
      const { server } = createTestServer();
      thrown(
        () => {
          server.realm = "Łódź Projects";
        },
        TypeError,
        "realm must contain only printable ASCII",
      );
      expect(server.realm).toBe("Service");
      expect(server.buildWwwAuthenticate()).toBe('Bearer realm="Service"');
    });

    it("accepts a reassigned printable ASCII realm", () => {
      const { server } = createTestServer();
      server.realm = "Lodz Projects";
      expect(server.buildWwwAuthenticate()).toBe(
        'Bearer realm="Lodz Projects"',
      );
    });
  });

  describe("createErrorResponse", () => {
    it("should create JSON error response", async () => {
      const { server } = createTestServer();
      const error = new AccessDeniedError("test error");

      const response = server.createErrorResponse(error);

      expect(response.status).toBe(401);
      expect(response.headers.get("Content-Type")).toBe(
        "application/json;charset=UTF-8",
      );
      const body = await response.json();
      expect(body.error).toBe("access_denied");
      expect(body.error_description).toBe("test error");
    });

    it("should wrap non-OAuth2 errors as ServerError", async () => {
      const { server } = createTestServer();
      const error = new Error("unexpected");

      const response = server.createErrorResponse(error);

      expect(response.status).toBe(500);
      const body = await response.json();
      expect(body.error).toBe("server_error");
    });

    it("copies only the headers spec/errors.yaml allows from the error to the response", () => {
      const { server } = createTestServer();
      const error = new AccessDeniedError("access denied");
      error.headers.set("WWW-Authenticate", 'Bearer realm="Service"');
      error.headers.set("X-Custom", "value");

      const response = server.createErrorResponse(error);

      expect(response.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service"',
      );
      expect(response.headers.get("X-Custom")).toBe(null);
    });

    it("emits error_uri from error.type in the oauth2 format without copying it into the error", async () => {
      const { server } = createTestServer();
      const error = new AccessDeniedError("denied", {
        type: "https://errors.example/access-denied",
      });

      const response = server.createErrorResponse(error);

      const body = await response.json();
      expect(body.error_uri).toBe("https://errors.example/access-denied");
      expect(error.extensions.error_uri).toBe(undefined);
    });

    it("should populate type from error_uri when only error_uri is set", async () => {
      const { server } = createTestServer();
      const error = new AccessDeniedError("denied", {
        extensions: {
          error: "access_denied",
          error_uri: "https://errors.example/ad",
        },
      });

      const response = server.createErrorResponse(error);

      const body = await response.json();
      expect(body.error_uri).toBe("https://errors.example/ad");
      expect(error.type).toBe("https://errors.example/ad");
    });

    it("should throw the oauth2 error when throwOnError is true", () => {
      const services = createTestServices();
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          throwOnError: true,
        },
      );

      let thrown: unknown;
      try {
        server.handleError(new Error("unexpected"));
      } catch (error) {
        thrown = error;
      }
      expect(thrown instanceof ServerError).toBe(true);
    });

    it("should apply the prepare callback before throwing", () => {
      const services = createTestServices();
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          throwOnError: true,
        },
      );

      let thrown: OAuth2Error | undefined;
      try {
        server.handleError(new ServerError("boom"), (e) =>
          e.headers.set("X-Prepared", "yes"),
        );
      } catch (error) {
        thrown = error as OAuth2Error;
      }
      expect(thrown?.headers.get("X-Prepared")).toBe("yes");
    });

    it("should return response normally when throwOnError is false", () => {
      const { server } = createTestServer();
      const response = server.handleError(new AccessDeniedError("denied"));
      expect(response.status).toBe(401);
    });
  });

  describe("createErrorResponse with Set-Cookie on the error", () => {
    const cookies = [
      "theme=light; Path=/",
      "locale=en; Expires=Wed, 09 Jun 2027 10:18:14 GMT",
    ];

    function cookieError(): OAuth2Error {
      const error = new InvalidRequestError("bad request");
      for (const cookie of cookies) error.headers.append("Set-Cookie", cookie);
      error.headers.set("Cache-Control", "no-store");
      return error;
    }

    it.each([
      ["oauth2", "application/json;charset=UTF-8"],
      ["problem-details", "application/problem+json"],
    ] as const)(
      "drops every cookie in the %s format",
      (errorFormat, contentType) => {
        const services = createTestServices();
        const server = new ResourceServer<{
          client: TestClient;
          user: TestUser;
        }>({
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          errorFormat,
        });

        const response = server.createErrorResponse(cookieError());

        expect(response.headers.getSetCookie()).toStrictEqual([]);
        expect(response.headers.get("Content-Type")).toBe(contentType);
        expect(response.headers.get("Cache-Control")).toBe("no-store");
      },
    );
  });

  describe("createErrorResponse with problem-details format", () => {
    function createProblemDetailsServer() {
      const services = createTestServices();
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          errorFormat: "problem-details",
        },
      );
      return { server, ...services };
    }

    it("should create Problem Details error response", async () => {
      const { server } = createProblemDetailsServer();
      const error = new AccessDeniedError("test error");

      const response = server.createErrorResponse(error);

      expect(response.status).toBe(401);
      expect(response.headers.get("content-type")).toBe(
        "application/problem+json",
      );
      const body = await response.json();
      expect(body.error).toBe("access_denied");
      expect(body.status).toBe(401);
      expect(body.title).toBe("Access Denied");
      expect(body.detail).toBe("test error");
    });

    it("should wrap non-OAuth2 errors as ServerError", async () => {
      const { server } = createProblemDetailsServer();
      const error = new Error("unexpected");

      const response = server.createErrorResponse(error);

      expect(response.status).toBe(500);
      const body = await response.json();
      expect(body.error).toBe("server_error");
      expect(body.status).toBe(500);
      expect(body.detail).toBe(
        "The server encountered an unexpected condition.",
      );
    });

    it("copies only the headers spec/errors.yaml allows from the error to the response", () => {
      const { server } = createProblemDetailsServer();
      const error = new AccessDeniedError("access denied");
      error.headers.set("WWW-Authenticate", 'Bearer realm="Service"');

      const response = server.createErrorResponse(error);

      expect(response.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service"',
      );
    });

    it("includes the oauth2 error code and keeps the URI in type alone in a Problem Details body", async () => {
      const { server } = createProblemDetailsServer();
      const error = new AccessDeniedError("denied", {
        type: "https://errors.example/access-denied",
      });

      const response = server.createErrorResponse(error);

      const body = await response.json();
      expect(body.error).toBe("access_denied");
      expect(body.detail).toBe("denied");
      expect(body.type).toBe("https://errors.example/access-denied");
      expect("error_uri" in body).toBe(false);
    });
  });

  describe("buildWwwAuthenticate", () => {
    it("should build basic WWW-Authenticate header", () => {
      const { server } = createTestServer();
      const result = server.buildWwwAuthenticate();
      expect(result).toBe('Bearer realm="Service"');
    });

    it("should include error attributes when error provided", () => {
      const { server } = createTestServer();
      const error = new InvalidTokenError("token expired");
      const result = server.buildWwwAuthenticate(error);
      expect(result).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="token expired"',
      );
    });

    it("should include scope when provided explicitly", () => {
      const { server } = createTestServer();
      const error = new InvalidTokenError("access denied");
      const result = server.buildWwwAuthenticate(error, "read write");
      expect(result).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="access denied", scope="read write"',
      );
    });

    it("should use requiredScope from InsufficientScopeError", () => {
      const { server } = createTestServer();
      const error = new InsufficientScopeError("need more permissions");
      error.extensions.requiredScope = "admin delete";
      const result = server.buildWwwAuthenticate(error);
      expect(result).toBe(
        'Bearer realm="Service", error="insufficient_scope", error_description="need more permissions", scope="admin delete"',
      );
    });

    it("omits the error code when the request presented no credentials", () => {
      const { server } = createTestServer();
      const result = server.buildWwwAuthenticate(
        new AccessDeniedError("authentication required"),
      );
      expect(result).toBe('Bearer realm="Service"');
    });

    it("omits an error code RFC 6750 does not register as a challenge code", () => {
      const { server } = createTestServer();
      const result = server.buildWwwAuthenticate(
        new UnauthorizedClientError("client may not use this grant"),
      );
      expect(result).toBe('Bearer realm="Service"');
    });

    it("still names the required scope when the challenge carries no error code", () => {
      const { server } = createTestServer();
      const result = server.buildWwwAuthenticate(
        new AccessDeniedError("authentication required"),
        "read",
      );
      expect(result).toBe('Bearer realm="Service", scope="read"');
    });

    it("should prefer explicit scope over error requiredScope", () => {
      const { server } = createTestServer();
      const error = new InsufficientScopeError("insufficient");
      error.extensions.requiredScope = "admin";
      const result = server.buildWwwAuthenticate(error, "custom");
      expect(result).toBe(
        'Bearer realm="Service", error="insufficient_scope", error_description="insufficient", scope="custom"',
      );
    });

    it("escapes a quote and a backslash in the realm as quoted-pairs", () => {
      const services = createTestServices();
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          realm: 'Acme "Prod" \\ API',
        },
      );
      expect(server.buildWwwAuthenticate()).toBe(
        'Bearer realm="Acme \\"Prod\\" \\\\ API"',
      );
    });

    it("limits error_description to the RFC 6750 character set, one ? per code point it cannot carry", () => {
      const { server } = createTestServer();
      const error = new InvalidTokenError(
        'key "kid-1" from Łódź\\keys expired 🔑',
      );
      expect(server.buildWwwAuthenticate(error)).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="key \'kid-1\' from ??d??keys expired ?"',
      );
    });

    it("drops control characters from error_description", () => {
      const { server } = createTestServer();
      const error = new InvalidTokenError("line one\r\nline two\t\x00\x7f");
      expect(server.buildWwwAuthenticate(error)).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="line oneline two"',
      );
    });

    it("replaces a lone surrogate in error_description", () => {
      const { server } = createTestServer();
      const error = new InvalidTokenError("bad \uD800 token");
      expect(server.buildWwwAuthenticate(error)).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="bad ? token"',
      );
    });

    it("collapses repeated spaces between valid scope tokens", () => {
      const { server } = createTestServer();
      expect(server.buildWwwAuthenticate(undefined, "read  write")).toBe(
        'Bearer realm="Service", scope="read write"',
      );
    });

    it.each([
      ["a token outside Latin-1", "files:wrïte files:read"],
      ["a quoted token", 'read "admin"'],
      ["a token with a backslash", "read a\\b"],
    ])(
      "omits the whole scope attribute rather than advertise part of a required scope with %s",
      (_label, scope) => {
        const { server } = createTestServer();
        const error = new InsufficientScopeError("insufficient");
        error.extensions.requiredScope = scope;
        expect(server.buildWwwAuthenticate(error)).toBe(
          'Bearer realm="Service", error="insufficient_scope", error_description="insufficient"',
        );
        expect(server.buildWwwAuthenticate(undefined, scope)).toBe(
          'Bearer realm="Service"',
        );
      },
    );

    it("omits the scope attribute when no scope token is valid", () => {
      const { server } = createTestServer();
      const error = new InsufficientScopeError("insufficient");
      error.extensions.requiredScope = "écrire 書く";
      expect(server.buildWwwAuthenticate(error)).toBe(
        'Bearer realm="Service", error="insufficient_scope", error_description="insufficient"',
      );
    });

    it.each([
      "Łódź Projects",
      "Acme Portal™",
      'quote " and backslash \\',
      "emoji 🔑 and CJK 書く",
      "lone \uDC00 surrogate",
      "Café",
    ])("emits a challenge Headers accepts as visible ASCII for %j", (text) => {
      const { server } = createTestServer();
      const error = new InsufficientScopeError(text);
      const challenge = server.buildWwwAuthenticate(error, `read ${text}`);
      expect(challenge).toMatch(/^[\x20-\x7e]*$/);
      expect(
        new Headers({ "WWW-Authenticate": challenge }).get("WWW-Authenticate"),
      ).toBe(challenge);
    });
  });

  describe("handleAuthError description exposure", () => {
    const secret = "db row 42 for tenant acme-secret missing";

    it("keeps an unexposed message out of the challenge as well as the body", async () => {
      const { server } = createTestServer();

      const response = server.handleAuthError(
        new InvalidTokenError(secret, { expose: false }),
      );

      expect(response.status).toBe(401);
      const body = await response.json();
      expect(body.error_description).not.toContain("acme-secret");
      const challenge = response.headers.get("WWW-Authenticate");
      expect(challenge).not.toContain("acme-secret");
      expect(challenge).toBe(
        `Bearer realm="Service", error="invalid_token", error_description="${body.error_description}"`,
      );
    });

    it("keeps an unexposed message out of the DPoP challenge", () => {
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({ services: {} }) as never,
          dpop: { replayStore: new MemoryDpopReplayStore() },
        },
      );

      const challenge = server.buildWwwAuthenticate(
        new InvalidDpopProofError(secret, { expose: false }),
      );

      expect(challenge).not.toContain("acme-secret");
      expect(challenge).toContain('DPoP realm="Service", algs="');
      expect(challenge).toMatch(
        /, error="invalid_dpop_proof", error_description="The server cannot process the request due to a client error\."$/,
      );
    });

    it("puts the exposed message in the challenge, not the raw message", async () => {
      const { server } = createTestServer();

      const response = server.handleAuthError(
        new InvalidTokenError(secret, { detail: "token rejected" }),
      );

      expect(response.status).toBe(401);
      expect(response.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="token rejected"',
      );
      expect((await response.json()).error_description).toBe("token rejected");
    });

    it("prefers an explicit error_description extension, as the body does", async () => {
      const { server } = createTestServer();

      const response = server.handleAuthError(
        new InvalidTokenError(secret, {
          extensions: {
            error: "invalid_token",
            error_description: "signature did not verify",
          },
        }),
      );

      expect(response.headers.get("WWW-Authenticate")).toBe(
        'Bearer realm="Service", error="invalid_token", error_description="signature did not verify"',
      );
      expect((await response.json()).error_description).toBe(
        "signature did not verify",
      );
    });
  });

  describe("handleAuthError with text outside the challenge character set", () => {
    const message = 'key "kid-1" from Łódź\\keys expired 🔑';
    const challenge =
      'Bearer realm="Service", error="invalid_token", error_description="key \'kid-1\' from ??d??keys expired ?"';

    it("answers 401 with a valid challenge and the full message in an oauth2 body", async () => {
      const { server } = createTestServer();

      const response = server.handleAuthError(new InvalidTokenError(message));

      expect(response.status).toBe(401);
      expect(response.headers.get("WWW-Authenticate")).toBe(challenge);
      const body = await response.json();
      expect(body.error).toBe("invalid_token");
      expect(body.error_description).toBe(message);
    });

    it("answers 401 with a valid challenge and the full message in a problem-details body", async () => {
      const services = createTestServices();
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          errorFormat: "problem-details",
        },
      );

      const response = server.handleAuthError(new InvalidTokenError(message));

      expect(response.status).toBe(401);
      expect(response.headers.get("WWW-Authenticate")).toBe(challenge);
      const body = await response.json();
      expect(body.detail).toBe(message);
    });
  });

  describe("getAccessToken", () => {
    it("should extract token from Authorization header", async () => {
      const { server } = createTestServer();
      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer test-token" },
      });

      const token = await server.getAccessToken(request);
      expect(token).toBe("test-token");
    });

    it("should handle case-insensitive Bearer", async () => {
      const { server } = createTestServer();
      const request = new Request("http://localhost/api", {
        headers: { Authorization: "bearer test-token" },
      });

      const token = await server.getAccessToken(request);
      expect(token).toBe("test-token");
    });

    it("should extract token from POST body", async () => {
      const { server } = createTestServer();
      const request = formRequest("http://localhost/api", {
        access_token: "body-token",
      });

      const token = await server.getAccessToken(request);
      expect(token).toBe("body-token");
    });

    it("should prefer Authorization header over body", async () => {
      const { server } = createTestServer();
      const request = formRequest(
        "http://localhost/api",
        {
          access_token: "body-token",
        },
        { Authorization: "Bearer header-token" },
      );

      const token = await server.getAccessToken(request);
      expect(token).toBe("header-token");
    });

    it("should return null when no token present", async () => {
      const { server } = createTestServer();
      const request = new Request("http://localhost/api");

      const token = await server.getAccessToken(request);
      expect(token).toBe(null);
    });

    it("should return null for invalid Authorization header", async () => {
      const { server } = createTestServer();
      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Basic abc123" },
      });

      const token = await server.getAccessToken(request);
      expect(token).toBe(null);
    });

    it("should not check body for GET requests", async () => {
      const { server } = createTestServer();
      const request = new Request(
        "http://localhost/api?access_token=query-token",
      );

      const token = await server.getAccessToken(request);
      expect(token).toBe(null);
    });
  });

  describe("getToken", () => {
    let server: ResourceServer<{ client: TestClient; user: TestUser }>;
    let tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>;

    beforeEach(async () => {
      const result = createTestServer();
      server = result.server;
      tokenService = result.tokenService;
      await setupTestData(result);
    });

    it("should return valid token", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("valid-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(savedToken);

      const token = await server.getToken("valid-token", { tokenService });
      expect(token.accessToken.expose()).toBe("valid-token");
    });

    it("should throw InvalidTokenError for non-existent token", async () => {
      await rejection(
        () => server.getToken("non-existent", { tokenService }),
        InvalidTokenError,
        "invalid access token",
      );
    });

    it("should throw InvalidTokenError for expired token", async () => {
      const expiredToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("expired-token"),
        accessTokenExpiresAt: new Date(Date.now() - 1000),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(expiredToken);

      await rejection(
        () => server.getToken("expired-token", { tokenService }),
        InvalidTokenError,
        "access token has expired",
      );
    });

    it("refuses a token whose expiry is an invalid date", async () => {
      const unreadable: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("unreadable-expiry"),
        accessTokenExpiresAt: new Date(Number.NaN),
        client: testClient,
        user: testUser,
      };

      await rejection(
        () =>
          server.getToken("unreadable-expiry", {
            tokenService: {
              ...tokenService,
              getToken: () => Promise.resolve(unreadable),
            },
          }),
        InvalidTokenError,
        "access token has expired",
      );
    });

    it("accepts a token that expired within the configured clock skew", async () => {
      const services = createTestServices();
      await setupTestData(services);
      const skewedServer = new ResourceServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: { tokenService: services.tokenService } }),
        clockSkewSeconds: 30,
      });
      await services.tokenService.save({
        accessToken: new Secret("drifted-token"),
        accessTokenExpiresAt: new Date(Date.now() - 10_000),
        client: testClient,
        user: testUser,
      });

      const token = await skewedServer.getToken("drifted-token", {
        tokenService: services.tokenService,
      });

      expect(token.accessToken.expose()).toBe("drifted-token");
    });

    it("refuses a token that expired beyond the configured clock skew", async () => {
      const services = createTestServices();
      await setupTestData(services);
      const skewedServer = new ResourceServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services: { tokenService: services.tokenService } }),
        clockSkewSeconds: 30,
      });
      await services.tokenService.save({
        accessToken: new Secret("long-expired-token"),
        accessTokenExpiresAt: new Date(Date.now() - 31_000),
        client: testClient,
        user: testUser,
      });

      await rejection(
        () =>
          skewedServer.getToken("long-expired-token", {
            tokenService: services.tokenService,
          }),
        InvalidTokenError,
        "access token has expired",
      );
    });

    it("refuses a token the moment it expires when no clock skew is configured", async () => {
      const expiredToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("just-expired-token"),
        accessTokenExpiresAt: new Date(Date.now() - 1),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(expiredToken);

      await rejection(
        () => server.getToken("just-expired-token", { tokenService }),
        InvalidTokenError,
        "access token has expired",
      );
    });

    it("refuses a token at the instant it expires (spec/expiry.yaml)", async () => {
      using time = new FakeTime(Date.UTC(2030, 0, 1));
      await tokenService.save({
        accessToken: new Secret("boundary-token"),
        accessTokenExpiresAt: new Date(time.now),
        client: testClient,
        user: testUser,
      });

      await rejection(
        () => server.getToken("boundary-token", { tokenService }),
        InvalidTokenError,
        "access token has expired",
      );
    });

    it("should accept token without expiration", async () => {
      const noExpiryToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("no-expiry-token"),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(noExpiryToken);

      const token = await server.getToken("no-expiry-token", { tokenService });
      expect(token.accessToken.expose()).toBe("no-expiry-token");
    });

    it("applies fractional mutable skew to expiry while preserving no-expiry tokens", async () => {
      using time = new FakeTime("2026-10-02T12:00:00.000Z");
      server.clockSkewSeconds = 0.5;
      await tokenService.save({
        accessToken: new Secret("fractional-expiry-token"),
        accessTokenExpiresAt: new Date(Date.now() - 499),
        client: testClient,
        user: testUser,
      });
      await tokenService.save({
        accessToken: new Secret("no-expiry-token"),
        client: testClient,
        user: testUser,
      });
      expect(
        (
          await server.getToken("fractional-expiry-token", { tokenService })
        ).accessToken.expose(),
      ).toBe("fractional-expiry-token");
      time.tick(1);
      await rejection(
        () => server.getToken("fractional-expiry-token", { tokenService }),
        InvalidTokenError,
        "access token has expired",
      );
      server.clockSkewSeconds = 0.75;
      expect(
        (
          await server.getToken("fractional-expiry-token", { tokenService })
        ).accessToken.expose(),
      ).toBe("fractional-expiry-token");
      server.clockSkewSeconds = 0;
      await rejection(
        () => server.getToken("fractional-expiry-token", { tokenService }),
        InvalidTokenError,
        "access token has expired",
      );
      expect(
        (
          await server.getToken("no-expiry-token", { tokenService })
        ).accessToken.expose(),
      ).toBe("no-expiry-token");
    });
  });

  describe("authenticate", () => {
    let server: ResourceServer<{ client: TestClient; user: TestUser }>;
    let tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>;

    beforeEach(async () => {
      const result = createTestServer();
      server = result.server;
      tokenService = result.tokenService;
      await setupTestData(result);
    });

    it("should return authenticated context", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("auth-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write"),
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer auth-token" },
      });

      const context = await server.authenticate(request);

      expect(context.token.accessToken.expose()).toBe("auth-token");
      expect(context.client.id).toBe(testClient.id);
      expect(context.user?.id).toBe(testUser.id);
      expect(context.scope?.toString()).toBe("read write");
    });

    it("should throw AccessDeniedError when no token provided", async () => {
      const request = new Request("http://localhost/api");

      await rejection(
        () => server.authenticate(request),
        AccessDeniedError,
        "authentication required",
      );
    });

    it("should verify required scope as string", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("scoped-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write delete"),
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer scoped-token" },
      });

      const context = await server.authenticate(request, new Scope("read"));

      expect(context.token.accessToken.expose()).toBe("scoped-token");
    });

    it("should verify required scope as Scope object", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("scoped-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read write delete"),
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer scoped-token" },
      });

      const context = await server.authenticate(
        request,
        new Scope("read write"),
      );

      expect(context.token.accessToken.expose()).toBe("scoped-token");
    });

    it("should throw InsufficientScopeError for insufficient scope (HTTP 403)", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("limited-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer limited-token" },
      });

      await rejection(
        () => server.authenticate(request, new Scope("write")),
        InsufficientScopeError,
        "insufficient scope",
      );
    });

    it("should throw InsufficientScopeError when token has no scope but scope required", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("no-scope-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer no-scope-token" },
      });

      await rejection(
        () => server.authenticate(request, new Scope("read")),
        InsufficientScopeError,
        "insufficient scope",
      );
    });

    it("should include required scope in InsufficientScopeError", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("limited-token-2"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
        scope: new Scope("read"),
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer limited-token-2" },
      });

      try {
        await server.authenticate(request, new Scope("admin"));
        throw new Error("Should have thrown");
      } catch (error) {
        if (error instanceof InsufficientScopeError) {
          expect(
            (error.extensions as { requiredScope?: string }).requiredScope,
          ).toBe("admin");
        } else {
          throw error;
        }
      }
    });

    it("should not require scope when not specified", async () => {
      const savedToken: Token<{ client: TestClient; user: TestUser }> = {
        accessToken: new Secret("any-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      };
      await tokenService.save(savedToken);

      const request = new Request("http://localhost/api", {
        headers: { Authorization: "Bearer any-token" },
      });

      const context = await server.authenticate(request);

      expect(context.token.accessToken.expose()).toBe("any-token");
    });
  });

  describe("scope satisfaction", () => {
    const hierarchy = (granted: Scope, required: Scope): boolean =>
      [...required].every(
        (token) => granted.has(token) || granted.has(token.split(":")[0]!),
      );

    async function serverWith(
      scopeSatisfies?: (granted: Scope, required: Scope) => boolean,
    ) {
      const services = createTestServices();
      await setupTestData(services);
      for (const [accessToken, scope] of [
        ["parent", new Scope("repo")],
        ["none", undefined],
        ["empty", new Scope()],
      ] as const) {
        await services.tokenService.save({
          accessToken: new Secret(accessToken),
          accessTokenExpiresAt: new Date(Date.now() + 3600000),
          client: testClient,
          user: testUser,
          ...(scope ? { scope } : {}),
        });
      }
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({
            services: { tokenService: services.tokenService },
          }),
          ...(scopeSatisfies ? { scopeSatisfies } : {}),
        },
      );
      return server;
    }

    const bearer = (token: string): Request =>
      new Request("http://localhost/api", {
        headers: { Authorization: `Bearer ${token}` },
      });

    it("honors a scope hierarchy through scopeSatisfies but never for a scopeless token", async () => {
      const server = await serverWith(hierarchy);
      await server.authenticate(bearer("parent"), new Scope("repo:read"));
      await rejection(
        () => server.authenticate(bearer("parent"), new Scope("admin")),
        InsufficientScopeError,
      );
      for (const token of ["none", "empty"]) {
        await rejection(
          () => server.authenticate(bearer(token), new Scope("repo:read")),
          InsufficientScopeError,
        );
      }
    });

    it("never asks scopeSatisfies about an empty or absent grant, and passes an empty requirement", async () => {
      const asked: string[] = [];
      const server = await serverWith((granted) => {
        asked.push(granted.toString());
        return true;
      });
      expect(server.scopeSatisfies(undefined, new Scope("read"))).toBe(false);
      expect(server.scopeSatisfies(null, new Scope("read"))).toBe(false);
      expect(server.scopeSatisfies(new Scope(), new Scope("read"))).toBe(false);
      expect(server.scopeSatisfies(undefined, new Scope())).toBe(true);
      expect(server.scopeSatisfies(new Scope("x"), new Scope())).toBe(true);
      expect(asked).toStrictEqual([]);
    });

    it("is honored by an authorization server's resource server", () => {
      const services = createTestServices();
      const server = new AuthorizationServer<{
        client: TestClient;
        user: TestUser;
      }>({
        resolve: () => ({ services }),
        grants: {},
        scopeSatisfies: hierarchy,
      });
      expect(
        server.resourceServer.scopeSatisfies(
          new Scope("repo"),
          new Scope("repo:read"),
        ),
      ).toBe(true);
    });

    it("propagates an aborted request as cancellation", async () => {
      const server = await serverWith();
      const abort = new DOMException("gone", "AbortError");
      expect(() => server.handleError(abort)).toThrow(abort);
    });

    it("admits only a predicate answer of exactly true", async () => {
      const server = await serverWith(
        (() => "yes") as unknown as () => boolean,
      );
      expect(server.scopeSatisfies(new Scope("a"), new Scope("b"))).toBe(false);
    });

    it("applies the predicate in hasScope where Authorization.hasScope stays literal", async () => {
      const server = await serverWith(hierarchy);
      const parent = await server.authenticate(bearer("parent"));
      expect(server.hasScope(parent, new Scope("repo:read"))).toBe(true);
      expect(parent.authorization.hasScope("repo:read")).toBe(false);
      expect(server.hasScope(parent, new Scope("admin"))).toBe(false);
    });

    it("applies the predicate to a require scope condition", async () => {
      const server = await serverWith(hierarchy);
      const parent = await server.authenticate(bearer("parent"));
      server.assertAuthorized(parent, { scope: new Scope("repo:read") });
      expect(() =>
        server.assertAuthorized(parent, { scope: new Scope("admin") }),
      ).toThrow(InsufficientScopeError);
    });

    it("refuses a scope condition or argument that is not a Scope", async () => {
      const server = await serverWith();
      const parent = await server.authenticate(bearer("parent"));
      expect(() =>
        server.assertAuthorized(parent, {
          scope: ["repo"] as unknown as Scope,
        }),
      ).toThrow(TypeError);
      expect(() =>
        server.scopeSatisfies("repo" as unknown as Scope, new Scope("repo")),
      ).toThrow(TypeError);
    });

    it("refuses a scopeSatisfies option that is not a function", () => {
      expect(
        () =>
          new ResourceServer<{ client: TestClient; user: TestUser }>({
            resolve: () => {
              throw new Error("not called");
            },
            scopeSatisfies: true as unknown as () => boolean,
          }),
      ).toThrow(TypeError);
    });
  });

  describe("resolve (per-request services)", () => {
    it("authenticate uses the services resolved from the request", async () => {
      const tenantA = createTestServices();
      const tenantB = createTestServices();
      await setupTestData(tenantA);
      await setupTestData(tenantB);
      await tenantA.tokenService.save({
        accessToken: new Secret("token-a"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      });
      await tenantB.tokenService.save({
        accessToken: new Secret("token-b"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      });

      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: (request) => ({
            services: {
              tokenService:
                request.headers.get("x-tenant") === "b"
                  ? tenantB.tokenService
                  : tenantA.tokenService,
            },
          }),
        },
      );

      const context = await server.authenticate(
        new Request("http://localhost/api", {
          headers: { Authorization: "Bearer token-b", "x-tenant": "b" },
        }),
      );
      expect(context.token.accessToken.expose()).toBe("token-b");

      await rejection(
        () =>
          server.authenticate(
            new Request("http://localhost/api", {
              headers: { Authorization: "Bearer token-b", "x-tenant": "a" },
            }),
          ),
        InvalidTokenError,
      );
    });

    it("defaults to the static services when no resolve is given", async () => {
      const { server, tokenService, ...services } = createTestServer();
      await setupTestData({ tokenService, ...services });
      await tokenService.save({
        accessToken: new Secret("default-token"),
        accessTokenExpiresAt: new Date(Date.now() + 3600000),
        client: testClient,
        user: testUser,
      });

      const context = await server.authenticate(
        new Request("http://localhost/api", {
          headers: { Authorization: "Bearer default-token" },
        }),
      );
      expect(context.token.accessToken.expose()).toBe("default-token");
    });
  });
});
