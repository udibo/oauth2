import { Secret } from "../../models/secret.ts";
import { describe, expect, it } from "vitest";
import { rejection, thrown } from "../../_test_assert.ts";
import type { Client as ClientInterface } from "../../models/client.ts";
import type { RefreshToken, Token } from "../../models/token.ts";
import { Scope } from "../../models/scope.ts";
import {
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidScopeError,
  ServerError,
  TemporarilyUnavailableError,
} from "../../errors.ts";
import { basicAuthHeader, tokenRequest } from "../../testing/_test_fixtures.ts";
import type { ClientService } from "../services/client.ts";
import type {
  CodeExchange,
  ScopeDecision,
  TokenGenerator,
  TokenPolicy,
  TokenStore,
} from "../services/token.ts";
import type { Clock } from "../../utils/clock.ts";
import {
  type AuthenticatedClient,
  authenticateRequestClient,
  extractClientCredentials,
  type PresentedClientCredentials,
} from "../client-authentication.ts";
import {
  acceptScope,
  generateToken,
  type Grant,
  type GrantOptions,
  type GrantServices,
  grantSettings,
  parseScope,
  settleCodeExchange,
  type TokenRequest,
} from "./grant.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "../services/token.ts";

interface Client extends ClientInterface {
  id: string;
  secret?: string;
}

interface User {
  id: string;
  username: string;
}

/**
 * A third-party grant built the way the package's own grants are: it
 * implements `Grant` and composes the shared functions.
 */
class TestGrant implements Grant<{ client: Client; user: User }> {
  readonly grantType = "test";
  readonly issuesIdToken = true;
  readonly allowRefreshToken: boolean;
  readonly clock: Clock;

  constructor(options: GrantOptions = {}) {
    const settings = grantSettings(options);
    this.allowRefreshToken = settings.allowRefreshToken;
    this.clock = settings.clock;
  }

  getClientCredentials(
    request: Request,
    body: FormData,
  ): PresentedClientCredentials {
    return extractClientCredentials(request, body);
  }

  parseScope(scopeText?: string | null): Scope | undefined {
    return parseScope(scopeText);
  }

  acceptedScope(
    client: Client,
    user: User | undefined,
    scope: Scope | undefined,
    tokenPolicy: TokenPolicy<{ client: Client; user: User }>,
  ): Promise<Scope | undefined> {
    return acceptScope(client, user, scope, tokenPolicy);
  }

  generateToken(
    ...args: Parameters<
      typeof generateToken<{ client: Client; user: User }>
    > extends [unknown, ...infer Rest]
      ? Rest
      : never
  ): Promise<Token<{ client: Client; user: User }>> {
    return generateToken(this, ...args);
  }

  async authenticateClient(
    { request, body }: TokenRequest,
    services: GrantServices<{ client: Client; user: User }>,
  ): Promise<AuthenticatedClient<Client>> {
    return await authenticateRequestClient(
      request,
      body,
      services.clientService,
    );
  }

  token(
    _tokenRequest: TokenRequest,
    _services: GrantServices<{ client: Client; user: User }>,
    _client: AuthenticatedClient<Client>,
  ): Promise<Token<{ client: Client; user: User }>> {
    throw new Error("Not implemented in test");
  }
}

/** Inline mock client service for grant base class tests. */
class MockClientService implements ClientService<{
  client: Client;
  user: User;
}> {
  private clients = new Map<string, Client>();
  private clientUsers = new Map<string, User>();

  addClient(client: Client, user?: User): void {
    this.clients.set(client.id, client);
    if (user) this.clientUsers.set(client.id, user);
  }

  get(id: string): Promise<Client | undefined> {
    return Promise.resolve(this.clients.get(id));
  }

  getAuthenticated(id: string, secret?: string): Promise<Client | undefined> {
    const client = this.clients.get(id);
    if (!client) return Promise.resolve(undefined);
    if (!client.secret) {
      return Promise.resolve(secret ? undefined : client);
    }
    if (!secret || client.secret !== secret) {
      return Promise.resolve(undefined);
    }
    return Promise.resolve(client);
  }

  getUser(client: Client | string): Promise<User | undefined> {
    const id = typeof client === "string" ? client : client.id;
    return Promise.resolve(this.clientUsers.get(id));
  }
}

/** A token policy that answers every scope request with `decision`. */
function decidingPolicy(
  decision: ScopeDecision = { kind: "accept" },
): TokenPolicy<{ client: Client; user: User }> {
  return {
    ...defaultTokenPolicy<{ client: Client; user: User }>({
      refreshTokenLifetime: 86400,
    }),
    acceptedScope: () => Promise.resolve(decision),
  };
}

/** Inline mock token store for grant base class tests. */
class MockTokenStore implements TokenStore<{ client: Client; user: User }> {
  getToken(): Promise<Token<{ client: Client; user: User }> | undefined> {
    return Promise.resolve(undefined);
  }

  getRefreshToken(): Promise<
    RefreshToken<{ client: Client; user: User }> | undefined
  > {
    return Promise.resolve(undefined);
  }

  save(
    token: Token<{ client: Client; user: User }>,
  ): Promise<Token<{ client: Client; user: User }>> {
    return Promise.resolve(token);
  }

  saveRefreshToken(
    token: RefreshToken<{ client: Client; user: User }>,
  ): Promise<RefreshToken<{ client: Client; user: User }>> {
    return Promise.resolve(token);
  }

  revoke(): Promise<boolean> {
    return Promise.resolve(true);
  }

  getRevokedRefreshToken(): Promise<
    RefreshToken<{ client: Client; user: User }> | undefined
  > {
    return Promise.resolve(undefined);
  }

  revokeFamily(): Promise<boolean> {
    return Promise.resolve(false);
  }

  revokeByUser(): Promise<boolean> {
    return Promise.resolve(false);
  }
}

interface CreateTestGrantOptions {
  allowRefreshToken?: boolean;
  scopeDecision?: ScopeDecision;
}

function createTestGrant(options: CreateTestGrantOptions = {}) {
  const clientService = new MockClientService();
  const tokenService = new MockTokenStore();
  const tokenPolicy = decidingPolicy(options.scopeDecision);
  const tokenGenerator: TokenGenerator<{ client: Client; user: User }> =
    opaqueTokenGenerator();
  const services = { tokenPolicy, tokenGenerator };

  const grant = new TestGrant({
    allowRefreshToken: options.allowRefreshToken,
  });
  const grantServices = { clientService, tokenService, ...services };

  return {
    grant,
    clientService,
    tokenService,
    tokenPolicy,
    services,
    grantServices,
  };
}

describe("a grant composed from the shared grant functions", () => {
  const testClient: Client = { id: "client-1", secret: "secret" };
  const testUser: User = { id: "user-1", username: "testuser" };

  describe("constructor", () => {
    it("should set default allowRefreshToken to false", () => {
      const { grant } = createTestGrant();
      expect(grant.allowRefreshToken).toBe(false);
    });

    it("should set allowRefreshToken when specified", () => {
      const { grant } = createTestGrant({ allowRefreshToken: true });
      expect(grant.allowRefreshToken).toBe(true);
    });
  });

  describe("grantType", () => {
    it("should return the grant type", () => {
      const { grant } = createTestGrant();
      expect(grant.grantType).toBe("test");
    });
  });

  describe("parseScope", () => {
    it("should return undefined for null scope", () => {
      const { grant } = createTestGrant();
      const scope = grant.parseScope(null);
      expect(scope).toBe(undefined);
    });

    it("should return undefined for undefined scope", () => {
      const { grant } = createTestGrant();
      const scope = grant.parseScope(undefined);
      expect(scope).toBe(undefined);
    });

    it("should return undefined for empty string", () => {
      const { grant } = createTestGrant();
      const scope = grant.parseScope("");
      expect(scope).toBe(undefined);
    });

    it("should parse valid scope string", () => {
      const { grant } = createTestGrant();
      const scope = grant.parseScope("read write");
      expect(scope?.toString()).toBe("read write");
    });
  });

  describe("acceptedScope", () => {
    it("grants the narrowed scope a narrow decision names", async () => {
      const acceptedScope = new Scope("read");
      const { grant, tokenPolicy } = createTestGrant({
        scopeDecision: { kind: "grant", scope: acceptedScope },
      });
      const result = await grant.acceptedScope(
        testClient,
        testUser,
        new Scope("read write"),
        tokenPolicy,
      );
      expect(result).toBe(acceptedScope);
    });

    it("grants the requested scope as-is on an accept decision", async () => {
      const requested = new Scope("read write");
      const { grant, tokenPolicy } = createTestGrant({
        scopeDecision: { kind: "accept" },
      });
      const result = await grant.acceptedScope(
        testClient,
        testUser,
        requested,
        tokenPolicy,
      );
      expect(result).toBe(requested);
    });

    it("should return undefined when no scope was requested and none granted", async () => {
      const { grant, tokenPolicy } = createTestGrant();
      const result = await grant.acceptedScope(
        testClient,
        testUser,
        undefined,
        tokenPolicy,
      );
      expect(result).toBe(undefined);
    });

    it("throws InvalidScopeError on a reject decision with a requested scope", async () => {
      const { grant, tokenPolicy } = createTestGrant({
        scopeDecision: { kind: "reject" },
      });
      await rejection(
        () =>
          grant.acceptedScope(
            testClient,
            testUser,
            new Scope("invalid"),
            tokenPolicy,
          ),
        InvalidScopeError,
        "invalid scope",
      );
    });

    it("throws InvalidScopeError on a reject decision with no requested scope", async () => {
      const { grant, tokenPolicy } = createTestGrant({
        scopeDecision: { kind: "reject" },
      });
      await rejection(
        () => grant.acceptedScope(testClient, testUser, undefined, tokenPolicy),
        InvalidScopeError,
        "scope required",
      );
    });
  });

  describe("getClientCredentials", () => {
    it("should extract credentials from Basic Auth header", () => {
      const { grant } = createTestGrant();
      const request = new Request("http://localhost/token", {
        method: "POST",
        headers: basicAuthHeader("client-1", "secret"),
      });

      const credentials = grant.getClientCredentials(request, new FormData());
      expect(credentials).toStrictEqual({
        clientId: "client-1",
        clientSecret: new Secret("secret"),
        method: "client_secret_basic",
      });
    });

    it("should extract credentials from POST body", async () => {
      const { grant } = createTestGrant();
      const request = tokenRequest({
        client_id: "client-1",
        client_secret: "secret",
      });

      const credentials = grant.getClientCredentials(
        request,
        await request.clone().formData(),
      );
      expect(credentials).toStrictEqual({
        clientId: "client-1",
        clientSecret: new Secret("secret"),
        method: "client_secret_post",
      });
    });

    it("names an empty secret's method none", async () => {
      const { grant } = createTestGrant();
      const basic = new Request("http://localhost/token", {
        method: "POST",
        headers: basicAuthHeader("client-1", ""),
      });
      const post = tokenRequest({ client_id: "client-1", client_secret: "" });

      expect(grant.getClientCredentials(basic, new FormData()).method).toBe(
        "none",
      );
      expect(
        grant.getClientCredentials(post, await post.clone().formData()).method,
      ).toBe("none");
    });

    it("should extract client_id only from POST body", async () => {
      const { grant } = createTestGrant();
      const request = tokenRequest({ client_id: "public-client" });

      const credentials = grant.getClientCredentials(
        request,
        await request.clone().formData(),
      );
      expect(credentials).toStrictEqual({
        clientId: "public-client",
        method: "none",
      });
    });

    it("should throw InvalidClientError when no credentials", () => {
      const { grant } = createTestGrant();
      const request = new Request("http://localhost/token", { method: "POST" });

      thrown(
        () => grant.getClientCredentials(request, new FormData()),
        InvalidClientError,
        "client authentication required",
      );
    });

    it("refuses Basic Auth together with POST body credentials", async () => {
      const { grant } = createTestGrant();
      const request = tokenRequest(
        {
          client_id: "body-client",
          client_secret: "body-secret",
        },
        basicAuthHeader("header-client", "header-secret"),
      );
      const body = await request.clone().formData();

      thrown(
        () => grant.getClientCredentials(request, body),
        InvalidRequestError,
        "multiple client authentication methods",
      );
    });
  });

  describe("authenticateClient", () => {
    it("returns the client and the method that authenticated it", async () => {
      const { grant, clientService, grantServices } = createTestGrant();
      clientService.addClient(testClient);

      const request = new Request("http://localhost/token", {
        method: "POST",
        headers: basicAuthHeader("client-1", "secret"),
      });

      expect(
        await grant.authenticateClient(
          { request, body: new FormData() },
          grantServices,
        ),
      ).toStrictEqual({ client: testClient, method: "client_secret_basic" });
    });

    it("names a public client's method none", async () => {
      const { grant, clientService, grantServices } = createTestGrant();
      const publicClient: Client = { id: "public-client" };
      clientService.addClient(publicClient);
      const request = tokenRequest({ client_id: "public-client" });

      expect(
        await grant.authenticateClient(
          { request, body: await request.clone().formData() },
          grantServices,
        ),
      ).toStrictEqual({ client: publicClient, method: "none" });
    });

    it("should throw InvalidClientError for non-existent client", async () => {
      const { grant, grantServices } = createTestGrant();

      const request = new Request("http://localhost/token", {
        method: "POST",
        headers: basicAuthHeader("unknown", "secret"),
      });

      await rejection(
        () =>
          grant.authenticateClient(
            { request, body: new FormData() },
            grantServices,
          ),
        InvalidClientError,
        "client authentication failed",
      );
    });

    it("should throw InvalidClientError for wrong secret", async () => {
      const { grant, clientService, grantServices } = createTestGrant();
      clientService.addClient(testClient);

      const request = new Request("http://localhost/token", {
        method: "POST",
        headers: basicAuthHeader("client-1", "wrong"),
      });

      await rejection(
        () =>
          grant.authenticateClient(
            { request, body: new FormData() },
            grantServices,
          ),
        InvalidClientError,
        "client authentication failed",
      );
    });
  });

  describe("generateToken", () => {
    it("should generate token with access token", async () => {
      const { grant, clientService, services } = createTestGrant();
      clientService.addClient(testClient, testUser);

      const token = await grant.generateToken(services, {
        client: testClient,
        user: testUser,
        scope: undefined,
      });

      expect(typeof token.accessToken.expose()).toBe("string");
      expect(token.client.id).toBe(testClient.id);
      expect(token.user?.id).toBe(testUser.id);
    });

    it("refuses to issue for a user with no id before saving anything", async () => {
      const { grant, clientService, services } = createTestGrant();
      clientService.addClient(testClient, testUser);

      await rejection(
        grant.generateToken(services, {
          client: testClient,
          user: { username: "nameless" } as User,
          scope: undefined,
        }),
        ServerError,
        "the user has no id to state as its subject",
      );
    });

    it("should include scope in token when provided", async () => {
      const { grant, clientService, services } = createTestGrant();
      clientService.addClient(testClient, testUser);
      const scope = new Scope("read write");

      const token = await grant.generateToken(services, {
        client: testClient,
        user: testUser,
        scope: scope,
      });

      expect(token.scope?.toString()).toBe("read write");
    });

    it("should include expiration date", async () => {
      const { grant, clientService, services } = createTestGrant();
      clientService.addClient(testClient, testUser);

      const before = Date.now();
      const token = await grant.generateToken(services, {
        client: testClient,
        user: testUser,
        scope: undefined,
      });
      const after = Date.now();

      expect(token.accessTokenExpiresAt instanceof Date).toBe(true);
      expect(
        token.accessTokenExpiresAt!.getTime() >= before + 3600 * 1000,
      ).toBe(true);
      expect(token.accessTokenExpiresAt!.getTime() <= after + 3600 * 1000).toBe(
        true,
      );
    });

    it("should include refresh token when allowRefreshToken is true", async () => {
      const { grant, clientService, services } = createTestGrant({
        allowRefreshToken: true,
      });
      clientService.addClient(testClient, testUser);

      const token = await grant.generateToken(services, {
        client: testClient,
        user: testUser,
        scope: undefined,
      });

      expect("refreshToken" in token).toBe(true);
      expect(
        typeof (
          token as Token<{ client: Client; user: User }> & {
            refreshToken: Secret;
          }
        ).refreshToken.expose(),
      ).toBe("string");
    });

    it("should not include refresh token when allowRefreshToken is false", async () => {
      const { grant, clientService, services } = createTestGrant({
        allowRefreshToken: false,
      });
      clientService.addClient(testClient, testUser);

      const token = await grant.generateToken(services, {
        client: testClient,
        user: testUser,
        scope: undefined,
      });

      expect("refreshToken" in token).toBe(false);
    });

    it("should omit the user key entirely when no user is given", async () => {
      const { grant, clientService, services } = createTestGrant();
      clientService.addClient(testClient);

      const token = await grant.generateToken(services, {
        client: testClient,
        user: undefined,
        scope: undefined,
      });

      expect(typeof token.accessToken.expose()).toBe("string");
      expect(token.client.id).toBe(testClient.id);
      expect("user" in token).toBe(false);
    });

    it("should not include refresh token without a user, even when allowRefreshToken is true", async () => {
      const { grant, clientService, services } = createTestGrant({
        allowRefreshToken: true,
      });
      clientService.addClient(testClient);

      const token = await grant.generateToken(services, {
        client: testClient,
        user: undefined,
        scope: undefined,
      });

      expect("refreshToken" in token).toBe(false);
    });
  });

  describe("generateToken's generator request", () => {
    it("hands the generator every field of the token it is minting", async () => {
      const { grant } = createTestGrant();
      const requests: unknown[] = [];
      const scope = new Scope("read");
      const familyExpiresAt = new Date(Date.now() + 60_000);
      const authenticationContext = { auth_time: 1767225600, amr: ["pwd"] };
      const extensions = {
        actor: { sub: "agent", client_id: "agent" },
        confirmation: { jkt: "thumbprint" },
      };

      const token = await grant.generateToken(
        {
          tokenPolicy: decidingPolicy(),
          tokenGenerator: {
            generateAccessToken: (request) => {
              requests.push(request);
              return Promise.resolve("access");
            },
            generateRefreshToken: () => Promise.resolve("refresh"),
          },
        },
        {
          client: testClient,
          user: testUser,
          scope,
          authenticationContext,
          familyExpiresAt,
          resource: "https://api.example.com",
          extensions,
        },
      );

      expect(requests).toStrictEqual([
        {
          client: testClient,
          user: testUser,
          scope,
          authenticationContext,
          expiresAt: familyExpiresAt,
          resource: "https://api.example.com",
          extensions,
        },
      ]);
      expect(token.accessTokenExpiresAt).toStrictEqual(familyExpiresAt);
    });
  });

  describe("per-request services (resolve threading)", () => {
    it("generateToken uses the generator passed per call", async () => {
      const { grant, clientService } = createTestGrant();
      clientService.addClient(testClient, testUser);

      const token = await grant.generateToken(
        {
          tokenPolicy: decidingPolicy(),
          tokenGenerator: {
            generateAccessToken: () => Promise.resolve("sentinel-access-token"),
            generateRefreshToken: () => Promise.resolve("sentinel-refresh"),
          },
        },
        { client: testClient, user: testUser },
      );

      expect(token.accessToken.expose()).toBe("sentinel-access-token");
    });

    it("acceptedScope uses the policy passed per call", async () => {
      const { grant } = createTestGrant();

      const result = await grant.acceptedScope(
        testClient,
        testUser,
        new Scope("read"),
        decidingPolicy({ kind: "grant", scope: new Scope("alt") }),
      );

      expect(result?.toString()).toBe("alt");
    });
  });
});

describe("settleCodeExchange", () => {
  const legacy = (value: unknown) => () =>
    Promise.resolve(value as CodeExchange<string>);

  it("returns each outcome the store resolves", async () => {
    const refusal = new InvalidGrantError("code conflicts");
    for (const result of [
      { kind: "exchanged", token: "saved" },
      { kind: "claimed" },
      { kind: "refused", error: refusal },
    ] as const) {
      expect(await settleCodeExchange(legacy(result))).toBe(result);
    }
  });

  it("reads a thrown OAuth2 error below 500 as refused", async () => {
    const error = new InvalidGrantError("code conflicts");
    expect(await settleCodeExchange(() => Promise.reject(error))).toEqual({
      kind: "refused",
      error,
    });
  });

  it("rethrows a thrown OAuth2 error of 500 or more as a store failure", async () => {
    const error = new TemporarilyUnavailableError("store unavailable");
    expect(
      await rejection(settleCodeExchange(() => Promise.reject(error))),
    ).toBe(error);
  });

  it("throws a refused error of 500 or more as a store failure", async () => {
    const error = new ServerError("store failed");
    expect(
      await rejection(settleCodeExchange(legacy({ kind: "refused", error }))),
    ).toBe(error);
  });

  for (const [name, value] of [
    ["undefined, as the old already-claimed answer", undefined],
    ["a bare token, as the old success answer", { accessToken: "a" }],
    ["exchanged without a token", { kind: "exchanged" }],
    ["refused without an error", { kind: "refused" }],
    ["refused with a plain Error", { kind: "refused", error: new Error("x") }],
    ["an unknown kind", { kind: "saved" }],
  ] as const) {
    it(`refuses a store that resolves ${name}`, async () => {
      await rejection(
        settleCodeExchange(legacy(value)),
        ServerError,
        "did not resolve a CodeExchange",
      );
    });
  }
});
