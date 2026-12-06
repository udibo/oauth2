import { Secret } from "../../models/secret.ts";
import { assert, describe, expect, it, vi } from "vitest";
import { rejection } from "../../_test_assert.ts";
import { FakeTime } from "../../_test_fake-time.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { RefreshToken } from "../../models/token.ts";
import { Scope } from "../../models/scope.ts";
import {
  InvalidClientError,
  InvalidGrantError,
  InvalidRequestError,
  InvalidTargetError,
  ServerError,
} from "../../errors.ts";
import {
  basicAuthHeader,
  exchangeToken,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
  servicesOf,
  presentedMethod,
} from "../../testing/_test_fixtures.ts";
import type { ChallengeMethods } from "../../utils/pkce.ts";
import { sha256Hash } from "../utils/hash.ts";
import {
  generateCodeChallenge,
  generateCodeVerifier,
} from "../../utils/pkce.ts";
import {
  AuthorizationCodeGrant,
  type CodeReuseEvent,
} from "./authorization-code.ts";
import { RefreshTokenGrant } from "./refresh-token.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "../services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const INHERITED_MEMBER_NAMES = [
  "toString",
  "valueOf",
  "constructor",
  "hasOwnProperty",
  "isPrototypeOf",
  "__proto__",
];

/**
 * Holds every `revoke` until two exchanges have both read the code, so the
 * read-then-delete window a real store faces under concurrency is exercised
 * deterministically instead of by luck of scheduling.
 */
class RacingAuthorizationCodeService extends MemoryAuthorizationCodeService<{
  client: TestClient;
  user: TestUser;
}> {
  #bothRead = Promise.withResolvers<void>();
  #reads = 0;

  override async get(
    code: string,
  ): Promise<
    AuthorizationCode<{ client: TestClient; user: TestUser }> | undefined
  > {
    const authorizationCode = await super.get(code);
    if (++this.#reads >= 2) this.#bothRead.resolve();
    return authorizationCode;
  }

  override async revoke(code: string): Promise<boolean> {
    await this.#bothRead.promise;
    return await super.revoke(code);
  }
}

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = { id: "client-1", confidential: true };
const publicClient: TestClient = { id: "public-client" };

async function createTestGrant(
  options: {
    allowRefreshToken?: boolean;
    challengeMethods?: ChallengeMethods;
    requireClientAuthentication?: boolean;
    requirePKCE?: boolean;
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

  await userService.add(testUser, "password");

  const grant = withServices(
    new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
      requirePKCE: false,
      ...options,
    }),
    {
      clientService,
      tokenService,
      authorizationCodeService,
      tokenPolicy,
      tokenGenerator,
    },
  );

  return {
    grant,
    clientService,
    tokenService,
    authorizationCodeService,
    userService,
  };
}

describe("AuthorizationCodeGrant", () => {
  describe("grantType", () => {
    it("should return authorization_code", async () => {
      const { grant } = await createTestGrant();
      expect(grant.grantType).toBe("authorization_code");
    });
  });

  describe("constructor", () => {
    it("should use default challengeMethods", async () => {
      const { grant } = await createTestGrant();
      expect(typeof grant.challengeMethods["S256"]).toBe("function");
    });

    it("should allow custom challengeMethods", () => {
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

      const customMethod = (_verifier: string) =>
        Promise.resolve("custom-challenge");
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          challengeMethods: { custom: customMethod },
        }),
        {
          clientService,
          tokenService,
          authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      expect(grant.challengeMethods["custom"]).toBe(customMethod);
    });

    it("defaults requirePKCE to true when the option is omitted", () => {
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
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({}),
        {
          clientService,
          tokenService,
          authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      expect(grant.requirePKCE).toBe(true);
    });
  });

  describe("getClient", () => {
    it("should return client by ID", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const client = await grant.getClient("client-1", clientService);
      expect(client.id).toBe("client-1");
    });

    it("should throw InvalidClientError for non-existent client", async () => {
      const { grant, clientService } = await createTestGrant();

      await rejection(
        () => grant.getClient("unknown", clientService),
        InvalidClientError,
        "client not found",
      );
    });
  });

  describe("getChallengeMethod", () => {
    it("should return S256 by default", async () => {
      const { grant } = await createTestGrant();
      const method = grant.getChallengeMethod();
      expect(typeof method).toBe("function");
    });

    it("should return S256 when specified", async () => {
      const { grant } = await createTestGrant();
      const method = grant.getChallengeMethod("S256");
      expect(typeof method).toBe("function");
    });

    it("should return undefined for unknown method", async () => {
      const { grant } = await createTestGrant();
      const method = grant.getChallengeMethod("unknown");
      expect(method).toBe(undefined);
    });

    it("returns no method for a name inherited from Object.prototype", async () => {
      const { grant } = await createTestGrant();
      for (const name of INHERITED_MEMBER_NAMES) {
        expect(grant.getChallengeMethod(name), name).toBe(undefined);
      }
    });

    it("returns a method a consumer added to their own challengeMethods map", async () => {
      const custom = (verifier: string) =>
        Promise.resolve(`custom:${verifier}`);
      const { grant } = await createTestGrant({
        challengeMethods: { custom },
      });
      expect(grant.getChallengeMethod("custom")).toBe(custom);
    });
  });

  describe("validateChallengeMethod", () => {
    it("should return true for S256", async () => {
      const { grant } = await createTestGrant();
      expect(grant.validateChallengeMethod("S256")).toBe(true);
    });

    it("should return true for null (defaults to S256)", async () => {
      const { grant } = await createTestGrant();
      expect(grant.validateChallengeMethod(null)).toBe(true);
    });

    it("should return false for unknown method", async () => {
      const { grant } = await createTestGrant();
      expect(grant.validateChallengeMethod("plain")).toBe(false);
    });

    it("rejects a code_challenge_method inherited from Object.prototype at the authorization endpoint", async () => {
      const { grant } = await createTestGrant();
      for (const name of INHERITED_MEMBER_NAMES) {
        expect(grant.validateChallengeMethod(name), name).toBe(false);
      }
    });
  });

  describe("verifyCode", () => {
    it("should verify valid code verifier", async () => {
      const { grant } = await createTestGrant();
      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);

      const code = {
        code: new Secret("test-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      };

      const result = await grant.verifyCode(code, verifier);
      expect(result).toBe(true);
    });

    it("should reject invalid code verifier", async () => {
      const { grant } = await createTestGrant();
      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);

      const code = {
        code: new Secret("test-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      };

      const result = await grant.verifyCode(code, "wrong-verifier");
      expect(result).toBe(false);
    });

    it("should return false when no challenge in code", async () => {
      const { grant } = await createTestGrant();
      const code = {
        code: new Secret("test-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };

      const result = await grant.verifyCode(code, "any-verifier");
      expect(result).toBe(false);
    });

    it("should throw ServerError for unimplemented challenge method", async () => {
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

      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          challengeMethods: {},
        }),
        {
          clientService,
          tokenService,
          authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      const code = {
        code: new Secret("test-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge: "some-challenge",
        challengeMethod: "unknown",
      };

      await rejection(
        () => grant.verifyCode(code, "verifier"),
        ServerError,
        "code_challenge_method not implemented",
      );
    });

    it("verifies no verifier against a challengeMethod inherited from Object.prototype", async () => {
      const { grant } = await createTestGrant();

      for (const name of INHERITED_MEMBER_NAMES) {
        const code = {
          code: new Secret("prototype-code"),
          expiresAt: new Date(Date.now() + 300000),
          client: testClient,
          user: testUser,
          challenge: "[object Undefined]",
          challengeMethod: name,
        };

        await rejection(
          () => grant.verifyCode(code, generateCodeVerifier()),
          ServerError,
          "code_challenge_method not implemented",
        );
      }
    });
  });

  describe("generateAuthorizationCode", () => {
    it("should generate basic authorization code", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const code = await grant.generateAuthorizationCode(
        {
          client: testClient,
          user: testUser,
        },
        servicesOf(grant),
      );

      expect(typeof code.code.expose()).toBe("string");
      expect(code.client.id).toBe(testClient.id);
      expect(code.user.id).toBe(testUser.id);
    });

    it("should include scope when provided", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");
      const scope = new Scope("read write");

      const code = await grant.generateAuthorizationCode(
        {
          client: testClient,
          user: testUser,
          scope,
        },
        servicesOf(grant),
      );

      expect(code.scope?.toString()).toBe("read write");
    });

    it("should include redirectUri when provided", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const code = await grant.generateAuthorizationCode(
        {
          client: testClient,
          user: testUser,
          redirectUri: "https://example.com/callback",
        },
        servicesOf(grant),
      );

      expect(code.redirectUri).toBe("https://example.com/callback");
    });

    it("should include PKCE challenge when provided", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const code = await grant.generateAuthorizationCode(
        {
          client: testClient,
          user: testUser,
          challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
          challengeMethod: "S256",
        },
        servicesOf(grant),
      );

      expect(code.challenge).toBe(
        "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      );
      expect(code.challengeMethod).toBe("S256");
    });

    it("should save the authorization code", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret");

      const code = await grant.generateAuthorizationCode(
        {
          client: testClient,
          user: testUser,
        },
        servicesOf(grant),
      );

      const saved = await authorizationCodeService.get(code.code.expose());
      expect(saved?.client.id).toBe(code.client.id);
    });
  });

  describe("authenticateClient", () => {
    it("refuses a request with no client credentials", async () => {
      const { grant } = await createTestGrant();
      const request = tokenRequest({});

      await rejection(
        () =>
          grant.authenticateClient(
            { request, body: new FormData() },
            servicesOf(grant),
          ),
        InvalidClientError,
        "client authentication required",
      );
    });

    it("refuses a malformed Basic header even when the body names a client", async () => {
      const { grant } = await createTestGrant();
      const request = tokenRequest(
        { client_id: "body-client" },
        { Authorization: "Basic invalid!!!" },
      );
      const body = await request.clone().formData();

      await rejection(
        () => grant.authenticateClient({ request, body }, servicesOf(grant)),
        InvalidClientError,
        "unsupported authorization header",
      );
    });

    it("should authenticate client with secret", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const request = new Request("http://localhost/token", {
        method: "POST",
        headers: basicAuthHeader("client-1", "secret"),
      });

      const { client } = await grant.authenticateClient(
        { request, body: new FormData() },
        servicesOf(grant),
      );
      expect(client.id).toBe("client-1");
    });

    it("should get client for PKCE without secret", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(publicClient);

      const request = tokenRequest({
        client_id: "public-client",
        code_verifier: "test-verifier",
      });

      const authenticated = await grant.authenticateClient(
        { request, body: await request.clone().formData() },
        servicesOf(grant),
      );
      expect(authenticated.client.id).toBe("public-client");
      expect(authenticated.method).toBe("none");
    });

    it("refuses a public client that attaches a secret to its PKCE exchange", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(publicClient);

      const request = tokenRequest({
        client_id: "public-client",
        client_secret: "never-issued",
        code_verifier: "test-verifier",
      });
      const body = await request.clone().formData();

      await rejection(
        () => grant.authenticateClient({ request, body }, servicesOf(grant)),
        InvalidClientError,
        "client authentication failed",
      );
    });

    it("should throw InvalidClientError for non-existent PKCE client", async () => {
      const { grant } = await createTestGrant();

      const request = tokenRequest({
        client_id: "unknown",
        code_verifier: "test-verifier",
      });
      const body = await request.clone().formData();

      await rejection(
        () => grant.authenticateClient({ request, body }, servicesOf(grant)),
        InvalidClientError,
        "client authentication failed",
      );
    });

    it("supports an explicit legacy PKCE-only client authentication opt-out", async () => {
      const { grant, clientService } = await createTestGrant({
        requireClientAuthentication: false,
      });
      await clientService.add(testClient, "secret");

      const request = tokenRequest({
        client_id: "client-1",
        code_verifier: "test-verifier",
      });

      const { client } = await grant.authenticateClient(
        { request, body: await request.clone().formData() },
        servicesOf(grant),
      );
      expect(client.id).toBe("client-1");
    });

    it("authenticates normally on an empty code_verifier under the PKCE-only opt-out", async () => {
      const { grant, clientService } = await createTestGrant({
        requireClientAuthentication: false,
      });
      await clientService.add(testClient, "secret");

      const request = tokenRequest({
        client_id: "client-1",
        code_verifier: "",
      });
      const body = await request.clone().formData();

      await rejection(
        () => grant.authenticateClient({ request, body }, servicesOf(grant)),
        InvalidClientError,
        "client authentication failed",
      );
    });

    it("requires confidential client authentication by default alongside PKCE", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const request = tokenRequest({
        client_id: "client-1",
        code_verifier: "test-verifier",
      });
      const body = await request.clone().formData();

      await rejection(
        () => grant.authenticateClient({ request, body }, servicesOf(grant)),
        InvalidClientError,
        "client authentication failed",
      );
    });

    it("authenticates a confidential client that sends its secret with a code_verifier when client authentication is required", async () => {
      const { grant, clientService } = await createTestGrant({
        requireClientAuthentication: true,
      });
      await clientService.add(testClient, "secret");

      const request = tokenRequest(
        { code_verifier: "test-verifier" },
        basicAuthHeader("client-1", "secret"),
      );

      const { client } = await grant.authenticateClient(
        { request, body: await request.clone().formData() },
        servicesOf(grant),
      );
      expect(client.id).toBe("client-1");
    });

    it("accepts a public client that sends a code_verifier when client authentication is required", async () => {
      const { grant, clientService } = await createTestGrant({
        requireClientAuthentication: true,
      });
      await clientService.add(publicClient);

      const request = tokenRequest({
        client_id: "public-client",
        code_verifier: "test-verifier",
      });

      const { client } = await grant.authenticateClient(
        { request, body: await request.clone().formData() },
        servicesOf(grant),
      );
      expect(client.id).toBe("public-client");
    });
  });

  describe("token", () => {
    it("should throw InvalidRequestError when code missing", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const request = tokenRequest({ grant_type: "authorization_code" });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidRequestError,
        "code parameter required",
      );
    });

    it("should throw InvalidGrantError for non-existent code", async () => {
      const { grant, clientService } = await createTestGrant();
      await clientService.add(testClient, "secret");

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "non-existent",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "invalid code",
      );
    });

    it("should throw InvalidGrantError for expired code", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret");

      const expiredCode = {
        code: new Secret("expired-code"),
        expiresAt: new Date(Date.now() - 1000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(expiredCode);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "expired-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "invalid code",
      );
    });

    it("refuses a code at the instant it expires (spec/expiry.yaml)", async () => {
      using time = new FakeTime(Date.UTC(2030, 0, 1));
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret");
      await authorizationCodeService.save({
        code: new Secret("boundary-code"),
        expiresAt: new Date(time.now),
        client: testClient,
        user: testUser,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "authorization_code",
              code: "boundary-code",
            }),
            testClient,
          ),
        InvalidGrantError,
        "invalid code",
      );
    });

    it("should throw InvalidGrantError when code belongs to different client", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      const otherClient: TestClient = { id: "other-client" };
      await clientService.add(testClient, "secret");
      await clientService.add(otherClient);

      const code = {
        code: new Secret("test-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: otherClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "test-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "code was issued to another client",
      );
    });

    it("should exchange valid code for token", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("valid-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "valid-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect(typeof token.accessToken.expose()).toBe("string");
      expect(token.client.id).toBe(testClient.id);
      expect(token.user?.id).toBe(testUser.id);
    });

    it("binds the token to the request's DPoP key", async () => {
      const { grant, clientService, authorizationCodeService, tokenService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);
      await authorizationCodeService.save({
        code: new Secret("bound-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      });
      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "bound-code",
      });

      const token = await grant.token(
        { request, body: await request.clone().formData() },
        servicesOf(grant),
        { client: testClient, method: "client_secret_basic" },
        { confirmation: { jkt: "proof-key" } },
      );

      expect(token.confirmation).toEqual({ jkt: "proof-key" });
      expect(
        (await tokenService.getToken(token.accessToken.expose()))?.confirmation,
      ).toEqual({ jkt: "proof-key" });
    });

    it("should preserve scope from authorization code", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const scope = new Scope("read write");
      const code = {
        code: new Secret("scoped-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        scope,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "scoped-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect(token.scope?.toString()).toBe("read write");
    });

    it("should verify PKCE code_verifier", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(publicClient, undefined, testUser.id);

      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);

      const code = {
        code: new Secret("pkce-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "pkce-code",
        code_verifier: verifier,
      });

      const token = await exchangeToken(grant, request, publicClient);

      expect(typeof token.accessToken.expose()).toBe("string");
    });

    it("should reject code_verifier with invalid format per RFC 7636", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(publicClient, undefined, testUser.id);

      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);

      const code = {
        code: new Secret("pkce-format-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "pkce-format-code",
        code_verifier: "wrong-verifier",
      });

      await rejection(
        () => exchangeToken(grant, request, publicClient),
        InvalidRequestError,
        "code_verifier must be 43-128 characters",
      );
    });

    it("should reject code_verifier that does not match challenge", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(publicClient, undefined, testUser.id);

      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);

      const code = {
        code: new Secret("pkce-mismatch-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      };
      await authorizationCodeService.save(code);

      const wrongVerifier = "a".repeat(43);
      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "pkce-mismatch-code",
        code_verifier: wrongVerifier,
      });

      await rejection(
        () => exchangeToken(grant, request, publicClient),
        InvalidGrantError,
        "code_verifier verification failed",
      );
    });

    it("should reject when challenge exists but no verifier provided", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);

      const code = {
        code: new Secret("pkce-missing-verifier-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "pkce-missing-verifier-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidRequestError,
        "code_verifier required",
      );
    });

    it("requires PKCE by default (OAuth 2.1)", async () => {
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
      await clientService.add(testClient, "secret", testUser.id);
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({}),
        {
          clientService,
          tokenService,
          authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );
      await authorizationCodeService.save({
        code: new Secret("no-pkce-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "authorization_code",
              code: "no-pkce-code",
            }),
            testClient,
          ),
        InvalidRequestError,
        "PKCE is required for this grant",
      );
    });

    it("refuses a verifier-less exchange of a code issued without a challenge when PKCE is required", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant({ requirePKCE: true });
      await clientService.add(testClient, "secret", testUser.id);
      await authorizationCodeService.save({
        code: new Secret("challenge-less-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "authorization_code",
              code: "challenge-less-code",
            }),
            testClient,
          ),
        InvalidRequestError,
        "PKCE is required for this grant",
      );
    });

    it("refuses a verifier-less exchange of a code that carries a challenge when PKCE is required", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant({ requirePKCE: true });
      await clientService.add(testClient, "secret", testUser.id);
      const challenge = await generateCodeChallenge(generateCodeVerifier());
      await authorizationCodeService.save({
        code: new Secret("required-pkce-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      });

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "authorization_code",
              code: "required-pkce-code",
            }),
            testClient,
          ),
        InvalidRequestError,
        "code_verifier required",
      );
    });

    it("issues a token when PKCE is required and the verifier matches", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant({ requirePKCE: true });
      await clientService.add(testClient, "secret", testUser.id);
      const verifier = generateCodeVerifier();
      const challenge = await generateCodeChallenge(verifier);
      await authorizationCodeService.save({
        code: new Secret("required-pkce-ok-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge,
        challengeMethod: "S256",
      });

      const token = await exchangeToken(
        grant,
        tokenRequest({
          grant_type: "authorization_code",
          code: "required-pkce-ok-code",
          code_verifier: verifier,
        }),
        testClient,
      );

      expect(token.client.id).toBe(testClient.id);
    });

    it("should require redirect_uri when authorization code has one", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("redirect-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        redirectUri: "https://example.com/callback",
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "redirect-code",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "redirect_uri parameter required",
      );
    });

    it("should verify redirect_uri matches", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("redirect-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        redirectUri: "https://example.com/callback",
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "redirect-code",
        redirect_uri: "https://different.com/callback",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "incorrect redirect_uri",
      );
    });

    it("should reject redirect_uri when code has none", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("no-redirect-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "no-redirect-code",
        redirect_uri: "https://example.com/callback",
      });

      await rejection(
        () => exchangeToken(grant, request, testClient),
        InvalidGrantError,
        "did not expect redirect_uri parameter",
      );
    });

    it("should accept matching redirect_uri", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("redirect-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        redirectUri: "https://example.com/callback",
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "redirect-code",
        redirect_uri: "https://example.com/callback",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect(typeof token.accessToken.expose()).toBe("string");
    });

    it("should revoke authorization code after use", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("single-use-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "single-use-code",
      });

      await exchangeToken(grant, request, testClient);

      const revokedCode = await authorizationCodeService.get("single-use-code");
      expect(revokedCode).toBe(undefined);
    });

    it("should save the new token", async () => {
      const { grant, clientService, authorizationCodeService, tokenService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("save-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "save-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      const savedToken = await tokenService.getToken(
        token.accessToken.expose(),
      );
      expect(savedToken?.accessToken).toStrictEqual(token.accessToken);
    });

    it("should include refresh token by default", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("refresh-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "refresh-code",
      });

      const token = (await exchangeToken(
        grant,
        request,
        testClient,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      expect("refreshToken" in token).toBe(true);
      expect(typeof token.refreshToken.expose()).toBe("string");
    });

    it("should not include refresh token when allowRefreshToken is false", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant({ allowRefreshToken: false });
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("no-refresh-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "no-refresh-code",
      });

      const token = await exchangeToken(grant, request, testClient);

      expect("refreshToken" in token).toBe(false);
    });

    it("should throw InvalidGrantError and revoke tokens when code is replayed (RFC 6819)", async () => {
      const { grant, clientService, authorizationCodeService, tokenService } =
        await createTestGrant();
      await clientService.add(testClient, "secret", testUser.id);

      const code = {
        code: new Secret("reused-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      };
      await authorizationCodeService.save(code);

      const body1 = new URLSearchParams({
        grant_type: "authorization_code",
        code: "reused-code",
      });
      const request1 = tokenRequest(body1);
      const token = await exchangeToken(grant, request1, testClient);

      expect(token.code?.expose()).toBe("reused-code");
      const savedToken = await tokenService.getToken(
        token.accessToken.expose(),
      );
      expect(savedToken !== undefined).toBe(true);

      const body2 = new URLSearchParams({
        grant_type: "authorization_code",
        code: "reused-code",
      });
      const request2 = tokenRequest(
        body2,
        basicAuthHeader(testClient.id, "secret"),
      );

      await rejection(
        () => exchangeToken(grant, request2, testClient),
        InvalidGrantError,
        "code already used",
      );

      const revokedToken = await tokenService.getToken(
        token.accessToken.expose(),
      );
      expect(revokedToken).toBe(undefined);
    });

    it("issues no token for a code whose challenge_method is inherited from Object.prototype", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant();
      await clientService.add(publicClient, undefined, testUser.id);

      await authorizationCodeService.save({
        code: new Secret("prototype-method-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicClient,
        user: testUser,
        challenge: "[object Undefined]",
        challengeMethod: "toString",
      });

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "prototype-method-code",
        code_verifier: generateCodeVerifier(),
      });

      await rejection(
        () => exchangeToken(grant, request, publicClient),
        ServerError,
        "code_challenge_method not implemented",
      );
    });

    it("exchanges a code verified by a consumer-supplied challenge method", async () => {
      const { grant, clientService, authorizationCodeService } =
        await createTestGrant({
          challengeMethods: {
            custom: (verifier: string) => Promise.resolve(`custom:${verifier}`),
          },
        });
      await clientService.add(publicClient, undefined, testUser.id);

      const verifier = generateCodeVerifier();
      await authorizationCodeService.save({
        code: new Secret("custom-method-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicClient,
        user: testUser,
        challenge: `custom:${verifier}`,
        challengeMethod: "custom",
      });

      const request = tokenRequest({
        grant_type: "authorization_code",
        code: "custom-method-code",
        code_verifier: verifier,
      });

      const token = await exchangeToken(grant, request, publicClient);

      expect(typeof token.accessToken.expose()).toBe("string");
    });

    it("issues a token to only one of two concurrent exchanges of the same code", async () => {
      const userService = new MemoryUserService();
      const clientService = new MemoryClientService({ userService });
      const authorizationCodeService = new RacingAuthorizationCodeService({
        clientService,
        userService,
      });
      const tokenService = new MemoryTokenStore({
        clientService,
        userService,
        authorizationCodeService,
      });
      await userService.add(testUser, "password");
      await clientService.add(testClient, "secret", testUser.id);

      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          requirePKCE: false,
        }),
        {
          clientService,
          tokenService,
          authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        },
      );

      await authorizationCodeService.save({
        code: new Secret("raced-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
      });

      const exchange = () =>
        exchangeToken(
          grant,
          tokenRequest({
            grant_type: "authorization_code",
            code: "raced-code",
          }),
          testClient,
        );
      const results = await Promise.allSettled([exchange(), exchange()]);

      const issued = results.filter((result) => result.status === "fulfilled");
      const refused = results.filter((result) => result.status === "rejected");
      expect(issued.length).toBe(1);
      expect(refused.length).toBe(1);
      assert.instanceOf(
        (refused[0] as PromiseRejectedResult).reason,
        InvalidGrantError,
      );
    });
  });

  describe("code replay", () => {
    const OTHER_CLIENT_SECRET = "other-secret";
    const otherClient: TestClient = { id: "other-client", confidential: true };
    const publicApp: TestClient = { id: "public-app" };
    const otherPublicApp: TestClient = { id: "other-public-app" };
    const secrets: Record<string, string> = {
      [testClient.id]: "secret",
      [otherClient.id]: OTHER_CLIENT_SECRET,
    };

    async function createReplayGrant(
      options: {
        onCodeReuse?: (event: CodeReuseEvent<TestClient>) => void;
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
      await userService.add(testUser, "password");
      await clientService.add(testClient, "secret", testUser.id);
      await clientService.add(otherClient, OTHER_CLIENT_SECRET);
      await clientService.add(publicApp, undefined, testUser.id);
      await clientService.add(otherPublicApp, undefined, testUser.id);
      const reuseEvents: CodeReuseEvent<TestClient>[] = [];
      const services = {
        clientService,
        tokenService,
        tokenPolicy,
        tokenGenerator,
        authorizationCodeService,
      };
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          requirePKCE: false,
          onCodeReuse:
            options.onCodeReuse ??
            ((event) => {
              reuseEvents.push(event);
            }),
        }),
        services,
      );
      await authorizationCodeService.save({
        code: new Secret("replayed-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        redirectUri: "https://app.example/callback",
      });
      return {
        grant,
        services,
        tokenService,
        authorizationCodeService,
        reuseEvents,
      };
    }

    function exchange(
      grant: AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>,
      client: TestClient,
      fields: Record<string, string> = {},
    ): Promise<RefreshToken<{ client: TestClient; user: TestUser }>> {
      const secret = secrets[client.id];
      return exchangeToken(
        grant,
        tokenRequest(
          {
            grant_type: "authorization_code",
            code: "replayed-code",
            redirect_uri: "https://app.example/callback",
            ...fields,
          },
          secret ? basicAuthHeader(client.id, secret) : {},
        ),
        client,
      ) as Promise<RefreshToken<{ client: TestClient; user: TestUser }>>;
    }

    function passThrough<T extends object>(
      target: T,
      overrides: Record<string, unknown>,
    ): T {
      return new Proxy(target, {
        get(object, prop) {
          if (typeof prop === "string" && prop in overrides) {
            return overrides[prop];
          }
          const value = Reflect.get(object, prop, object);
          return typeof value === "function" ? value.bind(object) : value;
        },
      });
    }

    async function isLive(
      tokenService: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
      token: RefreshToken<{ client: TestClient; user: TestUser }>,
    ): Promise<boolean> {
      return (
        (await tokenService.getToken(token.accessToken.expose())) !==
          undefined ||
        (await tokenService.getRefreshToken(token.refreshToken.expose())) !==
          undefined
      );
    }

    it("revokes nothing when a client other than the code's own replays it", async () => {
      const { grant, tokenService, reuseEvents } = await createReplayGrant();
      const issued = await exchange(grant, testClient);

      await rejection(() => exchange(grant, otherClient), InvalidGrantError);

      expect(
        await isLive(tokenService, issued),
        "a client that could never have redeemed the code must not be able " +
          "to end the session it started",
      ).toBe(true);
      expect(reuseEvents).toStrictEqual([]);
    });

    it("revokes the code's tokens and reports the replay once when its own client replays it", async () => {
      const { grant, tokenService, reuseEvents } = await createReplayGrant();
      const issued = await exchange(grant, testClient);

      await rejection(
        () => exchange(grant, testClient),
        InvalidGrantError,
        "code already used",
      );

      expect(await isLive(tokenService, issued)).toBe(false);
      expect(reuseEvents).toStrictEqual([
        { codeHash: await sha256Hash("replayed-code"), client: testClient },
      ]);
    });

    it(`ends the refresh tokens rotated from the code's token when its own client replays it`, async () => {
      const { grant, services, tokenService } = await createReplayGrant();
      const refreshGrant = withServices(
        new RefreshTokenGrant<{ client: TestClient; user: TestUser }>(),
        services,
      );
      const issued = await exchange(grant, testClient);
      const rotated = (await exchangeToken(
        refreshGrant,
        tokenRequest({
          grant_type: "refresh_token",
          refresh_token: issued.refreshToken.expose(),
        }),
        testClient,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;
      expect(await isLive(tokenService, rotated)).toBe(true);

      await rejection(
        () => exchange(grant, testClient),
        InvalidGrantError,
        "code already used",
      );

      expect(
        await isLive(tokenService, rotated),
        "a replayed code ends the session it started, including the " +
          "refresh tokens rotated from it",
      ).toBe(false);
    });

    it("still revokes on the code's own client's replay after another client's replay revoked nothing", async () => {
      const { grant, tokenService, reuseEvents } = await createReplayGrant();
      const issued = await exchange(grant, testClient);

      await rejection(() => exchange(grant, otherClient), InvalidGrantError);
      await rejection(() => exchange(grant, testClient), InvalidGrantError);

      expect(await isLive(tokenService, issued)).toBe(false);
      expect(reuseEvents).toHaveLength(1);
    });

    it("keeps invalid_grant when onCodeReuse throws (fire-and-forget)", async () => {
      using logged = vi.spyOn(console, "error").mockImplementation(() => {});
      const { grant, tokenService } = await createReplayGrant({
        onCodeReuse: () => {
          throw new Error("audit sink down");
        },
      });
      const issued = await exchange(grant, testClient);

      const error = await rejection(
        () => exchange(grant, testClient),
        InvalidGrantError,
        "code already used",
      );

      expect(error.status).toBe(400);
      expect(await isLive(tokenService, issued)).toBe(false);
      expect(logged).toHaveBeenCalledOnce();
    });

    it("leaves no live token from a code replayed while its first exchange is between the claim and the save", async () => {
      const { services, tokenService, reuseEvents } = await createReplayGrant();
      const reached = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      let held = false;
      const holdOnce = async (): Promise<void> => {
        if (held) return;
        held = true;
        reached.resolve();
        await release.promise;
      };
      const exchangeCode = tokenService.exchangeCode.bind(tokenService);
      const heldGrant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          requirePKCE: false,
          onCodeReuse: (event) => {
            reuseEvents.push(event);
          },
        }),
        {
          clientService: services.clientService,
          authorizationCodeService: passThrough(
            services.authorizationCodeService,
            {
              revoke: async (code: string) => {
                const claimed =
                  await services.authorizationCodeService.revoke(code);
                if (claimed) await holdOnce();
                return claimed;
              },
            },
          ),
          tokenService: passThrough(tokenService, {
            exchangeCode: async (...args: Parameters<typeof exchangeCode>) => {
              const saved = await exchangeCode(...args);
              if (saved.kind === "exchanged") await holdOnce();
              return saved;
            },
          }),
          tokenPolicy,
          tokenGenerator,
        },
      );

      const first = exchange(heldGrant, testClient);
      const outcome = await Promise.race([
        reached.promise.then(() => "held" as const),
        first.then(
          () => "settled" as const,
          () => "settled" as const,
        ),
      ]);
      assert(outcome === "held", "the first exchange never claimed the code");
      await rejection(() => exchange(heldGrant, testClient), InvalidGrantError);
      release.resolve();
      const issued = await first;

      expect(
        await isLive(tokenService, issued),
        "a replay that lands between the first exchange's claim and its " +
          "save must still leave no live token issued from the code",
      ).toBe(false);
      expect(reuseEvents).toHaveLength(1);
    });

    async function grantHoldingNextGet() {
      const replayGrant = await createReplayGrant();
      const { services, tokenService, reuseEvents } = replayGrant;
      const codes = services.authorizationCodeService;
      let heldGet:
        | {
            reached: PromiseWithResolvers<void>;
            release: PromiseWithResolvers<void>;
          }
        | undefined;
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          requirePKCE: false,
          onCodeReuse: (event) => {
            reuseEvents.push(event);
          },
        }),
        {
          clientService: services.clientService,
          tokenService,
          authorizationCodeService: passThrough(codes, {
            get: async (code: string) => {
              const found = await codes.get(code);
              const hold = heldGet;
              heldGet = undefined;
              if (hold) {
                hold.reached.resolve();
                await hold.release.promise;
              }
              return found;
            },
          }),
          tokenPolicy,
          tokenGenerator,
        },
      );
      const holdNextGet = () => {
        const hold = {
          reached: Promise.withResolvers<void>(),
          release: Promise.withResolvers<void>(),
        };
        heldGet = hold;
        return hold;
      };
      return { ...replayGrant, grant, holdNextGet };
    }

    it("revokes the winner's tokens when a concurrent presentation that fails its checks loses the claim", async () => {
      const { grant, tokenService, reuseEvents, holdNextGet } =
        await grantHoldingNextGet();
      const hold = holdNextGet();

      const replay = exchange(grant, testClient, {
        redirect_uri: "https://app.example/elsewhere",
      });
      await hold.reached.promise;
      const issued = await exchange(grant, testClient);
      hold.release.resolve();

      await rejection(replay, InvalidGrantError, "incorrect redirect_uri");
      expect(
        await isLive(tokenService, issued),
        "a presentation that read the code before the winner claimed it is " +
          "still a second use, whichever check it then fails",
      ).toBe(false);
      expect(reuseEvents).toHaveLength(1);
    });

    it("revokes nothing when another client's concurrent presentation fails its checks and loses the claim", async () => {
      const { grant, tokenService, reuseEvents, holdNextGet } =
        await grantHoldingNextGet();
      const hold = holdNextGet();

      const foreign = exchange(grant, otherClient);
      await hold.reached.promise;
      const issued = await exchange(grant, testClient);
      hold.release.resolve();

      await rejection(
        foreign,
        InvalidGrantError,
        "code was issued to another client",
      );
      expect(
        await isLive(tokenService, issued),
        "the replay check after a failed presentation must ask about the " +
          "client that presented the code, not the code's own client",
      ).toBe(true);
      expect(reuseEvents).toStrictEqual([]);
    });

    it("surfaces the failed check, not the store error, when consuming the code after it throws", async () => {
      using logged = vi.spyOn(console, "error").mockImplementation(() => {});
      const { grant, authorizationCodeService } = await createReplayGrant();
      using _storeDown = vi
        .spyOn(authorizationCodeService, "revoke")
        .mockRejectedValue(new Error("code store down"));

      await rejection(
        () =>
          exchange(grant, testClient, {
            redirect_uri: "https://app.example/elsewhere",
          }),
        InvalidGrantError,
        "incorrect redirect_uri",
      );
      expect(logged).toHaveBeenCalledOnce();
    });

    it("consumes the code when the token store refuses the exchange with an OAuth2 error", async () => {
      const { grant, tokenService, authorizationCodeService } =
        await createReplayGrant();
      using _refused = vi
        .spyOn(tokenService, "exchangeCode")
        .mockRejectedValue(new InvalidGrantError("refused by policy"));

      await rejection(
        () => exchange(grant, testClient),
        InvalidGrantError,
        "refused by policy",
      );

      expect(await authorizationCodeService.get("replayed-code")).toBe(
        undefined,
      );
    });

    it("consumes the presented code and answers the store's error when the exchange is refused", async () => {
      const { grant, tokenService, authorizationCodeService } =
        await createReplayGrant();
      using _refused = vi
        .spyOn(tokenService, "exchangeCode")
        .mockResolvedValue({
          kind: "refused",
          error: new InvalidTargetError("resource not allowed"),
        });

      await rejection(
        () => exchange(grant, testClient),
        InvalidTargetError,
        "resource not allowed",
      );

      expect(await authorizationCodeService.get("replayed-code")).toBe(
        undefined,
      );
    });

    it("leaves the code claimable when the token store throws a ServerError", async () => {
      const { grant, tokenService, authorizationCodeService } =
        await createReplayGrant();
      using _storeDown = vi
        .spyOn(tokenService, "exchangeCode")
        .mockRejectedValueOnce(new ServerError("database unavailable"));

      await rejection(
        () => exchange(grant, testClient),
        ServerError,
        "database unavailable",
      );

      expect(
        await authorizationCodeService.get("replayed-code"),
        "a store failure must not spend the user's code",
      ).not.toBe(undefined);
    });

    it("leaves the code claimable when the token store fails for another reason", async () => {
      const { grant, tokenService, authorizationCodeService } =
        await createReplayGrant();
      using _storeDown = vi
        .spyOn(tokenService, "exchangeCode")
        .mockRejectedValueOnce(new Error("token store down"));

      await rejection(
        () => exchange(grant, testClient),
        Error,
        "token store down",
      );

      expect(
        await authorizationCodeService.get("replayed-code"),
        "an infrastructure failure must not spend the user's code",
      ).not.toBe(undefined);
    });

    async function issuePublicCode(
      grant: AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>,
      authorizationCodeService: MemoryAuthorizationCodeService<{
        client: TestClient;
        user: TestUser;
      }>,
      verifier?: string,
    ): Promise<RefreshToken<{ client: TestClient; user: TestUser }>> {
      await authorizationCodeService.save({
        code: new Secret("public-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: publicApp,
        user: testUser,
        ...(verifier
          ? {
              challenge: await generateCodeChallenge(verifier),
              challengeMethod: "S256",
            }
          : {}),
      });
      return (await exchangeToken(
        grant,
        tokenRequest({
          grant_type: "authorization_code",
          code: "public-code",
          ...(verifier ? { code_verifier: verifier } : {}),
        }),
        publicApp,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;
    }

    function replayPublicCode(
      grant: AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>,
      fields: Record<string, string> = {},
    ): Promise<unknown> {
      return exchangeToken(
        grant,
        tokenRequest({
          grant_type: "authorization_code",
          code: "public-code",
          client_id: publicApp.id,
          ...fields,
        }),
        publicApp,
      );
    }

    it(`revokes nothing when a public client's replay presents no code_verifier`, async () => {
      const { grant, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const issued = await issuePublicCode(
        grant,
        authorizationCodeService,
        generateCodeVerifier(),
      );

      await rejection(
        () => replayPublicCode(grant),
        InvalidGrantError,
        "invalid code",
      );

      expect(
        await isLive(tokenService, issued),
        "a public client is named by client_id alone, so a leaked spent " +
          "code without its verifier must not end the session it started",
      ).toBe(true);
      expect(reuseEvents).toStrictEqual([]);
    });

    for (const [credentials, headers, fields] of [
      ["an empty Basic secret", basicAuthHeader(publicApp.id, ""), {}],
      [
        "an empty client_secret",
        {},
        { client_id: publicApp.id, client_secret: "" },
      ],
    ] as const) {
      it(`revokes nothing when a public client's replay presents ${credentials} and no code_verifier`, async () => {
        const { grant, authorizationCodeService, tokenService, reuseEvents } =
          await createReplayGrant();
        const issued = await issuePublicCode(
          grant,
          authorizationCodeService,
          generateCodeVerifier(),
        );
        const request = tokenRequest(
          {
            grant_type: "authorization_code",
            code: "public-code",
            ...fields,
          },
          headers,
        );
        const body = await request.clone().formData();
        const { client } = await grant.authenticateClient(
          { request, body: body },
          servicesOf(grant),
        );

        await rejection(
          () =>
            grant.token({ request: request, body: body }, servicesOf(grant), {
              client: client,
              method: presentedMethod(request, body),
            }),
          InvalidGrantError,
        );

        expect(
          await isLive(tokenService, issued),
          "an empty secret carries no credential, so it must not stand in " +
            "for the verifier",
        ).toBe(true);
        expect(reuseEvents).toStrictEqual([]);
      });
    }

    it(`revokes nothing when another public client presents the code with the verifier that redeemed it`, async () => {
      const { grant, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const verifier = generateCodeVerifier();
      const issued = await issuePublicCode(
        grant,
        authorizationCodeService,
        verifier,
      );

      await rejection(
        () =>
          exchangeToken(
            grant,
            tokenRequest({
              grant_type: "authorization_code",
              code: "public-code",
              client_id: otherPublicApp.id,
              code_verifier: verifier,
            }),
            otherPublicApp,
          ),
        InvalidGrantError,
      );

      expect(
        await isLive(tokenService, issued),
        "a matching verifier does not lift the client check",
      ).toBe(true);
      expect(reuseEvents).toStrictEqual([]);
    });

    it(`revokes nothing when a public client's replay presents another code_verifier`, async () => {
      const { grant, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const issued = await issuePublicCode(
        grant,
        authorizationCodeService,
        generateCodeVerifier(),
      );

      await rejection(
        () =>
          replayPublicCode(grant, { code_verifier: generateCodeVerifier() }),
        InvalidGrantError,
        "invalid code",
      );

      expect(
        await isLive(tokenService, issued),
        "only the verifier that redeemed the code proves the replay comes " +
          "from the party that started the authorization",
      ).toBe(true);
      expect(reuseEvents).toStrictEqual([]);
    });

    it(`revokes and reports when a public client's replay presents the code_verifier that redeemed the code`, async () => {
      const { grant, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const verifier = generateCodeVerifier();
      const issued = await issuePublicCode(
        grant,
        authorizationCodeService,
        verifier,
      );
      await rejection(
        () =>
          replayPublicCode(grant, { code_verifier: generateCodeVerifier() }),
        InvalidGrantError,
      );

      await rejection(
        () => replayPublicCode(grant, { code_verifier: verifier }),
        InvalidGrantError,
        "code already used",
      );

      expect(await isLive(tokenService, issued)).toBe(false);
      expect(reuseEvents).toStrictEqual([
        { codeHash: await sha256Hash("public-code"), client: publicApp },
      ]);
    });

    it(`revokes nothing when a public client replays a code issued without PKCE`, async () => {
      const { grant, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const issued = await issuePublicCode(grant, authorizationCodeService);

      await rejection(() => replayPublicCode(grant), InvalidGrantError);
      await rejection(
        () =>
          replayPublicCode(grant, { code_verifier: generateCodeVerifier() }),
        InvalidGrantError,
      );

      expect(
        await isLive(tokenService, issued),
        "a code issued without PKCE binds no verifier, and a public " +
          "client proves nothing else, so no replay of it can revoke",
      ).toBe(true);
      expect(reuseEvents).toStrictEqual([]);
    });

    it("gates a confidential client looked up by id on its code_verifier when client authentication is not required", async () => {
      const { services, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const grant = withServices(
        new AuthorizationCodeGrant<{ client: TestClient; user: TestUser }>({
          requireClientAuthentication: false,
          onCodeReuse: (event) => {
            reuseEvents.push(event);
          },
        }),
        services,
      );
      const verifier = generateCodeVerifier();
      await authorizationCodeService.save({
        code: new Secret("lookup-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge: await generateCodeChallenge(verifier),
        challengeMethod: "S256",
      });
      const replay = async (codeVerifier: string) => {
        const request = tokenRequest({
          grant_type: "authorization_code",
          code: "lookup-code",
          client_id: testClient.id,
          client_secret: "not-checked",
          code_verifier: codeVerifier,
        });
        const tokenRequestParts = {
          request,
          body: await request.clone().formData(),
        };
        const client = await grant.authenticateClient(
          tokenRequestParts,
          services,
        );
        expect(client.method).toBe("none");
        return await grant.token(tokenRequestParts, services, client);
      };
      const issued = (await replay(verifier)) as RefreshToken<{
        client: TestClient;
        user: TestUser;
      }>;

      await rejection(() => replay(generateCodeVerifier()), InvalidGrantError);
      expect(
        await isLive(tokenService, issued),
        "a secret the grant never checked authenticates nothing",
      ).toBe(true);

      await rejection(() => replay(verifier), InvalidGrantError);
      expect(await isLive(tokenService, issued)).toBe(false);
      expect(reuseEvents).toHaveLength(1);
    });

    it("revokes on an authenticated confidential client's replay without a code_verifier of a code redeemed with PKCE", async () => {
      const { grant, authorizationCodeService, tokenService, reuseEvents } =
        await createReplayGrant();
      const verifier = generateCodeVerifier();
      await authorizationCodeService.save({
        code: new Secret("confidential-pkce-code"),
        expiresAt: new Date(Date.now() + 300000),
        client: testClient,
        user: testUser,
        challenge: await generateCodeChallenge(verifier),
        challengeMethod: "S256",
      });
      const request = (fields: Record<string, string>) =>
        tokenRequest(
          {
            grant_type: "authorization_code",
            code: "confidential-pkce-code",
            ...fields,
          },
          basicAuthHeader(testClient.id, "secret"),
        );
      const issued = (await exchangeToken(
        grant,
        request({ code_verifier: verifier }),
        testClient,
      )) as RefreshToken<{ client: TestClient; user: TestUser }>;

      await rejection(
        () => exchangeToken(grant, request({}), testClient),
        InvalidGrantError,
        "code already used",
      );

      expect(
        await isLive(tokenService, issued),
        "a client that authenticated with its secret proves it could have " +
          "redeemed the code, so the client check suffices",
      ).toBe(false);
      expect(reuseEvents).toHaveLength(1);
    });

    it("revokes the winner's tokens when a concurrent exchange of the same code loses the claim", async () => {
      const { grant, tokenService, reuseEvents } = await createReplayGrant();

      const results = await Promise.allSettled([
        exchange(grant, testClient),
        exchange(grant, testClient),
      ]);

      const issued = results.filter((result) => result.status === "fulfilled");
      const refused = results.filter((result) => result.status === "rejected");
      expect(issued.length).toBe(1);
      expect(refused.length).toBe(1);
      assert.instanceOf(
        (refused[0] as PromiseRejectedResult).reason,
        InvalidGrantError,
      );
      expect(
        await isLive(
          tokenService,
          (
            issued[0] as PromiseFulfilledResult<
              RefreshToken<{ client: TestClient; user: TestUser }>
            >
          ).value,
        ),
        "a code presented twice is a replay however close together the " +
          "two presentations land",
      ).toBe(false);
      expect(reuseEvents).toHaveLength(1);
    });

    it("consumes the code when an exchange fails its checks, so a later correct exchange is refused", async () => {
      const { grant, authorizationCodeService, reuseEvents } =
        await createReplayGrant();

      await rejection(
        () =>
          exchange(grant, testClient, {
            redirect_uri: "https://app.example/elsewhere",
          }),
        InvalidGrantError,
        "incorrect redirect_uri",
      );

      expect(await authorizationCodeService.get("replayed-code")).toBe(
        undefined,
      );
      await rejection(
        () => exchange(grant, testClient),
        InvalidGrantError,
        "invalid code",
      );
      expect(reuseEvents).toStrictEqual([]);
    });

    it("consumes the code when issuing its token fails", async () => {
      const { grant, authorizationCodeService } = await createReplayGrant();
      using _signerDown = vi
        .spyOn(tokenGenerator, "generateAccessToken")
        .mockRejectedValue(new Error("signer down"));

      await rejection(() => exchange(grant, testClient), Error, "signer down");

      expect(await authorizationCodeService.get("replayed-code")).toBe(
        undefined,
      );
    });
  });
});
