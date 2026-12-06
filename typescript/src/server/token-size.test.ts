import { Secret } from "../models/secret.ts";
import { describe, expect, it, vi } from "vitest";
import { Scope } from "../models/scope.ts";
import {
  basicAuthHeader,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  withServices,
  servicesOf,
} from "../testing/_test_fixtures.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import {
  DEFAULT_MAX_ACCESS_TOKEN_BYTES,
  DEFAULT_MAX_ID_TOKEN_BYTES,
  generateSigningKey,
  jwtTokenGenerator,
  type SigningKey,
  StaticSigningKeyProvider,
} from "./signing-keys.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "./services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = {
  id: "client-1",
  confidential: true,
  grants: ["authorization_code", "refresh_token"],
  redirectUris: ["https://example.com/callback"],
};

async function createServer(options: {
  key: SigningKey;
  claims?: Record<string, unknown>;
  maxIdTokenBytes?: number;
  throwOnError?: boolean;
}) {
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
  const refreshTokenGrant = withServices(
    new RefreshTokenGrant<{ client: TestClient; user: TestUser }>(),
    {
      clientService,
      tokenService,
      tokenPolicy,
      tokenGenerator,
    },
  );
  let claims = options.claims ?? {};
  const server = new AuthorizationServer<{
    client: TestClient;
    user: TestUser;
  }>({
    resolve: () => ({
      services: {
        clientService,
        tokenService,
        authorizationCodeService,
        tokenPolicy,
        tokenGenerator,
      },
      issuer: "https://auth.example.com",
    }),
    grants: { authorizationCode: grant, refreshToken: refreshTokenGrant },
    signingKeys: new StaticSigningKeyProvider([options.key]),
    userClaims: () => claims,
    throwOnError: options.throwOnError ?? false,
    ...(options.maxIdTokenBytes === undefined
      ? {}
      : { maxIdTokenBytes: options.maxIdTokenBytes }),
  });
  const exchange = async (): Promise<Response> => {
    const code = await grant.generateAuthorizationCode(
      {
        client: testClient,
        user: testUser,
        scope: new Scope("openid"),
        redirectUri: "https://example.com/callback",
      },
      servicesOf(grant),
    );
    return await server.handleTokenRequest(
      tokenRequest(
        {
          grant_type: "authorization_code",
          code: code.code.expose(),
          redirect_uri: "https://example.com/callback",
        },
        basicAuthHeader(testClient.id, "secret"),
      ),
    );
  };
  const refresh = async (refreshToken: string): Promise<Response> =>
    await server.handleTokenRequest(
      tokenRequest(
        { grant_type: "refresh_token", refresh_token: refreshToken },
        basicAuthHeader(testClient.id, "secret"),
      ),
    );
  const setClaims = (next: Record<string, unknown>): void => {
    claims = next;
  };
  return { exchange, refresh, setClaims };
}

describe("ID token size budget", () => {
  it("defaults to 3,900 bytes for ID tokens and 7,900 for access tokens", () => {
    expect(DEFAULT_MAX_ID_TOKEN_BYTES).toBe(3900);
    expect(DEFAULT_MAX_ACCESS_TOKEN_BYTES).toBe(7900);
  });

  it("issues an ID token exactly at the budget and refuses one byte over it", async () => {
    const key = await generateSigningKey();
    const unbounded = await createServer({
      key,
      maxIdTokenBytes: Number.POSITIVE_INFINITY,
    });
    const length = (await (await unbounded.exchange()).json()).id_token
      .length as number;

    const atBudget = await createServer({ key, maxIdTokenBytes: length });
    const issued = await atBudget.exchange();
    expect(issued.status).toBe(200);
    expect((await issued.json()).id_token.length).toBe(length);

    const overBudget = await createServer({ key, maxIdTokenBytes: length - 1 });
    const refused = await overBudget.exchange();
    expect(refused.status).toBe(500);
    expect(await refused.json()).toEqual({
      error: "server_error",
      error_description: "The server encountered an unexpected condition.",
    });

    const surfaced = await createServer({
      key,
      maxIdTokenBytes: length - 1,
      throwOnError: true,
    });
    await expect(surfaced.exchange()).rejects.toThrow(
      `the ES256 ID token for client client-1 is ${length} bytes, over the ${length - 1}-byte maxIdTokenBytes budget: release fewer claims, sign with a smaller algorithm, or raise maxIdTokenBytes for clients that keep ID tokens out of cookies`,
    );
  });

  it("issues a refreshed ID token exactly at the budget and leaves out one a byte over, logging it and still rotating the refresh token", async () => {
    const key = await generateSigningKey();
    const grownClaims = { profile: "x".repeat(200) };
    const unbounded = await createServer({
      key,
      claims: grownClaims,
      maxIdTokenBytes: Number.POSITIVE_INFINITY,
    });
    const length = (await (await unbounded.exchange()).json()).id_token
      .length as number;

    const atBudget = await createServer({ key, maxIdTokenBytes: length });
    const signedIn = await (await atBudget.exchange()).json();
    atBudget.setClaims(grownClaims);
    const issued = await (
      await atBudget.refresh(signedIn.refresh_token)
    ).json();
    expect(issued.id_token.length).toBe(length);

    const overBudget = await createServer({ key, maxIdTokenBytes: length - 1 });
    const before = await (await overBudget.exchange()).json();
    expect(before.id_token).toEqual(expect.any(String));
    overBudget.setClaims(grownClaims);
    using consoleError = vi
      .spyOn(console, "error")
      .mockImplementation(() => {});
    const refreshed = await overBudget.refresh(before.refresh_token);
    expect(refreshed.status).toBe(200);
    const body = await refreshed.json();
    expect(body.id_token).toBeUndefined();
    expect(body.access_token).toEqual(expect.any(String));
    expect(body.refresh_token).toEqual(expect.any(String));
    expect(body.refresh_token).not.toBe(before.refresh_token);
    expect(consoleError).toHaveBeenCalledExactlyOnceWith(
      `[@udibo/oauth2] left the ES256 ID token for client client-1 out of a refresh response: it is ${length} bytes, over the ${length - 1}-byte maxIdTokenBytes budget`,
    );

    overBudget.setClaims({});
    const again = await (await overBudget.refresh(body.refresh_token)).json();
    expect(again.id_token).toEqual(expect.any(String));
  });

  it("refuses an ES256 ID token whose claims push it past the default budget", async () => {
    const { exchange } = await createServer({
      key: await generateSigningKey(),
      claims: { profile_blob: "x".repeat(3000) },
      throwOnError: true,
    });

    await expect(exchange()).rejects.toThrow(
      /^the ES256 ID token for client client-1 is \d+ bytes, over the 3900-byte maxIdTokenBytes budget/,
    );
  });

  it.runIf(mlDsaSupported)(
    "issues an ML-DSA-44 ID token with typical claims under the default budget",
    async () => {
      const { exchange } = await createServer({
        key: await generateSigningKey({ alg: "ML-DSA-44" }),
        claims: { name: "Test User", email: "test@example.com" },
      });

      const response = await exchange();

      expect(response.status).toBe(200);
      expect((await response.json()).id_token.length).toBeLessThanOrEqual(3900);
    },
  );

  it.runIf(mlDsaSupported)(
    "refuses an ML-DSA-65 ID token under the default budget",
    async () => {
      const { exchange } = await createServer({
        key: await generateSigningKey({ alg: "ML-DSA-65" }),
        throwOnError: true,
      });

      await expect(exchange()).rejects.toThrow(
        /^the ML-DSA-65 ID token for client client-1 is \d+ bytes, over the 3900-byte/,
      );
    },
  );

  it("refuses a budget that is not a positive number", () => {
    for (const maxIdTokenBytes of [0, -1, Number.NaN]) {
      expect(
        () =>
          new AuthorizationServer({
            resolve: () => {
              throw new Error("unused");
            },
            grants: {},
            maxIdTokenBytes,
          }),
      ).toThrow(
        new TypeError("maxIdTokenBytes must be a positive number of bytes"),
      );
    }
  });
});

describe("JWT access token size budget", () => {
  async function issue(
    key: SigningKey,
    options: { maxTokenBytes?: number; claims?: Record<string, unknown> } = {},
  ): Promise<string> {
    const { generateAccessToken: generate } = jwtTokenGenerator({
      signingKeys: new StaticSigningKeyProvider([key]),
      issuer: "https://auth.example.com",
      audience: "https://api.example.com",
      userClaims: () => options.claims ?? {},
      ...(options.maxTokenBytes === undefined
        ? {}
        : { maxTokenBytes: options.maxTokenBytes }),
    });
    return Secret.from(
      await generate({
        client: { id: "client-1" },
        user: { id: "user-1" },
        scope: new Scope("read"),
      }),
    ).expose();
  }

  it("refuses an access token over its budget and issues one at it", async () => {
    const key = await generateSigningKey();
    const claims = { tenant: "acme" };
    const length = (await issue(key, { claims })).length;

    expect((await issue(key, { claims, maxTokenBytes: length })).length).toBe(
      length,
    );
    await expect(
      issue(key, { claims, maxTokenBytes: length - 1 }),
    ).rejects.toThrow(
      `the ES256 access token for client client-1 is ${length} bytes, over the ${length - 1}-byte maxTokenBytes budget: release fewer claims, sign with a smaller algorithm, or raise maxTokenBytes if every resource server accepts larger headers`,
    );
  });

  it.runIf(mlDsaSupported)(
    "issues an ML-DSA-87 access token with typical claims under the default budget",
    async () => {
      const token = await issue(await generateSigningKey({ alg: "ML-DSA-87" }));

      expect(token.length).toBeLessThanOrEqual(DEFAULT_MAX_ACCESS_TOKEN_BYTES);
    },
  );

  it("refuses a budget that is not a positive number", async () => {
    const signingKeys = new StaticSigningKeyProvider([
      await generateSigningKey(),
    ]);
    expect(() =>
      jwtTokenGenerator({
        signingKeys,
        issuer: "https://auth.example.com",
        maxTokenBytes: 0,
      }),
    ).toThrow(
      new TypeError("maxTokenBytes must be a positive number of bytes"),
    );
  });
});
