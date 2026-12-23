import { Secret } from "../models/secret.ts";
import { describe, expect, it } from "vitest";
import type { Token } from "../models/token.ts";
import {
  basicAuthHeader,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
} from "../testing/_test_fixtures.ts";
import {
  accessTokenHash,
  createProof,
  generateProofKey,
  type ProofKey,
} from "./_test_dpop.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import { type DpopOptions, MemoryDpopReplayStore } from "./dpop.ts";
import { PasswordGrant } from "./grants/password.ts";
import { ResourceServer } from "./resource-server.ts";
import {
  generateSigningKey,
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

const ORIGIN = "https://api.example.com";
const client: TestClient = { id: "app" };
const user: TestUser = { id: "user-1", username: "ada" };

async function setup(
  options: {
    dpop?: DpopOptions | null;
    origin?: string | null;
    acceptBoundTokensAsBearer?: boolean;
  } = {},
) {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const tokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
  });
  await userService.add(user, "password");
  await clientService.add(client, "secret");
  const server = new ResourceServer<{ client: TestClient; user: TestUser }>({
    resolve: () =>
      options.origin === null
        ? { services: { tokenService } }
        : { services: { tokenService }, origin: options.origin ?? ORIGIN },
    ...(options.dpop === null
      ? {}
      : {
          dpop: options.dpop ?? { replayStore: new MemoryDpopReplayStore() },
        }),
    ...(options.acceptBoundTokensAsBearer === undefined
      ? {}
      : { acceptBoundTokensAsBearer: options.acceptBoundTokensAsBearer }),
  });

  async function issue(key?: ProofKey): Promise<string> {
    const accessToken = crypto.randomUUID();
    const token: Token<{ client: TestClient; user: TestUser }> = {
      accessToken: new Secret(accessToken),
      accessTokenExpiresAt: new Date(Date.now() + 3_600_000),
      client,
      user,
      ...(key ? { confirmation: { jkt: key.jkt } } : {}),
    };
    await tokenService.save(token);
    return accessToken;
  }

  async function call(
    accessToken: string,
    scheme: "Bearer" | "DPoP",
    proof?: { key: ProofKey; claims?: Record<string, unknown> },
  ): Promise<Response> {
    const headers: Record<string, string> = {
      Authorization: `${scheme} ${accessToken}`,
    };
    if (proof) {
      headers.DPoP = await createProof(proof.key, {
        htm: "GET",
        htu: `${ORIGIN}/orders`,
        ath: await accessTokenHash(accessToken),
        ...proof.claims,
      });
    }
    try {
      const context = await server.authenticate(
        new Request("http://internal:8080/orders?page=2", { headers }),
      );
      return Response.json({ user: context.user?.id });
    } catch (error) {
      return server.handleAuthError(error);
    }
  }

  return { server, issue, call };
}

async function refusal(
  response: Response,
): Promise<{ status: number; error: unknown; challenge: string | null }> {
  const body = (await response.json()) as { error?: unknown };
  return {
    status: response.status,
    error: body.error,
    challenge: response.headers.get("WWW-Authenticate"),
  };
}

describe("DPoP at a resource server", () => {
  it("accepts a bound token with a proof from its key", async () => {
    const { issue, call } = await setup();
    const key = await generateProofKey();
    const accessToken = await issue(key);

    const response = await call(accessToken, "DPoP", { key });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ user: "user-1" });
  });

  it("refuses a bound token presented as a bearer token", async () => {
    const { issue, call } = await setup();
    const key = await generateProofKey();

    const { status, error, challenge } = await refusal(
      await call(await issue(key), "Bearer"),
    );

    expect(status).toBe(401);
    expect(error).toBe("invalid_token");
    expect(challenge).toMatch(/^Bearer realm="Service", error="invalid_token"/);
    expect(challenge).toContain(
      'DPoP realm="Service", algs="ES256", error="invalid_token"',
    );
  });

  it("refuses an unbound token presented under the DPoP scheme", async () => {
    const { issue, call } = await setup();
    const key = await generateProofKey();

    const { status, error } = await refusal(
      await call(await issue(), "DPoP", { key }),
    );

    expect(status).toBe(401);
    expect(error).toBe("invalid_token");
  });

  it("still accepts an unbound token as a bearer token", async () => {
    const { issue, call } = await setup();

    expect((await call(await issue(), "Bearer")).status).toBe(200);
  });

  it.each([
    ["no proof", undefined],
    ["a proof from another key", "other"],
    ["a proof without ath", { ath: undefined }],
    ["a proof for another token", { ath: "AAAA" }],
    [
      "a proof naming the request's own host",
      { htu: "http://internal:8080/orders" },
    ],
    ["a proof for another method", { htm: "POST" }],
  ] as const)("refuses %s", async (_label, variant) => {
    const { issue, call } = await setup();
    const key = await generateProofKey();
    const accessToken = await issue(key);
    const proof =
      variant === undefined
        ? undefined
        : variant === "other"
          ? { key: await generateProofKey() }
          : { key, claims: variant };

    const { status, error, challenge } = await refusal(
      await call(accessToken, "DPoP", proof),
    );

    expect(status).toBe(401);
    expect(error).toBe("invalid_dpop_proof");
    expect(challenge).toMatch(
      /^Bearer realm="Service", DPoP realm="Service", algs="ES256", error="invalid_dpop_proof"/,
    );
  });

  it("refuses a replayed proof", async () => {
    const { server, issue } = await setup();
    const key = await generateProofKey();
    const accessToken = await issue(key);
    const proof = await createProof(key, {
      htm: "GET",
      htu: `${ORIGIN}/orders`,
      ath: await accessTokenHash(accessToken),
    });
    const send = () =>
      server.authenticate(
        new Request(`${ORIGIN}/orders`, {
          headers: { Authorization: `DPoP ${accessToken}`, DPoP: proof },
        }),
      );

    await send();
    await expect(send()).rejects.toMatchObject({
      status: 401,
      extensions: { error: "invalid_dpop_proof" },
    });
  });

  it("asks for the server nonce with a 401", async () => {
    const { issue, call } = await setup({
      dpop: {
        replayStore: new MemoryDpopReplayStore(),
        nonce: {
          issue: () => "rs-nonce",
          check: (value) => value === "rs-nonce",
        },
      },
    });
    const key = await generateProofKey();
    const accessToken = await issue(key);

    const first = await call(accessToken, "DPoP", { key });
    expect(first.status).toBe(401);
    expect(first.headers.get("DPoP-Nonce")).toBe("rs-nonce");
    expect(first.headers.get("WWW-Authenticate")).toContain(
      'error="use_dpop_nonce"',
    );

    const retried = await call(accessToken, "DPoP", {
      key,
      claims: { nonce: "rs-nonce" },
    });
    expect(retried.status).toBe(200);
  });

  it("is a server error when no origin is configured", async () => {
    const { issue, call } = await setup({ origin: null });
    const key = await generateProofKey();

    const response = await call(await issue(key), "DPoP", { key });

    expect(response.status).toBe(500);
  });

  describe("without the dpop option", () => {
    it("does not read the DPoP scheme", async () => {
      const { issue, call } = await setup({ dpop: null });
      const key = await generateProofKey();

      const { status, error, challenge } = await refusal(
        await call(await issue(key), "DPoP", { key }),
      );

      expect(status).toBe(401);
      expect(error).toBe("access_denied");
      expect(challenge).toBe('Bearer realm="Service"');
    });

    it("refuses a bound token as a bearer token", async () => {
      const { issue, call } = await setup({ dpop: null });

      const { status, error, challenge } = await refusal(
        await call(await issue(await generateProofKey()), "Bearer"),
      );

      expect(status).toBe(401);
      expect(error).toBe("invalid_token");
      expect(challenge).toContain('error="invalid_token"');
    });

    it("still accepts an unbound bearer token", async () => {
      const { issue, call } = await setup({ dpop: null });

      expect((await call(await issue(), "Bearer")).status).toBe(200);
    });

    it("accepts a bound token as a bearer token when acceptBoundTokensAsBearer is set", async () => {
      const { issue, call } = await setup({
        dpop: null,
        acceptBoundTokensAsBearer: true,
      });

      const response = await call(
        await issue(await generateProofKey()),
        "Bearer",
      );

      expect(response.status).toBe(200);
    });
  });

  describe("with the dpop option and acceptBoundTokensAsBearer", () => {
    it("still refuses a bound token as a bearer token", async () => {
      const { issue, call } = await setup({ acceptBoundTokensAsBearer: true });

      const { status, error } = await refusal(
        await call(await issue(await generateProofKey()), "Bearer"),
      );

      expect(status).toBe(401);
      expect(error).toBe("invalid_token");
    });
  });
});

describe("DPoP at the authorization server", () => {
  async function issueBoundToken(
    context: { issuer?: string; origin?: string } = {
      issuer: "https://auth.example.com",
    },
  ) {
    const userService = new MemoryUserService();
    const clientService = new MemoryClientService<{
      client: TestClient;
      user: TestUser;
    }>({
      userService,
    });
    const tokenService = new MemoryTokenStore<{
      client: TestClient;
      user: TestUser;
    }>({
      clientService,
      userService,
    });
    await userService.add(user, "password");
    await clientService.add({ ...client, grants: ["password"] }, "secret");
    const server = new AuthorizationServer({
      resolve: () => ({
        services: {
          clientService,
          tokenService,
          userService,
          tokenPolicy,
          tokenGenerator,
        },
        ...context,
      }),
      grants: { password: new PasswordGrant() },
      signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
      dpop: { replayStore: new MemoryDpopReplayStore() },
    });
    const key = await generateProofKey();
    const tokenResponse = await server.handleTokenRequest(
      tokenRequest(
        {
          grant_type: "password",
          username: "ada",
          password: "password",
          scope: "openid",
        },
        {
          ...basicAuthHeader(client.id, "secret"),
          DPoP: await createProof(key, {
            htm: "POST",
            htu: "https://auth.example.com/token",
          }),
        },
      ),
    );
    const { access_token: accessToken, token_type: tokenType } =
      (await tokenResponse.json()) as {
        access_token: string;
        token_type: string;
      };
    expect(tokenType).toBe("DPoP");
    return { server, key, accessToken };
  }

  async function boundRequest(
    key: ProofKey,
    accessToken: string,
    url: string,
    htu: string,
  ): Promise<Request> {
    return new Request(url, {
      headers: {
        Authorization: `DPoP ${accessToken}`,
        DPoP: await createProof(key, {
          htm: "GET",
          htu,
          ath: await accessTokenHash(accessToken),
        }),
      },
    });
  }

  it("accepts a bound token at UserInfo with a proof naming the UserInfo URL", async () => {
    const { server, key, accessToken } = await issueBoundToken();

    const userinfo = await server.handleUserInfoRequest(
      await boundRequest(
        key,
        accessToken,
        "http://localhost/userinfo",
        "https://auth.example.com/userinfo",
      ),
    );

    expect(userinfo.status).toBe(200);
    expect(((await userinfo.json()) as { sub: string }).sub).toBe("user-1");
  });

  it("binds a proof on a route its resource server protects to that route, not UserInfo", async () => {
    const { server, key, accessToken } = await issueBoundToken();

    const authenticated = await server.resourceServer.authenticate(
      await boundRequest(
        key,
        accessToken,
        "https://auth.example.com/api/orders",
        "https://auth.example.com/api/orders",
      ),
    );
    expect(authenticated.user?.id).toBe("user-1");

    await expect(
      server.resourceServer.authenticate(
        await boundRequest(
          key,
          accessToken,
          "https://auth.example.com/api/orders",
          "https://auth.example.com/userinfo",
        ),
      ),
    ).rejects.toThrow("DPoP proof htu does not match");
  });

  it("binds a route proof to the context's origin ahead of the issuer's", async () => {
    const context: { issuer?: string; origin?: string } = {
      issuer: "https://auth.example.com",
    };
    const { server, key, accessToken } = await issueBoundToken(context);
    context.origin = "https://api.example.com";

    const authenticated = await server.resourceServer.authenticate(
      await boundRequest(
        key,
        accessToken,
        "http://internal:8080/api/orders",
        "https://api.example.com/api/orders",
      ),
    );

    expect(authenticated.user?.id).toBe("user-1");
  });

  it("refuses a route proof when neither an origin nor an issuer names the route", async () => {
    const context: { issuer?: string; origin?: string } = {
      issuer: "https://auth.example.com",
    };
    const { server, key, accessToken } = await issueBoundToken(context);
    delete context.issuer;

    await expect(
      server.resourceServer.authenticate(
        await boundRequest(
          key,
          accessToken,
          "https://auth.example.com/api/orders",
          "https://auth.example.com/api/orders",
        ),
      ),
    ).rejects.toThrow("DPoP needs the resource's origin");
  });
});
