import { describe, expect, it } from "vitest";
import { rejection } from "../_test_assert.ts";
import { InvalidGrantError } from "../errors.ts";
import {
  AuthorizationServer,
  localAuthServerFetch,
} from "../server/authorization-server.ts";
import { type DpopOptions, MemoryDpopReplayStore } from "../server/dpop.ts";
import { verifyDpopProof } from "../server/dpop.ts";
import { AuthorizationCodeGrant } from "../server/grants/authorization-code.ts";
import { ClientCredentialsGrant } from "../server/grants/client-credentials.ts";
import { RefreshTokenGrant } from "../server/grants/refresh-token.ts";
import { ResourceServer } from "../server/resource-server.ts";
import {
  generateSigningKey,
  StaticSigningKeyProvider,
} from "../server/signing-keys.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
} from "../testing/_test_fixtures.ts";
import { jwkThumbprint } from "../utils/_jwk-thumbprint.ts";
import { base64urlDecode } from "../utils/crypto.ts";
import { DirectClient, type DirectClientOptions } from "./direct-client.ts";
import { createDpopProof, generateDpopKey } from "./dpop.ts";
import {
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
} from "./storage.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../server/services/token.ts";

const tokenPolicy = defaultTokenPolicy<TestClient, TestUser>();
const tokenGenerator = opaqueTokenGenerator<TestClient, TestUser>();

const ISSUER = "http://localhost";
const API = "https://api.example.com";
const REDIRECT_URI = "http://app.example/callback";
const user: TestUser = { id: "user-1", username: "ada" };
const machine: TestClient = {
  id: "machine",
  confidential: true,
  grants: ["client_credentials"],
};
const app: TestClient = {
  id: "app",
  confidential: false,
  grants: ["authorization_code", "refresh_token"],
  redirectUris: [REDIRECT_URI],
};

interface Sent {
  url: string;
  method: string;
  authorization: string | null;
  dpop: string | null;
  body: string;
}

async function setup(
  options: {
    authorizationServerDpop?: DpopOptions | null;
    resourceServerDpop?: DpopOptions;
  } = {},
) {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService<TestClient, TestUser>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore({
    clientService,
    userService,
    authorizationCodeService,
  });
  await userService.add(user, "password");
  await clientService.add(machine, "secret");
  await clientService.add(app, undefined, user.id);

  const authServer = new AuthorizationServer({
    resolve: () => ({
      services: { clientService, tokenService },
      issuer: ISSUER,
    }),
    grants: {
      authorization_code: new AuthorizationCodeGrant({
        resolve: () => ({
          clientService,
          tokenService,
          authorizationCodeService,
          tokenPolicy,
          tokenGenerator,
        }),
        allowRefreshToken: true,
      }),
      client_credentials: new ClientCredentialsGrant({
        resolve: () => ({
          clientService,
          tokenService,
          tokenPolicy,
          tokenGenerator,
        }),
      }),
      refresh_token: new RefreshTokenGrant({
        resolve: () => ({
          clientService,
          tokenService,
          tokenPolicy,
          tokenGenerator,
        }),
      }),
    },
    signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
    ...(options.authorizationServerDpop === null
      ? {}
      : {
          dpop: options.authorizationServerDpop ?? {
            replayStore: new MemoryDpopReplayStore(),
          },
        }),
  });
  const resourceServer = new ResourceServer<TestClient, TestUser>({
    resolve: () => ({ services: { tokenService }, origin: API }),
    dpop: options.resourceServerDpop ?? {
      replayStore: new MemoryDpopReplayStore(),
    },
  });

  const authServerFetch = localAuthServerFetch(authServer);
  const sent: Sent[] = [];
  const fetchImpl: typeof fetch = async (input, init) => {
    const request = new Request(input, init);
    sent.push({
      url: request.url,
      method: request.method,
      authorization: request.headers.get("Authorization"),
      dpop: request.headers.get("DPoP"),
      body: await request.clone().text(),
    });
    if (new URL(request.url).origin !== API)
      return await authServerFetch(request);
    try {
      const context = await resourceServer.authenticate(request);
      return Response.json({
        user: context.user?.id ?? null,
        body: await request.text(),
      });
    } catch (error) {
      return resourceServer.handleAuthError(error);
    }
  };

  function directClient(
    overrides: Partial<DirectClientOptions> = {},
  ): DirectClient {
    return new DirectClient({
      clientId: machine.id,
      clientSecret: "secret",
      issuer: ISSUER,
      fetch: fetchImpl,
      dpop: {},
      ...overrides,
    });
  }

  async function signIn(client: DirectClient): Promise<void> {
    const { url } = await client.login({ scope: "openid" });
    const response = await authServer.handleAuthorizeRequest(
      new Request(url),
      () => Promise.resolve({ user }),
    );
    await client.handleAuthorizationCallback(
      new URL(response.headers.get("Location")!).searchParams,
    );
  }

  function publicClient(
    overrides: Partial<DirectClientOptions> = {},
  ): DirectClient {
    return directClient({
      clientId: app.id,
      clientSecret: undefined,
      redirectUri: REDIRECT_URI,
      authRequestStorage: new MemoryAuthRequestStorage(),
      refreshTokenStorage: new MemoryRefreshTokenStorage(),
      ...overrides,
    });
  }

  return { tokenService, sent, directClient, publicClient, signIn };
}

function proofPayload(proof: string | null): Record<string, unknown> {
  return JSON.parse(
    new TextDecoder().decode(base64urlDecode(proof!.split(".")[1])),
  ) as Record<string, unknown>;
}

describe("createDpopProof", () => {
  it("signs a proof a server verifies for that request and token", async () => {
    const key = await generateDpopKey();
    const proof = await createDpopProof(key, {
      method: "post",
      url: `${API}/orders?page=2#top`,
      accessToken: "access-token",
      nonce: "server-nonce",
    });

    const verified = await verifyDpopProof(
      new Headers({ DPoP: proof }),
      {
        method: "POST",
        url: `${API}/orders`,
        accessToken: "access-token",
        nonceRequired: true,
      },
      {
        replayStore: new MemoryDpopReplayStore(),
        nonce: {
          issue: () => "server-nonce",
          check: (nonce) => nonce === "server-nonce",
        },
      },
    );

    expect(verified?.jkt).toBe(await jwkThumbprint(key.publicJwk));
    expect(proofPayload(proof)).toMatchObject({
      htm: "POST",
      htu: `${API}/orders`,
      nonce: "server-nonce",
    });
  });

  it("generates a key whose private half cannot be exported", async () => {
    const key = await generateDpopKey();

    expect(key.privateKey.extractable).toBe(false);
    expect(Object.keys(key.publicJwk).sort()).toEqual(["crv", "kty", "x", "y"]);
  });
});

describe("DirectClient with dpop", () => {
  it("binds a client-credentials token to the key it was given", async () => {
    const { tokenService, directClient } = await setup();
    const key = await generateDpopKey();

    const tokens = await directClient({
      dpop: { key },
    }).getClientCredentialsToken();

    expect(tokens.tokenType).toBe("DPoP");
    expect(
      (await tokenService.getToken(tokens.accessToken))?.confirmation,
    ).toEqual({ jkt: await jwkThumbprint(key.publicJwk) });
  });

  it("sends a bound token under the DPoP scheme with a proof for each request", async () => {
    const { sent, directClient } = await setup();
    const client = directClient();
    const { accessToken } = await client.getClientCredentialsToken();

    const response = await client.fetch(`${API}/orders?page=2`, {
      method: "post",
      body: "item=1",
    });

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ user: null, body: "item=1" });
    const request = sent.at(-1)!;
    expect(request.authorization).toBe(`DPoP ${accessToken}`);
    expect(proofPayload(request.dpop)).toMatchObject({
      htm: "POST",
      htu: `${API}/orders`,
    });
  });

  it("retries once with the nonce a token endpoint asks for, then reuses it", async () => {
    const { sent, directClient } = await setup({
      authorizationServerDpop: {
        replayStore: new MemoryDpopReplayStore(),
        nonce: {
          issue: () => "as-nonce",
          check: (nonce) => nonce === "as-nonce",
        },
      },
    });
    const client = directClient();

    await client.getClientCredentialsToken();
    await client.getClientCredentialsToken();

    const tokenRequests = sent.filter((r) => r.url === `${ISSUER}/token`);
    expect(tokenRequests.map((r) => proofPayload(r.dpop).nonce)).toEqual([
      undefined,
      "as-nonce",
      "as-nonce",
    ]);
  });

  it("retries a resource request once with the nonce the resource server asks for", async () => {
    const { sent, directClient } = await setup({
      resourceServerDpop: {
        replayStore: new MemoryDpopReplayStore(),
        nonce: {
          issue: () => "rs-nonce",
          check: (nonce) => nonce === "rs-nonce",
        },
      },
    });
    const client = directClient();
    await client.getClientCredentialsToken();

    const response = await client.fetch(
      new Request(`${API}/orders`, { method: "POST", body: "item=1" }),
    );

    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ user: null, body: "item=1" });
    const apiRequests = sent.filter((r) => r.url.startsWith(API));
    expect(apiRequests.map((r) => proofPayload(r.dpop).nonce)).toEqual([
      undefined,
      "rs-nonce",
    ]);
  });

  it("refreshes a public client's bound refresh token with the same key", async () => {
    const { tokenService, publicClient, signIn } = await setup();
    const key = await generateDpopKey();
    const client = publicClient({ dpop: { key } });
    await signIn(client);

    const accessToken = await client.refresh();

    expect((await tokenService.getToken(accessToken))?.confirmation).toEqual({
      jkt: await jwkThumbprint(key.publicJwk),
    });
  });

  it("cannot refresh a public client's refresh token with another key", async () => {
    const { publicClient, signIn } = await setup();
    const refreshTokenStorage = new MemoryRefreshTokenStorage();
    await signIn(publicClient({ refreshTokenStorage }));

    const error = await rejection(
      publicClient({
        refreshTokenStorage,
        dpop: { key: await generateDpopKey() },
      }).refresh(),
      InvalidGrantError,
    );

    expect(error.message).toContain("bound to another DPoP key");
  });

  it("reads UserInfo with a bound token", async () => {
    const { sent, publicClient, signIn } = await setup();
    const client = publicClient();
    await signIn(client);

    const claims = await client.getUserInfo();

    expect(claims.sub).toBe(user.id);
    const request = sent.at(-1)!;
    expect(request.authorization).toMatch(/^DPoP /);
    expect(proofPayload(request.dpop)).toMatchObject({
      htm: "GET",
      htu: `${ISSUER}/userinfo`,
    });
  });

  it("retries UserInfo once when the server rotates its nonce", async () => {
    let current = "first";
    const { sent, publicClient, signIn } = await setup({
      authorizationServerDpop: {
        replayStore: new MemoryDpopReplayStore(),
        nonce: { issue: () => current, check: (nonce) => nonce === current },
      },
    });
    const client = publicClient();
    await signIn(client);
    current = "second";

    const claims = await client.getUserInfo();

    expect(claims.sub).toBe(user.id);
    const userInfoRequests = sent.filter((r) => r.url === `${ISSUER}/userinfo`);
    expect(userInfoRequests.map((r) => proofPayload(r.dpop).nonce)).toEqual([
      "first",
      "second",
    ]);
  });

  it("gives the headers for a request another transport sends", async () => {
    const { directClient } = await setup();
    const client = directClient();
    await client.getClientCredentialsToken();

    const headers = await client.getAuthorizationHeaders({
      method: "delete",
      url: `${API}/orders/1`,
    });

    expect(headers.Authorization).toMatch(/^DPoP /);
    expect(proofPayload(headers.DPoP)).toMatchObject({
      htm: "DELETE",
      htu: `${API}/orders/1`,
    });
  });

  it("uses a bearer token when the server does not bind it", async () => {
    const { sent, directClient } = await setup({
      authorizationServerDpop: null,
    });
    const client = directClient();

    const tokens = await client.getClientCredentialsToken();
    await client.fetch(`${API}/orders`);

    expect(tokens.tokenType).toBe("Bearer");
    expect(sent.at(-1)).toMatchObject({
      authorization: `Bearer ${tokens.accessToken}`,
      dpop: null,
    });
  });

  it("sends no proof without the dpop option", async () => {
    const { sent, directClient } = await setup();

    const tokens = await directClient({
      dpop: undefined,
    }).getClientCredentialsToken();

    expect(tokens.tokenType).toBe("Bearer");
    expect(sent.every((r) => r.dpop === null)).toBe(true);
  });
});
