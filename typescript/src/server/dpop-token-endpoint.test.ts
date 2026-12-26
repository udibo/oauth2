import { Secret } from "../models/secret.ts";
import { describe, expect, it, vi } from "vitest";
import type { Token } from "../models/token.ts";
import {
  basicAuthHeader,
  formRequest,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
} from "../testing/_test_fixtures.ts";
import { createProof, generateProofKey, type ProofKey } from "./_test_dpop.ts";
import {
  AuthorizationServer,
  type AuthorizationServerOptions,
} from "./authorization-server.ts";
import { type DpopOptions, MemoryDpopReplayStore } from "./dpop.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import { ClientCredentialsGrant } from "./grants/client-credentials.ts";
import {
  type AuthenticatedClient,
  authenticateRequestClient,
} from "./client-authentication.ts";
import {
  generateToken,
  type Grant,
  grantSettings,
  type TokenRequest,
} from "./grants/grant.ts";
import { PasswordGrant } from "./grants/password.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import {
  ACCESS_TOKEN_TYPE,
  TOKEN_EXCHANGE_GRANT_TYPE,
  TokenExchangeGrant,
} from "./grants/token-exchange.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
  type RefreshTokenStore,
  type TokenGenerator,
  type TokenPolicy,
} from "./services/token.ts";
import {
  generateSigningKey,
  jwtTokenGenerator,
  StaticSigningKeyProvider,
  verifyJwt,
} from "./signing-keys.ts";
import { challengeMethods, generateCodeVerifier } from "../utils/pkce.ts";

const ISSUER = "https://auth.example.com";
const HTU = `${ISSUER}/token`;
const user: TestUser = { id: "user-1", username: "ada" };
const grants = [
  "authorization_code",
  "password",
  "refresh_token",
  "client_credentials",
  TOKEN_EXCHANGE_GRANT_TYPE,
  "custom",
];
const app: TestClient = { id: "app", grants };
const mobile: TestClient = { id: "mobile", grants };
const machine: TestClient = { id: "machine", grants };
const strict: TestClient = {
  id: "strict",
  grants,
  dpopBoundAccessTokens: true,
};

type Services = {
  clientService: MemoryClientService<{ client: TestClient; user: TestUser }>;
  tokenService: RefreshTokenStore<{ client: TestClient; user: TestUser }>;
  tokenPolicy: TokenPolicy<{ client: TestClient; user: TestUser }>;
  tokenGenerator: TokenGenerator<{ client: TestClient; user: TestUser }>;
};

class UnbindingGrant implements Grant<
  { client: TestClient; user: TestUser },
  Services
> {
  readonly grantType = "custom";
  readonly issuesIdToken = true;

  authenticateClient(
    { request, body }: TokenRequest,
    services: Services,
  ): Promise<AuthenticatedClient<TestClient>> {
    return authenticateRequestClient(request, body, services.clientService);
  }

  async token(
    _tokenRequest: TokenRequest,
    services: Services,
    { client }: AuthenticatedClient<TestClient>,
  ): Promise<Token<{ client: TestClient; user: TestUser }>> {
    return await services.tokenService.save(
      await generateToken(grantSettings({}), services, { client }),
    );
  }
}

async function setup(
  options: {
    dpop?: DpopOptions | null;
    issuer?: null;
    tokenService?: (
      service: MemoryTokenStore<{ client: TestClient; user: TestUser }>,
    ) => RefreshTokenStore<{ client: TestClient; user: TestUser }>;
    tokenGenerator?: TokenGenerator<{ client: TestClient; user: TestUser }>;
    server?: Partial<
      AuthorizationServerOptions<{ client: TestClient; user: TestUser }>
    >;
  } = {},
) {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const authorizationCodeService = new MemoryAuthorizationCodeService<{
    client: TestClient;
    user: TestUser;
  }>({ clientService, userService });
  const memoryTokenService = new MemoryTokenStore<{
    client: TestClient;
    user: TestUser;
  }>({
    clientService,
    userService,
    authorizationCodeService,
  });
  const tokenService =
    options.tokenService?.(memoryTokenService) ?? memoryTokenService;
  await userService.add(user, "password");
  await clientService.add(app, "app-secret", user.id);
  await clientService.add(mobile);
  await clientService.add(machine, "machine-secret");
  await clientService.add(strict, "strict-secret", user.id);
  const services: Services = {
    clientService,
    tokenService,
    tokenPolicy: defaultTokenPolicy(),
    tokenGenerator: options.tokenGenerator ?? opaqueTokenGenerator(),
  };
  const allServices = {
    ...services,
    tokenService: tokenService as typeof memoryTokenService,
    userService,
    authorizationCodeService,
  };
  const server = new AuthorizationServer({
    resolve: () =>
      options.issuer === null
        ? { services: allServices }
        : { services: allServices, issuer: ISSUER },
    grants: {
      authorizationCode: new AuthorizationCodeGrant({
        allowRefreshToken: true,
      }),
      password: new PasswordGrant({ allowRefreshToken: true }),
      refreshToken: new RefreshTokenGrant(),
      clientCredentials: new ClientCredentialsGrant(),
      tokenExchange: new TokenExchangeGrant(),
      extra: [new UnbindingGrant()],
    },
    ...(options.dpop === null
      ? {}
      : {
          dpop: options.dpop ?? {
            replayStore: new MemoryDpopReplayStore(),
          },
        }),
    ...options.server,
  });

  async function post(
    fields: Record<string, string>,
    client: TestClient,
    key?: ProofKey,
    claims: Record<string, unknown> = {},
  ): Promise<{
    status: number;
    body: Record<string, unknown>;
    headers: Headers;
  }> {
    const headers: Record<string, string> =
      client === mobile
        ? {}
        : basicAuthHeader(client.id, `${client.id}-secret`);
    if (key) {
      headers.DPoP = await createProof(key, {
        htm: "POST",
        htu: HTU,
        ...claims,
      });
    }
    const response = await server.handleTokenRequest(
      tokenRequest(
        client === mobile ? { ...fields, client_id: mobile.id } : fields,
        headers,
      ),
    );
    return {
      status: response.status,
      body: (await response.json()) as Record<string, unknown>,
      headers: response.headers,
    };
  }

  const password = {
    grant_type: "password",
    username: "ada",
    password: "password",
  };
  return {
    server,
    services,
    tokenService,
    authorizationCodeService,
    post,
    password,
  };
}

describe("DPoP at the token endpoint", () => {
  it("binds the tokens of a request with a valid proof to its key", async () => {
    const { post, password, tokenService } = await setup();
    const key = await generateProofKey();

    const { status, body } = await post(password, app, key);

    expect(status).toBe(200);
    expect(body.token_type).toBe("DPoP");
    const stored = await tokenService.getToken(body.access_token as string);
    expect(stored?.confirmation).toEqual({ jkt: key.jkt });
    const refresh = await tokenService.getRefreshToken(
      body.refresh_token as string,
    );
    expect(refresh?.confirmation).toEqual({ jkt: key.jkt });
  });

  it("leaves a request without a proof unchanged", async () => {
    const { post, password, tokenService } = await setup();

    const { status, body } = await post(password, app);

    expect(status).toBe(200);
    expect(body.token_type).toBe("Bearer");
    const stored = await tokenService.getToken(body.access_token as string);
    expect(stored?.confirmation).toBeUndefined();
  });

  it("checks htu against the configured token endpoint, not the request's host", async () => {
    const { post, password } = await setup();
    const key = await generateProofKey();

    const { status, body } = await post(password, app, key, {
      htu: "http://localhost/token",
    });

    expect(status).toBe(400);
    expect(body.error).toBe("invalid_dpop_proof");
  });

  it("refuses a replayed proof", async () => {
    const { server, password } = await setup();
    const key = await generateProofKey();
    const proof = await createProof(key, { htm: "POST", htu: HTU });
    const send = () =>
      server.handleTokenRequest(
        tokenRequest(password, {
          ...basicAuthHeader(app.id, "app-secret"),
          DPoP: proof,
        }),
      );

    expect((await send()).status).toBe(200);
    const replayed = await send();
    expect(replayed.status).toBe(400);
    expect(((await replayed.json()) as { error: string }).error).toBe(
      "invalid_dpop_proof",
    );
  });

  it("ignores a DPoP header when the server has no dpop option", async () => {
    const { post, password, tokenService } = await setup({ dpop: null });
    const key = await generateProofKey();

    const { body } = await post(password, app, key, { htu: "wrong" });

    expect(body.token_type).toBe("Bearer");
    const stored = await tokenService.getToken(body.access_token as string);
    expect(stored?.confirmation).toBeUndefined();
  });

  it("binds client credentials tokens", async () => {
    const { post, tokenService } = await setup();
    const key = await generateProofKey();

    const { body } = await post({ grant_type: "client_credentials" }, app, key);

    expect(body.token_type).toBe("DPoP");
    const stored = await tokenService.getToken(body.access_token as string);
    expect(stored?.confirmation).toEqual({ jkt: key.jkt });
  });

  describe("a client registered with dpopBoundAccessTokens", () => {
    it("is refused a token without a proof", async () => {
      const { post, password } = await setup();

      const { status, body } = await post(password, strict);

      expect(status).toBe(400);
      expect(body.error).toBe("invalid_dpop_proof");
    });

    it("gets a bound token with a proof", async () => {
      const { post, password } = await setup();

      const { body } = await post(password, strict, await generateProofKey());

      expect(body.token_type).toBe("DPoP");
    });

    it("is refused, and the token revoked, when the grant does not bind", async () => {
      let revoke: { mock: { calls: unknown[][] } } | undefined;
      const { post } = await setup({
        tokenService: (service) => {
          revoke = vi.spyOn(service, "revoke");
          return service;
        },
      });

      const { status, body } = await post(
        { grant_type: "custom" },
        strict,
        await generateProofKey(),
      );

      expect(status).toBe(500);
      expect(body.error).toBe("server_error");
      expect(revoke?.mock.calls).toHaveLength(1);
    });

    it("is a server error when the server has no dpop option", async () => {
      const { post, password } = await setup({ dpop: null });

      const { status, body } = await post(password, strict);

      expect(status).toBe(500);
      expect(body.error).toBe("server_error");
    });
  });

  it("is a server error when no token endpoint URL resolves", async () => {
    const { post, password } = await setup({ issuer: null });

    const { status, body } = await post(password, app);

    expect(status).toBe(500);
    expect(body.error).toBe("server_error");
  });

  it("logs, and still refuses, when revoking an unbound token fails", async () => {
    using logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const { post } = await setup({
      tokenService: (service) => {
        service.revoke = () => Promise.reject(new Error("store down"));
        return service;
      },
    });

    const { status } = await post(
      { grant_type: "custom" },
      strict,
      await generateProofKey(),
    );

    expect(status).toBe(500);
    expect(logged).toHaveBeenCalledWith(
      "[@udibo/oauth2] could not revoke a token refused for its DPoP binding:",
      "store down",
    );
  });

  it("gives an ordinary client a bearer token from a grant that does not bind", async () => {
    const { post } = await setup();

    const { status, body } = await post(
      { grant_type: "custom" },
      app,
      await generateProofKey(),
    );

    expect(status).toBe(200);
    expect(body.token_type).toBe("Bearer");
  });

  it("refuses and revokes a token whose store drops the binding", async () => {
    let saved: { mock: { calls: { accessToken: Secret }[][] } } | undefined;
    let readStored: ((accessToken: string) => Promise<unknown>) | undefined;
    const { post, password } = await setup({
      tokenService: (service) => {
        const getToken = service.getToken.bind(service);
        readStored = getToken;
        saved = vi.spyOn(service, "saveRefreshToken");
        service.getToken = async (accessToken) => {
          const token = await getToken(accessToken);
          if (token) delete token.confirmation;
          return token;
        };
        return service;
      },
    });

    const { status, body } = await post(
      password,
      app,
      await generateProofKey(),
    );

    expect(status).toBe(500);
    expect(body.error).toBe("server_error");
    const calls = saved?.mock.calls ?? [];
    expect(calls).toHaveLength(1);
    expect(
      await readStored?.(calls[0][0].accessToken.expose()),
    ).toBeUndefined();
  });

  it("refuses and revokes a token whose refresh-token read drops the binding", async () => {
    let readStored: ((accessToken: string) => Promise<unknown>) | undefined;
    let saved: { mock: { calls: { accessToken: Secret }[][] } } | undefined;
    const { post } = await setup({
      tokenService: (service) => {
        readStored = service.getToken.bind(service);
        saved = vi.spyOn(service, "saveRefreshToken");
        const getRefreshToken = service.getRefreshToken.bind(service);
        service.getRefreshToken = async (refreshToken) => {
          const token = await getRefreshToken(refreshToken);
          if (token) delete token.confirmation;
          return token;
        };
        return service;
      },
    });

    const { status } = await post(
      { grant_type: "password", username: "ada", password: "password" },
      mobile,
      await generateProofKey(),
    );

    expect(status).toBe(500);
    const calls = saved?.mock.calls ?? [];
    expect(calls).toHaveLength(1);
    expect(
      await readStored?.(calls[0][0].accessToken.expose()),
    ).toBeUndefined();
  });

  it.for(["authorization_code", "refresh_token"])(
    "is an invalid grant when a replay revokes a %s token before the read-back",
    async (grantType) => {
      using warned = vi.spyOn(console, "warn").mockImplementation(() => {});
      let replay: (() => Promise<unknown>) | undefined;
      let issued: string | undefined;
      const context = await setup({
        tokenService: (service) => {
          const getToken = service.getToken.bind(service);
          service.getToken = async (accessToken) => {
            const send = replay;
            replay = undefined;
            if (send) {
              issued = accessToken;
              await send();
            }
            return await getToken(accessToken);
          };
          return service;
        },
      });
      const { post, password, tokenService, authorizationCodeService } =
        context;
      const key = await generateProofKey();
      let fields: Record<string, string>;
      if (grantType === "refresh_token") {
        const { body } = await post(password, mobile, key);
        fields = { refresh_token: body.refresh_token as string };
      } else {
        const verifier = generateCodeVerifier();
        await authorizationCodeService.save({
          code: new Secret("code"),
          expiresAt: new Date(Date.now() + 60_000),
          client: mobile,
          user,
          challenge: await challengeMethods.S256(verifier),
          challengeMethod: "S256",
          dpopJkt: key.jkt,
        });
        fields = { code: "code", code_verifier: verifier };
      }
      const send = () =>
        post({ grant_type: grantType, ...fields }, mobile, key);
      let replayed: Awaited<ReturnType<typeof send>> | undefined;
      replay = async () => (replayed = await send());

      const original = await send();

      expect(replayed?.body.error).toBe("invalid_grant");
      expect(original.status).toBe(400);
      expect(original.body.error).toBe("invalid_grant");
      expect(original.body).not.toHaveProperty("access_token");
      expect(await tokenService.getToken(issued!)).toBeUndefined();
      expect(warned).toHaveBeenCalledTimes(1);
    },
  );

  it.for([
    { kept: "refresh", status: 500, error: "server_error" },
    { kept: "access", status: 400, error: "invalid_grant" },
  ])(
    "revokes a refreshed pair of which only an $kept token is stored: $error",
    async ({ kept, status, error }) => {
      using _warned = vi.spyOn(console, "warn").mockImplementation(() => {});
      let faulty = false;
      let revoke: { mock: { calls: unknown[][] } } | undefined;
      const { post, password } = await setup({
        tokenService: (service) => {
          revoke = vi.spyOn(service, "revoke");
          const getToken = service.getToken.bind(service);
          const getRefreshToken = service.getRefreshToken.bind(service);
          service.getToken = async (value) =>
            faulty && kept === "refresh" ? undefined : await getToken(value);
          const rotate = service.rotate.bind(service);
          let rotated = false;
          service.rotate = async (...args) => {
            rotated = true;
            return await rotate(...args);
          };
          service.getRefreshToken = async (value) => {
            const token = await getRefreshToken(value);
            if (!faulty || !rotated) return token;
            if (kept === "access") return undefined;
            if (token) delete token.confirmation;
            return token;
          };
          return service;
        },
      });
      const key = await generateProofKey();
      const { body } = await post(password, mobile, key);
      faulty = true;

      const refreshed = await post(
        {
          grant_type: "refresh_token",
          refresh_token: body.refresh_token as string,
        },
        mobile,
        key,
      );

      expect(refreshed.status).toBe(status);
      expect(refreshed.body.error).toBe(error);
      expect(revoke?.mock.calls).toHaveLength(1);
    },
  );

  it("is a server error when the store loses a token no replay can revoke", async () => {
    const { post } = await setup({
      tokenService: (service) => {
        service.getToken = () => Promise.resolve(undefined);
        return service;
      },
    });

    const { status, body } = await post(
      { grant_type: "client_credentials" },
      app,
      await generateProofKey(),
    );

    expect(status).toBe(500);
    expect(body.error).toBe("server_error");
  });

  describe("refresh", () => {
    async function issued(client: TestClient, key: ProofKey) {
      const context = await setup();
      const { body } = await context.post(context.password, client, key);
      return { ...context, refreshToken: body.refresh_token as string };
    }

    it("requires a public client's proof from the same key", async () => {
      const key = await generateProofKey();
      const { post, refreshToken } = await issued(mobile, key);
      const refresh = {
        grant_type: "refresh_token",
        refresh_token: refreshToken,
      };

      for (const presented of [undefined, await generateProofKey()]) {
        const { status, body } = await post(refresh, mobile, presented);
        expect(status).toBe(400);
        expect(body.error).toBe("invalid_grant");
      }

      const { status, body } = await post(refresh, mobile, key);
      expect(status).toBe(200);
      expect(body.token_type).toBe("DPoP");
    });

    it("lets a confidential client refresh without a proof or with a new key", async () => {
      const key = await generateProofKey();
      const { post, refreshToken, tokenService } = await issued(app, key);

      const unbound = await post(
        { grant_type: "refresh_token", refresh_token: refreshToken },
        app,
      );
      expect(unbound.body.token_type).toBe("Bearer");

      const next = await generateProofKey();
      const rebound = await post(
        {
          grant_type: "refresh_token",
          refresh_token: unbound.body.refresh_token as string,
        },
        app,
        next,
      );
      expect(rebound.body.token_type).toBe("DPoP");
      const stored = await tokenService.getToken(
        rebound.body.access_token as string,
      );
      expect(stored?.confirmation).toEqual({ jkt: next.jkt });
    });
  });

  describe("token exchange", () => {
    it("is an invalid grant when the subject is revoked before the read-back", async () => {
      using _warned = vi.spyOn(console, "warn").mockImplementation(() => {});
      let onRead: (() => Promise<unknown>) | undefined;
      const { post, password, tokenService } = await setup({
        tokenService: (service) => {
          const getToken = service.getToken.bind(service);
          service.getToken = async (value) => {
            await onRead?.();
            return await getToken(value);
          };
          return service;
        },
      });
      const key = await generateProofKey();
      const subject = (await post(password, app, key)).body
        .access_token as string;
      let reads = 0;
      onRead = async () => {
        if (++reads === 3) await tokenService.revoke(subject, "access_token");
      };

      const { status, body } = await post(
        {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: subject,
          subject_token_type: ACCESS_TOKEN_TYPE,
        },
        app,
        key,
      );

      expect(reads).toBe(3);
      expect(status).toBe(400);
      expect(body.error).toBe("invalid_grant");
    });

    async function exchangeSetup() {
      const context = await setup();
      const subjectKey = await generateProofKey();
      const subject = await context.post(context.password, app, subjectKey);
      return {
        ...context,
        subjectKey,
        subjectToken: subject.body.access_token as string,
      };
    }

    it("refuses a bound subject token without a proof from its key", async () => {
      const { post, subjectToken } = await exchangeSetup();
      const fields = {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subjectToken,
        subject_token_type: ACCESS_TOKEN_TYPE,
      };

      for (const key of [undefined, await generateProofKey()]) {
        const { status, body } = await post(fields, app, key);
        expect(status).toBe(400);
        expect(body.error).toBe("invalid_request");
      }
    });

    it("binds the exchanged token to the request's proof key", async () => {
      const { post, subjectToken, subjectKey, tokenService } =
        await exchangeSetup();

      const { status, body } = await post(
        {
          grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
          subject_token: subjectToken,
          subject_token_type: ACCESS_TOKEN_TYPE,
        },
        app,
        subjectKey,
      );

      expect(status).toBe(200);
      expect(body.token_type).toBe("DPoP");
      const stored = await tokenService.getToken(body.access_token as string);
      expect(stored?.confirmation).toEqual({ jkt: subjectKey.jkt });
    });

    it("refuses a bound actor token without a proof from its key", async () => {
      const { post, password } = await setup();
      const subject = await post(password, mobile);
      const actorKey = await generateProofKey();
      const actor = await post(
        { grant_type: "client_credentials" },
        app,
        actorKey,
      );
      const fields = {
        grant_type: TOKEN_EXCHANGE_GRANT_TYPE,
        subject_token: subject.body.access_token as string,
        subject_token_type: ACCESS_TOKEN_TYPE,
        actor_token: actor.body.access_token as string,
        actor_token_type: ACCESS_TOKEN_TYPE,
      };

      const refused = await post(fields, app, await generateProofKey());
      expect(refused.body.error).toBe("invalid_request");
      const accepted = await post(fields, app, actorKey);
      expect(accepted.status).toBe(200);
    });
  });

  describe("nonces", () => {
    const nonce = {
      issue: () => "server-nonce",
      check: (value: string) => value === "server-nonce",
    };

    it("asks for the server nonce, then accepts a proof carrying it", async () => {
      const { post, password } = await setup({
        dpop: { replayStore: new MemoryDpopReplayStore(), nonce },
      });
      const key = await generateProofKey();

      const first = await post(password, app, key);
      expect(first.status).toBe(400);
      expect(first.body.error).toBe("use_dpop_nonce");
      expect(first.headers.get("DPoP-Nonce")).toBe("server-nonce");

      const retried = await post(password, app, key, {
        nonce: first.headers.get("DPoP-Nonce"),
      });
      expect(retried.body.token_type).toBe("DPoP");
    });

    it("lets the required hook exempt a client", async () => {
      const required = vi.fn((client?: { id: string }) => client?.id !== "app");
      const { post, password } = await setup({
        dpop: {
          replayStore: new MemoryDpopReplayStore(),
          nonce: { ...nonce, required },
        },
      });

      const { body } = await post(password, app, await generateProofKey());

      expect(body.token_type).toBe("DPoP");
      expect(required).toHaveBeenCalledWith(
        expect.objectContaining({ id: "app" }),
      );
    });
  });

  it("emits cnf in signed access tokens", async () => {
    const signingKey = await generateSigningKey();
    const { post, password } = await setup({
      tokenGenerator: jwtTokenGenerator({
        signingKeys: new StaticSigningKeyProvider([signingKey]),
        issuer: ISSUER,
        userClaims: () => ({ cnf: { jkt: "forged" } }),
      }),
    });
    const key = await generateProofKey();

    const bound = await post(password, app, key);
    const unbound = await post(password, app);

    const claims = await verifyJwt(
      bound.body.access_token as string,
      signingKey.publicJwk,
    );
    expect(claims?.cnf).toEqual({ jkt: key.jkt });
    const bearer = await verifyJwt(
      unbound.body.access_token as string,
      signingKey.publicJwk,
    );
    expect(bearer).toBeDefined();
    expect(bearer?.cnf).toBeUndefined();
  });

  describe("introspection", () => {
    async function introspect(
      server: AuthorizationServer<{ client: TestClient; user: TestUser }>,
      token: string,
    ): Promise<Record<string, unknown>> {
      const response = await server.handleIntrospectionRequest(
        formRequest(
          "http://localhost/introspect",
          { token },
          basicAuthHeader(app.id, "app-secret"),
        ),
      );
      return (await response.json()) as Record<string, unknown>;
    }

    it("reports a bound token's key and DPoP type, and drops a forged cnf", async () => {
      const { server, post, password } = await setup({
        server: { introspectionClaims: () => ({ cnf: { jkt: "forged" } }) },
      });
      const key = await generateProofKey();

      const bound = await introspect(
        server,
        (await post(password, app, key)).body.access_token as string,
      );
      const bearer = await introspect(
        server,
        (await post(password, app)).body.access_token as string,
      );
      const machineToken = await introspect(
        server,
        (await post({ grant_type: "client_credentials" }, machine)).body
          .access_token as string,
      );

      expect(bound.token_type).toBe("DPoP");
      expect(bound.cnf).toEqual({ jkt: key.jkt });
      expect(bearer.token_type).toBe("Bearer");
      expect(bearer.cnf).toBeUndefined();
      expect(machineToken.active).toBe(true);
      expect(machineToken.sub).toBeUndefined();
      expect(machineToken.cnf).toBeUndefined();
    });
  });

  it("advertises ES256 proofs in metadata only when dpop is configured", async () => {
    const metadata = async (dpop: DpopOptions | null) => {
      const { server } = await setup({ dpop });
      const response = await server.handleMetadataRequest(
        new Request(`${ISSUER}/.well-known/oauth-authorization-server`),
      );
      return (await response.json()) as Record<string, unknown>;
    };

    expect(
      (await metadata({ replayStore: new MemoryDpopReplayStore() }))
        .dpop_signing_alg_values_supported,
    ).toEqual(["ES256"]);
    expect(
      (await metadata(null)).dpop_signing_alg_values_supported,
    ).toBeUndefined();
  });
});
