import { assert, describe, expect, it, vi } from "vitest";
import type { AuthorizationCode } from "../models/authorization-code.ts";
import { Scope } from "../models/scope.ts";
import type { ActorClaim } from "../models/token.ts";
import {
  basicAuthHeader,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  withServices,
} from "../testing/_test_fixtures.ts";
import { generateCodeChallenge, generateCodeVerifier } from "../utils/pkce.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import { AuthorizationCodeGrant } from "./grants/authorization-code.ts";
import { RefreshTokenGrant } from "./grants/refresh-token.ts";
import {
  generateSigningKey,
  StaticSigningKeyProvider,
  verifyJwt,
} from "./signing-keys.ts";
import type { AuthenticationRequest } from "../models/authentication.ts";
import { defaultTokenPolicy, opaqueTokenGenerator } from "./services/token.ts";

type App = { client: TestClient; user: TestUser };

const ISSUER = "https://auth.example.com";
const REDIRECT = "https://client.example.com/callback";
const SECRET = "synthetic-secret";
const CLIENT: TestClient = {
  id: "app",
  confidential: true,
  grants: ["authorization_code", "refresh_token"],
  redirectUris: [REDIRECT],
};
const ALICE: TestUser = { id: "alice", username: "alice" };
const SUPPORT: ActorClaim = { sub: "support-7", client_id: "support-console" };
const KEY = await generateSigningKey();

interface FixtureOptions {
  dropActor?: "code" | "token";
  scope?: string;
  authorizedScope?: string;
  userClaims?: Record<string, unknown>;
  consent?: (authentication?: AuthenticationRequest) => void;
}

async function fixture(actor: unknown, options: FixtureOptions = {}) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  await userService.add(ALICE, "unused");
  await clientService.add(CLIENT, SECRET);
  const authorizationCodeService = new MemoryAuthorizationCodeService<App>({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
    authorizationCodeService,
  });
  if (options.dropActor === "code") {
    const get = authorizationCodeService.get.bind(authorizationCodeService);
    authorizationCodeService.get = async (code) => {
      const found = await get(code);
      if (found) delete (found as AuthorizationCode<App>).actor;
      return found;
    };
  }
  if (options.dropActor === "token") {
    const getToken = tokenService.getToken.bind(tokenService);
    tokenService.getToken = async (accessToken) => {
      const found = await getToken(accessToken);
      if (found) delete found.actor;
      return found;
    };
  }
  const tokenGenerator = opaqueTokenGenerator<App>();
  const generateAccessToken = vi.spyOn(tokenGenerator, "generateAccessToken");
  const writes: string[] = [];
  for (const [label, store] of [
    ["codes", authorizationCodeService],
    ["tokens", tokenService],
  ] as const) {
    for (const method of ["save", "saveRefreshToken", "revoke"] as const) {
      const original = (store as unknown as Record<string, unknown>)[method];
      if (typeof original !== "function") continue;
      (store as unknown as Record<string, unknown>)[method] = (
        ...args: unknown[]
      ) => {
        writes.push(`${label}.${method}`);
        return (original as (...a: unknown[]) => unknown).apply(store, args);
      };
    }
  }
  const services = {
    clientService,
    tokenService,
    tokenPolicy: defaultTokenPolicy<App>(),
    tokenGenerator,
    authorizationCodeService,
  };
  const server = new AuthorizationServer({
    resolve: () => ({ services, issuer: ISSUER }),
    signingKeys: new StaticSigningKeyProvider([KEY]),
    userClaims: () => ({ name: "Alice", ...options.userClaims }),
    grants: {
      authorizationCode: withServices(new AuthorizationCodeGrant(), services),
      refreshToken: withServices(new RefreshTokenGrant(), services),
    },
  });
  const verifier = generateCodeVerifier();
  const challenge = await generateCodeChallenge(verifier);

  async function authorize(): Promise<Response> {
    const url = new URL(`${ISSUER}/authorize`);
    for (const [name, value] of Object.entries({
      response_type: "code",
      client_id: CLIENT.id,
      redirect_uri: REDIRECT,
      state: "synthetic-state",
      scope: options.scope ?? "read",
      code_challenge: challenge,
      code_challenge_method: "S256",
    })) {
      url.searchParams.set(name, value);
    }
    return await server.handleAuthorizeRequest(
      new Request(url),
      async () => ({
        user: ALICE,
        authorizedScope: new Scope(options.authorizedScope ?? "read"),
        actor: actor as ActorClaim,
      }),
      async (_client, _scope, _user, authentication) => {
        options.consent?.(authentication);
        return { approved: true };
      },
    );
  }

  async function exchange(code: string): Promise<Response> {
    return await server.handleTokenRequest(
      new Request(`${ISSUER}/token`, {
        method: "POST",
        headers: basicAuthHeader(CLIENT.id, SECRET),
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code,
          redirect_uri: REDIRECT,
          code_verifier: verifier,
        }),
      }),
    );
  }

  async function introspect(token: string): Promise<Record<string, unknown>> {
    const response = await server.handleIntrospectionRequest(
      new Request(`${ISSUER}/introspect`, {
        method: "POST",
        headers: basicAuthHeader(CLIENT.id, SECRET),
        body: new URLSearchParams({ token }),
      }),
    );
    return (await response.json()) as Record<string, unknown>;
  }

  async function userInfo(token: string): Promise<Record<string, unknown>> {
    const response = await server.handleUserInfoRequest(
      new Request(`${ISSUER}/userinfo`, {
        headers: { authorization: `Bearer ${token}` },
      }),
    );
    expect(response.status).toBe(200);
    return (await response.json()) as Record<string, unknown>;
  }

  return {
    authorize,
    exchange,
    introspect,
    userInfo,
    generateAccessToken,
    tokenService,
    writes,
  };
}

function codeOf(response: Response): string {
  expect(response.status).toBe(302);
  const location = new URL(response.headers.get("location")!);
  const code = location.searchParams.get("code");
  assert(code, location.search);
  return code;
}

describe("an actor returned by authenticateUser", () => {
  it("names the actor in the access token and issues no refresh token", async () => {
    const actor = { ...SUPPORT, act: { sub: "agent", client_id: "agent-app" } };
    const {
      authorize,
      exchange,
      introspect,
      generateAccessToken,
      tokenService,
    } = await fixture(actor);
    const response = await exchange(codeOf(await authorize()));
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body.refresh_token).toBeUndefined();
    expect(generateAccessToken).toHaveBeenCalledWith(
      expect.objectContaining({
        extensions: expect.objectContaining({ actor }),
      }),
    );
    const stored = await tokenService.getToken(String(body.access_token));
    expect(stored?.actor).toStrictEqual(actor);
    expect(await introspect(String(body.access_token))).toMatchObject({
      active: true,
      sub: ALICE.id,
      act: actor,
    });
  });

  it("keeps the refresh token for a code without an actor", async () => {
    const { authorize, exchange } = await fixture(undefined);
    const response = await exchange(codeOf(await authorize()));
    const body = (await response.json()) as Record<string, unknown>;
    expect(typeof body.refresh_token).toBe("string");
  });

  it("refuses a malformed actor before issuing a code", async () => {
    for (const actor of [
      { sub: "support-7" },
      { sub: "", client_id: "support-console" },
      { sub: "support-7", client_id: "support-console", act: { sub: "x" } },
    ]) {
      const { authorize } = await fixture(actor);
      const response = await authorize();
      expect(response.status).toBe(302);
      const location = new URL(response.headers.get("location")!);
      expect(location.searchParams.get("error")).toBe("server_error");
      expect(location.searchParams.get("code")).toBeNull();
    }
  });

  it("keeps only sub, client_id and act from the actor", async () => {
    const { authorize, exchange, tokenService } = await fixture({
      ...SUPPORT,
      role: "support",
    });
    const body = (await (await exchange(codeOf(await authorize()))).json()) as {
      access_token: string;
    };
    expect(
      (await tokenService.getToken(body.access_token))?.actor,
    ).toStrictEqual(SUPPORT);
  });

  it("refuses to issue a code whose store dropped the actor", async () => {
    const { authorize } = await fixture(SUPPORT, { dropActor: "code" });
    const location = new URL((await authorize()).headers.get("location")!);
    expect(location.searchParams.get("error")).toBe("server_error");
    expect(location.searchParams.get("code")).toBeNull();
  });

  it("revokes and refuses a token whose store dropped the actor", async () => {
    const { authorize, exchange } = await fixture(SUPPORT, {
      dropActor: "token",
    });
    const response = await exchange(codeOf(await authorize()));
    expect(response.status).toBe(500);
    expect(await response.json()).toMatchObject({ error: "server_error" });
  });

  it("names the actor in the ID token and at UserInfo", async () => {
    const actor = { ...SUPPORT, act: { sub: "agent", client_id: "agent-app" } };
    const { authorize, exchange, userInfo } = await fixture(actor, {
      scope: "openid read",
      authorizedScope: "openid read",
    });
    const body = (await (await exchange(codeOf(await authorize()))).json()) as {
      access_token: string;
      id_token: string;
    };
    const idToken = await verifyJwt(body.id_token, KEY.publicJwk);
    expect(idToken).toMatchObject({ sub: ALICE.id, act: actor });
    expect(await userInfo(body.access_token)).toStrictEqual({
      name: "Alice",
      sub: ALICE.id,
      act: actor,
    });
  });

  it("never lets userClaims set act", async () => {
    for (const actor of [undefined, SUPPORT]) {
      const { authorize, exchange, userInfo } = await fixture(actor, {
        scope: "openid read",
        authorizedScope: "openid read",
        userClaims: { act: { sub: "forged", client_id: "forged" } },
      });
      const body = (await (
        await exchange(codeOf(await authorize()))
      ).json()) as {
        access_token: string;
        id_token: string;
      };
      const idToken = await verifyJwt(body.id_token, KEY.publicJwk);
      expect(idToken?.act).toStrictEqual(actor);
      expect((await userInfo(body.access_token)).act).toStrictEqual(actor);
    }
  });

  it("drops offline_access from the code and issues no refresh token", async () => {
    const { authorize, exchange, introspect } = await fixture(SUPPORT, {
      scope: "read offline_access",
      authorizedScope: "read offline_access",
    });
    const body = (await (await exchange(codeOf(await authorize()))).json()) as {
      access_token: string;
      scope: string;
      refresh_token?: string;
    };
    expect(body.refresh_token).toBeUndefined();
    expect(body.scope).toBe("read");
    expect((await introspect(body.access_token)).scope).toBe("read");
  });

  it("tells the consent handler about the actor", async () => {
    const seen: (AuthenticationRequest | undefined)[] = [];
    for (const actor of [SUPPORT, undefined]) {
      const { authorize } = await fixture(actor, {
        scope: "read write",
        consent: (authentication) => seen.push(authentication),
      });
      codeOf(await authorize());
    }
    expect(seen[0]?.actor).toStrictEqual(SUPPORT);
    expect(seen[1]?.actor).toBeUndefined();
  });

  it("writes only the authorization code at the authorization endpoint", async () => {
    const { authorize, writes } = await fixture(SUPPORT, {
      scope: "read write",
    });
    codeOf(await authorize());
    expect(writes).toStrictEqual(["codes.save"]);
  });

  it("refuses a malformed actor before the consent handler runs", async () => {
    const seen: unknown[] = [];
    const { authorize } = await fixture(
      { sub: "support-7" },
      {
        scope: "read write",
        consent: (authentication) => seen.push(authentication),
      },
    );
    const location = new URL((await authorize()).headers.get("location")!);
    expect(location.searchParams.get("error")).toBe("server_error");
    expect(seen).toStrictEqual([]);
  });
});
