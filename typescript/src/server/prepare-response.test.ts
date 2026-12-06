import { Secret } from "../models/secret.ts";
import { describe, expect, it } from "vitest";
import { decodeBase64Url } from "../utils/_encoding.ts";
import { Scope } from "../models/scope.ts";
import type { Token } from "../models/token.ts";
import type { OAuth2Types } from "../models/types.ts";
import {
  basicAuthHeader,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
} from "../testing/_test_fixtures.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import type { AuthenticatedClient } from "./client-authentication.ts";
import type { Grant, TokenRequest } from "./grants/grant.ts";
import {
  generateSigningKey,
  StaticSigningKeyProvider,
} from "./signing-keys.ts";

type App = { client: TestClient; user: TestUser };

const SIGN_IN = "urn:example:sign-in";
const testUser: TestUser = { id: "user-1", username: "testuser" };
const testClient: TestClient = {
  id: "client-1",
  confidential: true,
  grants: [SIGN_IN],
  redirectUris: [],
};

type Prepare =
  | { kind: "never" }
  | { kind: "saved" }
  | { kind: "otherNonce"; nonce: string }
  | { kind: "narrowedTo"; scope: string }
  | { kind: "twice"; nonce: string };

class SignIn implements Grant<App, object> {
  readonly grantType = SIGN_IN;
  readonly issuesIdToken = true;
  readonly prepare: Prepare;
  readonly saved: Token<App>[] = [];

  constructor(prepare: Prepare) {
    this.prepare = prepare;
  }

  authenticateClient(): Promise<AuthenticatedClient<TestClient>> {
    return Promise.resolve({
      client: testClient,
      method: "client_secret_basic",
    });
  }

  async token({ body, prepareResponse }: TokenRequest): Promise<Token<App>> {
    const token: Token<App> = {
      accessToken: new Secret("access-1"),
      accessTokenExpiresAt: new Date(Date.now() + 600_000),
      client: testClient,
      user: testUser,
      scope: new Scope(String(body.get("scope"))),
      nonce: "issued",
    };
    const asTypes = (value: Token<App>) => value as Token<OAuth2Types>;
    switch (this.prepare.kind) {
      case "never":
        break;
      case "saved":
        await prepareResponse?.(asTypes(token));
        break;
      case "otherNonce":
        await prepareResponse?.(
          asTypes({ ...token, nonce: this.prepare.nonce }),
        );
        break;
      case "narrowedTo":
        await prepareResponse?.(asTypes(token));
        token.scope = new Scope(this.prepare.scope);
        break;
      case "twice":
        await prepareResponse?.(
          asTypes({ ...token, nonce: this.prepare.nonce }),
        );
        await prepareResponse?.(asTypes(token));
        break;
    }
    this.saved.push(token);
    return token;
  }
}

async function createServer(
  prepare: Prepare,
  userClaims: (user: TestUser, scope?: Scope | null) => Record<string, unknown>,
) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
  });
  await userService.add(testUser, "password");
  await clientService.add(testClient, "secret");
  const grant = new SignIn(prepare);
  const server = new AuthorizationServer<App>({
    resolve: () => ({
      services: { clientService, tokenService },
      issuer: "https://auth.example.com",
    }),
    grants: { extra: [grant] },
    signingKeys: new StaticSigningKeyProvider([await generateSigningKey()]),
    userClaims,
  });
  return { server, grant };
}

async function signIn(
  server: AuthorizationServer<App>,
  scope: string,
): Promise<{ status: number; body: Record<string, unknown> }> {
  const response = await server.handleTokenRequest(
    tokenRequest(
      { grant_type: SIGN_IN, scope },
      basicAuthHeader("client-1", "secret"),
    ),
  );
  return {
    status: response.status,
    body: (await response.json()) as Record<string, unknown>,
  };
}

function idTokenClaims(idToken: unknown): Record<string, unknown> {
  expect(typeof idToken).toBe("string");
  const payload = (idToken as string).split(".")[1]!;
  return JSON.parse(new TextDecoder().decode(decodeBase64Url(payload)));
}

function recordingClaims() {
  const scopes: (string | undefined)[] = [];
  const userClaims = (_user: TestUser, scope?: Scope | null) => {
    scopes.push(scope?.toString());
    return {};
  };
  return { scopes, userClaims };
}

describe("TokenRequest.prepareResponse", () => {
  it("answers with the ID token built before the save", async () => {
    const { scopes, userClaims } = recordingClaims();
    const { server } = await createServer({ kind: "saved" }, userClaims);
    const { status, body } = await signIn(server, "openid");
    expect(status).toBe(200);
    expect(idTokenClaims(body.id_token).nonce).toBe("issued");
    expect(scopes).toStrictEqual(["openid"]);
  });

  it("builds the ID token after the save for a grant that never prepares", async () => {
    const { scopes, userClaims } = recordingClaims();
    const { server } = await createServer({ kind: "never" }, userClaims);
    const { status, body } = await signIn(server, "openid");
    expect(status).toBe(200);
    expect(idTokenClaims(body.id_token).nonce).toBe("issued");
    expect(scopes).toStrictEqual(["openid"]);
  });

  it("rebuilds the ID token when the grant returns another token than it prepared", async () => {
    const { scopes, userClaims } = recordingClaims();
    const { server } = await createServer(
      { kind: "otherNonce", nonce: "prepared" },
      userClaims,
    );
    const { body } = await signIn(server, "openid");
    expect(idTokenClaims(body.id_token).nonce).toBe("issued");
    expect(scopes).toHaveLength(2);
  });

  it("rebuilds the ID token when the saved token has another scope", async () => {
    const { scopes, userClaims } = recordingClaims();
    const { server } = await createServer(
      { kind: "narrowedTo", scope: "openid" },
      userClaims,
    );
    const { body } = await signIn(server, "openid profile");
    expect(body.scope).toBe("openid");
    expect(idTokenClaims(body.id_token).sub).toBe("user-1");
    expect(scopes).toStrictEqual(["openid profile", "openid"]);
  });

  it("answers with the last prepared ID token", async () => {
    const { scopes, userClaims } = recordingClaims();
    const { server } = await createServer(
      { kind: "twice", nonce: "first" },
      userClaims,
    );
    const { body } = await signIn(server, "openid");
    expect(idTokenClaims(body.id_token).nonce).toBe("issued");
    expect(scopes).toHaveLength(2);
  });

  it("saves nothing when the prepared ID token fails", async () => {
    const { server, grant } = await createServer({ kind: "saved" }, () => {
      throw new Error("hook-internal-marker");
    });
    const { status, body } = await signIn(server, "openid");
    expect(status).toBe(500);
    expect(body.error).toBe("server_error");
    expect(JSON.stringify(body)).not.toContain("hook-internal-marker");
    expect(grant.saved).toHaveLength(0);
  });
});
