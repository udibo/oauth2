import { describe, expect, it } from "vitest";
import type { AccessTokenFormat } from "../models/client.ts";
import {
  basicAuthHeader,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
} from "../testing/_test_fixtures.ts";
import { encodeBase64Url } from "../utils/_encoding.ts";
import { AuthorizationServer } from "./authorization-server.ts";
import { CombinedTokenReader } from "./combined-token-reader.ts";
import { ClientCredentialsGrant } from "./grants/client-credentials.ts";
import { IntrospectionTokenReader } from "./introspection-token-reader.ts";
import { JwksTokenReader } from "./jwks-token-reader.ts";
import {
  generateSigningKey,
  jwtTokenGenerator,
  RotatingSigningKeyProvider,
  type SigningAlgorithm,
  type SigningKey,
  type SigningKeyProvider,
  signJwt,
} from "./signing-keys.ts";
import type { TokenReader } from "./services/token.ts";
import { defaultTokenPolicy } from "./services/token.ts";

const ISSUER = "https://auth.example.com";
const API = "https://api.example.com";

type SwitchableClient = TestClient & {
  accessTokenFormat?: AccessTokenFormat;
  accessTokenSignedResponseAlg?: SigningAlgorithm;
};

class SwitchableKeys implements SigningKeyProvider {
  provider: RotatingSigningKeyProvider;

  constructor(current: SigningKey[]) {
    this.provider = new RotatingSigningKeyProvider({ current });
  }

  get signingAlgorithms(): readonly SigningAlgorithm[] {
    return this.provider.signingAlgorithms;
  }

  getSigningKey(alg?: SigningAlgorithm): Promise<SigningKey> {
    return this.provider.getSigningKey(alg);
  }

  getPublicJwks(): Promise<{ keys: JsonWebKey[] }> {
    return this.provider.getPublicJwks();
  }
}

async function createDeployment(keys: SigningKey[]) {
  const userService = new MemoryUserService();
  const clientService = new MemoryClientService<{
    client: SwitchableClient;
    user: TestUser;
  }>({
    userService,
  });
  const signingKeys = new SwitchableKeys(keys);
  const tokenService = new MemoryTokenStore<{
    client: SwitchableClient;
    user: TestUser;
  }>({
    clientService,
    userService,
  });
  const tokenPolicy = defaultTokenPolicy<{
    client: SwitchableClient;
    user: TestUser;
  }>();
  const tokenGenerator = jwtTokenGenerator<{
    client: SwitchableClient;
    user: TestUser;
  }>({
    signingKeys,
    issuer: ISSUER,
    audience: API,
  });
  const client: SwitchableClient = {
    id: "orders-client",
    confidential: true,
    grants: ["client_credentials"],
  };
  await clientService.add(client, "client-secret");
  await clientService.add(
    { id: "orders-api", confidential: true, grants: [] },
    "api-secret",
  );
  const server = new AuthorizationServer<{
    client: SwitchableClient;
    user: TestUser;
  }>({
    resolve: () => ({
      services: { clientService, tokenService, tokenPolicy, tokenGenerator },
      issuer: ISSUER,
    }),
    grants: {
      clientCredentials: new ClientCredentialsGrant(),
    },
    signingKeys,
  });
  const issue = async (): Promise<string> => {
    const response = await server.handleTokenRequest(
      tokenRequest(
        { grant_type: "client_credentials" },
        basicAuthHeader(client.id, "client-secret"),
      ),
    );
    expect(response.status).toBe(200);
    return (await response.json()).access_token;
  };
  const introspected: string[] = [];
  const reader = new CombinedTokenReader<{
    client: SwitchableClient;
    user: TestUser;
  }>({
    jwt: new JwksTokenReader({
      issuer: ISSUER,
      audience: API,
      jwksUri: `${ISSUER}/jwks`,
      cacheMaxAgeMs: 0,
      minFetchIntervalMs: 0,
      getClient: (claims) => ({ id: String(claims.client_id) }),
      fetch: () => server.handleJwksRequest(new Request(`${ISSUER}/jwks`)),
    }),
    introspection: new IntrospectionTokenReader({
      introspectionEndpoint: `${ISSUER}/introspect`,
      clientId: "orders-api",
      clientSecret: "api-secret",
      getClient: (data) => ({ id: String(data.client_id) }),
      fetch: (url, init) => {
        introspected.push(
          new URLSearchParams(String(init?.body)).get("token") ?? "",
        );
        return server.handleIntrospectionRequest(
          new Request(String(url), init),
        );
      },
    }),
  });
  return { client, signingKeys, issue, reader, introspected };
}

describe("CombinedTokenReader", () => {
  it("keeps accepting tokens issued before and after a client switches from opaque to JWT and back", async () => {
    const { client, issue, reader, introspected } = await createDeployment([
      await generateSigningKey(),
    ]);

    client.accessTokenFormat = "opaque";
    const opaque = await issue();
    client.accessTokenFormat = "jwt";
    const jwt = await issue();
    client.accessTokenFormat = "opaque";
    const opaqueAgain = await issue();

    expect(opaque.split(".")).toHaveLength(1);
    expect(jwt.split(".")).toHaveLength(3);
    for (const token of [opaque, jwt, opaqueAgain]) {
      expect((await reader.getToken(token))?.client.id).toBe("orders-client");
    }
    expect(introspected).toStrictEqual([opaque, opaqueAgain]);
  });

  it("keeps accepting tokens signed before and after the issuer adds an algorithm and retires the old one", async () => {
    const es256 = await generateSigningKey();
    const rs256 = await generateSigningKey({ alg: "RS256" });
    const { signingKeys, issue, reader, introspected } = await createDeployment(
      [es256],
    );

    const beforeAdd = await issue();
    signingKeys.provider = new RotatingSigningKeyProvider({
      current: [rs256, es256],
    });
    const afterAdd = await issue();
    signingKeys.provider = new RotatingSigningKeyProvider({
      current: [rs256],
      previous: [es256],
    });
    const afterRetire = await issue();

    for (const token of [beforeAdd, afterAdd, afterRetire]) {
      expect((await reader.getToken(token))?.client.id).toBe("orders-client");
    }
    expect(introspected).toStrictEqual([]);
  });

  it("refuses a JWT whose header names a different algorithm from its key, without asking introspection", async () => {
    const es256 = await generateSigningKey();
    const { issue, reader, introspected } = await createDeployment([es256]);
    const genuine = await issue();
    const [, payload, signature] = genuine.split(".");
    const relabelled = `${encodeBase64Url(
      new TextEncoder().encode(
        JSON.stringify({ alg: "RS256", typ: "at+jwt", kid: es256.kid }),
      ),
    )}.${payload}.${signature}`;

    expect(await reader.getToken(relabelled)).toBeUndefined();
    expect(introspected).toStrictEqual([]);
  });

  it("sends a JWT that is not an access token to introspection, which does not know it", async () => {
    const es256 = await generateSigningKey();
    const { reader, introspected } = await createDeployment([es256]);
    const idTokenShaped = await signJwt(es256, {
      iss: ISSUER,
      aud: API,
      sub: "user-1",
      client_id: "orders-client",
      exp: Math.floor(Date.now() / 1000) + 3600,
    });

    expect(await reader.getToken(idTokenShaped)).toBeUndefined();
    expect(introspected).toStrictEqual([idTokenShaped]);
  });

  it("routes by token shape: an at+jwt to the JWT reader, anything else to introspection", async () => {
    const seen: string[] = [];
    const recorder = (name: string) => ({
      getToken: (token: string) => {
        seen.push(`${name}:${token}`);
        return Promise.resolve(undefined);
      },
    });
    const reader = new CombinedTokenReader<{
      client: TestClient;
      user: TestUser;
    }>({
      jwt: recorder("jwt"),
      introspection: recorder("introspection"),
    });
    const header = (value: unknown): string =>
      encodeBase64Url(new TextEncoder().encode(JSON.stringify(value)));
    const atJwt = `${header({ alg: "ES256", typ: "at+jwt" })}.e30.c2ln`;
    const prefixed = `${header({ alg: "ES256", typ: "application/AT+JWT" })}.e30.c2ln`;
    const plainJwt = `${header({ alg: "ES256", typ: "JWT" })}.e30.c2ln`;
    const untyped = `${header({ alg: "ES256" })}.e30.c2ln`;
    const numericType = `${header({ alg: "ES256", typ: 1 })}.e30.c2ln`;
    const nullHeader = `${header(null)}.e30.c2ln`;
    const stringHeader = `${header("at+jwt")}.e30.c2ln`;
    const encrypted = `${header({ alg: "RSA-OAEP", enc: "A256GCM", typ: "at+jwt" })}.a.b.c.d`;

    for (const token of [
      atJwt,
      prefixed,
      plainJwt,
      untyped,
      numericType,
      nullHeader,
      stringHeader,
      encrypted,
      "opaque-token",
      "a.b.c",
    ]) {
      await reader.getToken(token);
    }

    expect(seen).toStrictEqual([
      `jwt:${atJwt}`,
      `jwt:${prefixed}`,
      `introspection:${plainJwt}`,
      `introspection:${untyped}`,
      `introspection:${numericType}`,
      `introspection:${nullHeader}`,
      `introspection:${stringHeader}`,
      `introspection:${encrypted}`,
      "introspection:opaque-token",
      "introspection:a.b.c",
    ]);
  });

  it("routes the JWT types it is given", async () => {
    const seen: string[] = [];
    const reader = new CombinedTokenReader<{
      client: TestClient;
      user: TestUser;
    }>({
      jwt: {
        getToken: () => {
          seen.push("jwt");
          return Promise.resolve(undefined);
        },
      },
      introspection: {
        getToken: () => {
          seen.push("introspection");
          return Promise.resolve(undefined);
        },
      },
      jwtTypes: ["application/AT+JWT", "application/JWT"],
    });
    const plainJwt = `${encodeBase64Url(
      new TextEncoder().encode(JSON.stringify({ alg: "ES256", typ: "JWT" })),
    )}.e30.c2ln`;

    await reader.getToken(plainJwt);

    expect(seen).toStrictEqual(["jwt"]);
  });

  it("refuses an empty jwtTypes, which would leave every JWT to introspection", () => {
    const reader: TokenReader<{ client: TestClient; user: TestUser }> = {
      getToken: () => Promise.resolve(undefined),
    };

    expect(
      () =>
        new CombinedTokenReader<{ client: TestClient; user: TestUser }>({
          jwt: reader,
          introspection: reader,
          jwtTypes: [],
        }),
    ).toThrow(
      new TypeError(
        "CombinedTokenReader jwtTypes must name at least one JWT access token type",
      ),
    );
  });
});
