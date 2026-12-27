/// <reference types="node" />
// node --expose-gc benchmarks/oauth.ts [case ...]
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { Secret } from "../src/models/secret.ts";
import { AccessDeniedError, InvalidTokenError } from "../src/errors.ts";
import { hashPassword } from "../src/identity/password.ts";
import { EncryptedCookieSessionStore } from "../src/adapters/_shared/bff/session-store.ts";
import { ResourceServer } from "../src/server/resource-server.ts";
import { JwksTokenReader } from "../src/server/jwks-token-reader.ts";
import { MemoryDpopReplayStore } from "../src/server/dpop.ts";
import {
  accessTokenHash,
  createProof,
  generateProofKey,
} from "../src/server/_test_dpop.ts";
import {
  basicAuthHeader,
  tokenRequest,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  testChallenge,
  testVerifier,
} from "../src/testing/_test_fixtures.ts";
import { AuthorizationServer } from "../src/server/authorization-server.ts";
import { ClientCredentialsGrant } from "../src/server/grants/client-credentials.ts";
import { RefreshTokenGrant } from "../src/server/grants/refresh-token.ts";
import { AuthorizationCodeGrant } from "../src/server/grants/authorization-code.ts";
import { isPublicSuffix } from "../src/server/public-suffix/mod.ts";
import {
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "../src/server/services/token.ts";

type App = { client: TestClient; user: TestUser };
const issuer = "https://auth.example.com",
  origin = "https://api.example.com";
const user = { id: "user-1", username: "testuser" };
const client: TestClient = {
  id: "client-1",
  grants: ["client_credentials", "authorization_code", "refresh_token"],
  redirectUris: ["https://example.com/callback"],
};

async function grants(name: string, count: number) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<App>({ userService });
  const authorizationCodeService = new MemoryAuthorizationCodeService<App>({
    clientService,
    userService,
  });
  const tokenService = new MemoryTokenStore<App>({
    clientService,
    userService,
    authorizationCodeService,
  });
  await userService.add(user, "password");
  await clientService.add(client, "secret", user.id);
  const services = {
    clientService,
    tokenService,
    authorizationCodeService,
    tokenPolicy: defaultTokenPolicy<App>(),
    tokenGenerator: opaqueTokenGenerator<App>(),
  };
  const server = new AuthorizationServer({
    resolve: () => ({ issuer, services }),
    isPublicSuffix,
    grants: {
      authorizationCode: new AuthorizationCodeGrant({
        allowRefreshToken: true,
      }),
      clientCredentials: new ClientCredentialsGrant(),
      refreshToken: new RefreshTokenGrant(),
    },
  });
  const requests: Request[] = [];
  for (let i = 0; i < count; i++) {
    const value = crypto.randomUUID();
    let fields: Record<string, string> = { grant_type: "client_credentials" };
    if (name === "code") {
      await authorizationCodeService.save({
        code: new Secret(value),
        challenge: testChallenge,
        user,
        client,
        expiresAt: new Date(Date.now() + 600000),
      });
      fields = {
        grant_type: "authorization_code",
        code: value,
        code_verifier: testVerifier,
      };
    } else if (name === "refresh") {
      await tokenService.saveRefreshToken({
        accessToken: new Secret(crypto.randomUUID()),
        refreshToken: new Secret(value),
        client,
        user,
      });
      fields = { grant_type: "refresh_token", refresh_token: value };
    }
    requests.push(tokenRequest(fields, basicAuthHeader(client.id, "secret")));
  }
  return async (i: number) => {
    assert.equal((await server.handleTokenRequest(requests[i])).status, 200);
  };
}

async function resource(name: string, count: number) {
  const proof = await generateProofKey();
  const { privateKey, publicKey } = await crypto.subtle.generateKey(
    { name: "ECDSA", namedCurve: "P-256" },
    true,
    ["sign", "verify"],
  );
  const jwk = {
    ...(await crypto.subtle.exportKey("jwk", publicKey)),
    kid: "key",
    alg: "ES256",
  };
  let fetches = 0;
  const tokenService = new JwksTokenReader<App>({
    issuer,
    audience: origin,
    jwksUri: issuer + "/jwks",
    getClient: () => client,
    getUser: () => user,
    fetch: () => {
      fetches++;
      return Promise.resolve(Response.json({ keys: [jwk] }));
    },
  });
  const api = new ResourceServer<App>({
    resolve: () => ({ origin, services: { tokenService } }),
    ...(name === "dpop"
      ? { dpop: { replayStore: new MemoryDpopReplayStore() } }
      : {}),
  });
  const now = Math.floor(Date.now() / 1000);
  const segment = (value: unknown) =>
    Buffer.from(JSON.stringify(value)).toString("base64url");
  const claims = {
    iss: issuer,
    aud: origin,
    sub: user.id,
    client_id: client.id,
    iat: now - 60,
    exp: now + (name === "expired" ? -45 : 3600),
    jti: "token-1",
    scope: "read write",
    ...(name === "dpop" ? { cnf: { jkt: proof.jkt } } : {}),
  };
  const input =
    segment({ alg: "ES256", kid: "key", typ: "at+jwt" }) +
    "." +
    segment(claims);
  const data = Buffer.from(input);
  const alg = { name: "ECDSA", hash: "SHA-256" };
  const signature = await crypto.subtle.sign(alg, privateKey, data);
  const token = input + "." + Buffer.from(signature).toString("base64url");
  if (name === "signature")
    return async () => {
      assert(await crypto.subtle.verify(alg, publicKey, signature, data));
    };
  await tokenService.getToken(token);
  const url = origin + "/";
  const requests: Request[] = [];
  const ath = await accessTokenHash(token);
  for (let i = 0; i < count; i++) {
    const headers: Record<string, string> = {};
    if (name === "dpop") {
      headers.authorization = "DPoP " + token;
      headers.dpop = await createProof(proof, { htm: "GET", htu: url, ath });
    } else if (name !== "missing")
      headers.authorization =
        "Bearer " + (name === "broken" ? "broken" : token);
    requests.push(new Request(url, { headers }));
  }
  const refusal =
    name === "missing"
      ? AccessDeniedError
      : ["expired", "broken"].includes(name)
        ? InvalidTokenError
        : undefined;
  return async (i: number) => {
    try {
      await api.authenticate(requests[i]);
    } catch (error) {
      assert.equal(fetches, 1);
      if (refusal && error instanceof refusal) return;
      throw error;
    }
    assert(!refusal);
    assert.equal(fetches, 1);
  };
}

async function prepare(name: string, count: number) {
  if (["code", "refresh", "credentials"].includes(name))
    return grants(name, count);
  if (name === "password")
    return async () => {
      await hashPassword("benchmark", crypto.randomUUID());
    };
  if (name === "cookie") {
    const store = new EncryptedCookieSessionStore({
      secret: crypto.randomUUID(),
    });
    const cookie = await store.create({
      tokens: { tokenType: "Bearer", accessToken: new Secret("access") },
      refreshToken: new Secret("refresh"),
      user: { sub: user.id },
      createdAtMs: Date.now(),
      updatedAtMs: Date.now(),
    });
    return async () => {
      const data = await store.read(cookie);
      assert(data);
      assert(await store.update(cookie, data));
    };
  }
  return resource(name, count);
}

async function measure(name: string) {
  if (name === "load") {
    const script =
      "const t=performance.now();await import('./src/server/mod.ts');console.log(performance.now()-t)";
    return Array.from({ length: 7 }, () =>
      Number(
        execFileSync(process.execPath, ["--input-type=module", "-e", script]),
      ),
    ).sort((a, b) => a - b)[3];
  }
  const count = name === "password" ? 2 : name === "dpop" ? 500 : 1500;
  const op = await prepare(name, count);
  const start = performance.now();
  for (let i = 0; i < count; i++) await op(i);
  return (performance.now() - start) / count;
}

async function memory() {
  assert(global.gc, "Run with --expose-gc");
  const op = await resource("bearer", 1);
  for (let i = 0; i < 10000; i++) await op(0);
  for (let n = 0; n <= 100000; n += 10000) {
    if (n) for (let i = 0; i < 10000; i++) await op(0);
    global.gc();
    console.log(n, process.memoryUsage());
  }
}

const cases = [
  "bearer",
  "signature",
  "dpop",
  "code",
  "refresh",
  "credentials",
  "cookie",
  "missing",
  "broken",
  "expired",
  "password",
  "load",
  "memory",
];
console.log(process.version, process.versions.openssl);
for (const name of process.argv.length > 2 ? process.argv.slice(2) : cases) {
  assert(cases.includes(name));
  if (name === "memory") {
    await memory();
    continue;
  }
  await measure(name);
  let last = await measure(name);
  for (let i = 0; ; i++) {
    const ms = await measure(name);
    console.log(name, last, ms, "ms");
    if (Math.abs(ms / last - 1) < 0.05) {
      console.log("mean", name, 2000 / (last + ms), "ops/s");
      break;
    }
    assert(i < 24, "unstable " + name);
    last = ms;
  }
}
