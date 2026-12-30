import { Secret, SECRET_PLACEHOLDER } from "../models/secret.ts";
import { Scope } from "../models/scope.ts";
import { afterEach, assert, describe, expect, it, vi } from "vitest";
import { FakeTime } from "../_test_fake-time.ts";
import { rejection, thrown } from "../_test_assert.ts";
import {
  InvalidTokenError,
  ServerError,
  TemporarilyUnavailableError,
} from "../errors.ts";
import { base64urlDecode, base64urlEncode } from "../utils/crypto.ts";
import { hangUntilAborted, stubDenoRuntime } from "../_test_deno-runtime.ts";
import {
  JwksTokenReader,
  type JwksTokenReaderOptions,
} from "./jwks-token-reader.ts";
import { ResourceServer } from "./resource-server.ts";
import {
  generateSigningKey,
  jwtTokenGenerator,
  type SigningKey,
  StaticSigningKeyProvider,
} from "./signing-keys.ts";
import { serve } from "../_test_server.ts";
import { mlDsaSupported } from "../_test_ml-dsa.ts";

const ISSUER = "https://auth.example.com";
const AUDIENCE = "https://api.example.com";
const JWKS_URI = `${ISSUER}/jwks`;
const OAUTH_METADATA_URL = `${ISSUER}/.well-known/oauth-authorization-server`;
const OIDC_METADATA_URL = `${ISSUER}/.well-known/openid-configuration`;
const ALWAYS_STALE = Number.NEGATIVE_INFINITY;
const NEVER_THROTTLED = Number.NEGATIVE_INFINITY;

interface TestClient {
  id: string;
}

interface TestUser {
  id: string;
}

type PublishedJwk = JsonWebKey & { kid?: string };

interface TestKey {
  kid: string;
  alg: string;
  privateKey: CryptoKey;
  jwk: PublishedJwk;
}

const encoder = new TextEncoder();

const generateParams: Record<string, EcKeyGenParams | RsaHashedKeyGenParams> = {
  ES256: { name: "ECDSA", namedCurve: "P-256" },
  ES384: { name: "ECDSA", namedCurve: "P-384" },
  RS256: {
    name: "RSASSA-PKCS1-v1_5",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
  PS256: {
    name: "RSA-PSS",
    modulusLength: 2048,
    publicExponent: new Uint8Array([1, 0, 1]),
    hash: "SHA-256",
  },
};

const signParams: Record<
  string,
  AlgorithmIdentifier | EcdsaParams | RsaPssParams
> = {
  ES256: { name: "ECDSA", hash: "SHA-256" },
  ES384: { name: "ECDSA", hash: "SHA-384" },
  RS256: { name: "RSASSA-PKCS1-v1_5" },
  PS256: { name: "RSA-PSS", saltLength: 32 },
};

async function createKey(kid: string, alg = "ES256"): Promise<TestKey> {
  const pair = (await crypto.subtle.generateKey(generateParams[alg], true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  const jwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  return { kid, alg, privateKey: pair.privateKey, jwk: { ...jwk, kid, alg } };
}

function claimsFor(
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const now = Math.floor(Date.now() / 1000);
  return {
    iss: ISSUER,
    sub: "user-1",
    client_id: "my-client",
    aud: AUDIENCE,
    iat: now,
    exp: now + 3600,
    jti: crypto.randomUUID(),
    scope: "read write",
    ...overrides,
  };
}

function encodeSegment(value: unknown): string {
  return base64urlEncode(encoder.encode(JSON.stringify(value)));
}

async function signToken(
  key: TestKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): Promise<string> {
  const signingInput = `${encodeSegment({
    alg: key.alg,
    typ: "at+jwt",
    kid: key.kid,
    ...header,
  })}.${encodeSegment(claims)}`;
  const signature = await crypto.subtle.sign(
    signParams[key.alg],
    key.privateKey,
    encoder.encode(signingInput),
  );
  return `${signingInput}.${base64urlEncode(new Uint8Array(signature))}`;
}

function mockFetch(handler: (url: string) => Response | Promise<Response>): {
  fetch: typeof fetch;
  calls: string[];
} {
  const calls: string[] = [];
  const fetchImpl: typeof fetch = (input) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.toString()
          : input.url;
    calls.push(url);
    return Promise.resolve(handler(url));
  };
  return { fetch: fetchImpl, calls };
}

function jwksFetch(state: { keys: PublishedJwk[]; fail?: () => Response }): {
  fetch: typeof fetch;
  calls: string[];
} {
  return mockFetch((url) => {
    if (url !== JWKS_URI) return new Response("not found", { status: 404 });
    if (state.fail) return state.fail();
    return Response.json({ keys: state.keys });
  });
}

function neverRespondingFetch(): typeof fetch {
  return (_input, init) =>
    new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () =>
        reject(new DOMException("request aborted", "AbortError")),
      );
    });
}

function createReader(
  fetchImpl: typeof fetch,
  options: Partial<
    JwksTokenReaderOptions<{ client: TestClient; user: TestUser }>
  > = {},
): JwksTokenReader<{ client: TestClient; user: TestUser }> {
  return new JwksTokenReader<{ client: TestClient; user: TestUser }>({
    issuer: ISSUER,
    audience: AUDIENCE,
    jwksUri: JWKS_URI,
    getClient: (claims) => ({ id: String(claims.client_id) }),
    getUser: (claims) => (claims.sub ? { id: claims.sub } : undefined),
    fetch: fetchImpl,
    ...options,
  });
}

describe("JwksTokenReader", () => {
  it("treats the placeholder a secret prints as no token without fetching keys", async () => {
    const fetchImpl = vi.fn<typeof fetch>();
    const reader = createReader(fetchImpl);
    expect(await reader.getToken(SECRET_PLACEHOLDER)).toBeUndefined();
    expect(fetchImpl).not.toHaveBeenCalled();
  });

  describe("valid tokens", () => {
    it("accepts an ES256 token signed by a published key", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      const token = await reader.getToken(accessToken);

      expect(token?.accessToken?.expose()).toBe(accessToken);
      expect(token?.client.id).toBe("my-client");
      expect(token?.user?.id).toBe("user-1");
      expect(token?.scope?.toString()).toBe("read write");
      assert(token?.accessTokenExpiresAt instanceof Date);
    });

    it("reads a token exchange act chain into the token's actor", async () => {
      const key = await createKey("key-act");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const act = {
        sub: "agent",
        client_id: "agent",
        act: { sub: "earlier", client_id: "earlier" },
      };

      const token = await reader.getToken(
        await signToken(key, claimsFor({ act })),
      );

      expect(token?.actor).toEqual(act);
    });

    it.each([
      ["a non-object act", "agent"],
      ["an act without client_id", { sub: "agent" }],
      [
        "an act with a malformed inner act",
        { sub: "a", client_id: "a", act: { sub: 1 } },
      ],
    ])("refuses %s", async (_name, act) => {
      const key = await createKey("key-bad-act");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      expect(
        await reader.getToken(await signToken(key, claimsFor({ act }))),
      ).toBeUndefined();
    });

    it("reads a DPoP key binding into the token's confirmation", async () => {
      const key = await createKey("key-cnf");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      const token = await reader.getToken(
        await signToken(key, claimsFor({ cnf: { jkt: "thumbprint" } })),
      );

      expect(token?.confirmation).toEqual({ jkt: "thumbprint" });
    });

    it.each([
      ["a non-object cnf", "thumbprint"],
      ["a cnf without jkt", { x5t: "other" }],
      ["an empty jkt", { jkt: "" }],
    ])("refuses %s", async (_name, cnf) => {
      const key = await createKey("key-bad-cnf");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      expect(
        await reader.getToken(await signToken(key, claimsFor({ cnf }))),
      ).toBeUndefined();
    });

    it("surfaces the verified claims on the token", async () => {
      const key = await createKey("key-claims");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(
        key,
        claimsFor({ permissions: ["posts:write"], org_id: "org-1" }),
      );

      const token = await reader.getToken(accessToken);

      expect(token?.claims?.permissions).toStrictEqual(["posts:write"]);
      expect(token?.claims?.org_id).toStrictEqual("org-1");
      expect(token?.claims?.iss).toStrictEqual(ISSUER);
    });

    it("accepts an RS256 token signed by a published RSA key", async () => {
      const key = await createKey("key-rsa", "RS256");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.client.id).toBe("my-client");
    });

    it("accepts a PS256 token signed by a published RSA key", async () => {
      const key = await createKey("key-pss", "PS256");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.client.id).toBe("my-client");
    });

    it("accepts an RSA key published without an alg", async () => {
      const key = await createKey("key-rsa", "RS256");
      const { alg: _alg, ...jwkWithoutAlg } = key.jwk;
      const { fetch } = jwksFetch({ keys: [jwkWithoutAlg] });
      const reader = createReader(fetch);

      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.client.id).toBe("my-client");
    });

    it("accepts a token whose aud array includes the configured audience", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(
        key,
        claimsFor({ aud: ["https://other.example.com", AUDIENCE] }),
      );

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
    });

    it("accepts a token matching any of several configured audiences", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, {
        audience: ["https://other.example.com", AUDIENCE],
      });

      expect(
        (await reader.getToken(await signToken(key, claimsFor())))?.client.id,
      ).toBe("my-client");
    });

    it("accepts a token without a kid by trying every compatible key", async () => {
      const keyA = await createKey("key-a");
      const keyB = await createKey("key-b");
      const { fetch } = jwksFetch({ keys: [keyA.jwk, keyB.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(keyB, claimsFor(), {
        kid: undefined,
      });

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
    });

    it("accepts the application/at+jwt long form of the typ header", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor(), {
        typ: "application/at+jwt",
      });

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
    });

    it("accepts a plain JWT typ when configured to", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, { types: ["at+jwt", "jwt"] });
      const accessToken = await signToken(key, claimsFor(), { typ: "JWT" });

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
    });

    it("skips the typ check when types is empty", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, { types: [] });
      const accessToken = await signToken(key, claimsFor(), { typ: undefined });

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
    });

    it("reads scope from the scp array claim", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(
        key,
        claimsFor({ scope: undefined, scp: ["read", "write"] }),
      );

      expect((await reader.getToken(accessToken))?.scope?.toString()).toBe(
        "read write",
      );
    });

    it.each([
      { scope: "", scp: ["admin"] },
      { scope: undefined, scp: [] },
      { scope: undefined, scp: "" },
    ])("reads an empty scope from $scope and $scp", async (granted) => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor(granted));

      expect((await reader.getToken(accessToken))?.scope?.toString()).toBe("");
    });

    it("omits scope and user when the token carries no scope and the reader maps no user", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, { getUser: undefined });
      const accessToken = await signToken(key, claimsFor({ scope: undefined }));
      const token = await reader.getToken(accessToken);

      expect(token?.scope).toBe(undefined);
      expect(token?.user).toBe(undefined);
    });

    it("awaits async mappers", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, {
        getClient: (claims) =>
          Promise.resolve({ id: String(claims.client_id) }),
        getUser: (claims) => Promise.resolve({ id: `db:${claims.sub}` }),
      });

      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.user?.id).toBe("db:user-1");
    });
  });

  describe("discovery", () => {
    it("discovers the jwks_uri from the issuer's metadata", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === OAUTH_METADATA_URL) {
          return Response.json({ issuer: ISSUER, jwks_uri: JWKS_URI });
        }
        if (url === JWKS_URI) return Response.json({ keys: [key.jwk] });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, { jwksUri: undefined });

      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.client.id).toBe("my-client");
      expect(calls[0]).toBe(OAUTH_METADATA_URL);
      expect(calls[1]).toBe(JWKS_URI);
    });

    it("falls back to openid-configuration", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === OIDC_METADATA_URL) {
          return Response.json({ issuer: ISSUER, jwks_uri: JWKS_URI });
        }
        if (url === JWKS_URI) return Response.json({ keys: [key.jwk] });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, { jwksUri: undefined });

      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.client.id).toBe("my-client");
      expect(calls[0]).toBe(OAUTH_METADATA_URL);
      expect(calls[1]).toBe(OIDC_METADATA_URL);
    });

    it("refuses metadata whose issuer is not the configured issuer", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === OAUTH_METADATA_URL) {
          return Response.json({
            issuer: "https://attacker.example",
            jwks_uri: JWKS_URI,
          });
        }
        if (url === OIDC_METADATA_URL) {
          return Response.json({ jwks_uri: JWKS_URI });
        }
        if (url === JWKS_URI) return Response.json({ keys: [key.jwk] });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
      expect(
        calls.includes(JWKS_URI),
        "RFC 8414 §3.3: metadata naming another issuer, or none, is not used",
      ).toBe(false);
    });

    it("refuses a discovered jwks_uri that is not a URL", async () => {
      const key = await createKey("key-a");
      const { fetch } = mockFetch(() =>
        Response.json({ issuer: ISSUER, jwks_uri: "not a url" }),
      );
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("refuses keys an injected fetch reached by following a redirect", async () => {
      const key = await createKey("key-a");
      await using elsewhere = await serve(() =>
        Response.json({ keys: [key.jwk] }),
      );
      await using redirecting = await serve(
        () =>
          new Response(null, {
            status: 302,
            headers: { location: `${elsewhere.origin}/jwks` },
          }),
      );
      const reader = createReader(
        (input, init) => fetch(input, { headers: init?.headers }),
        { jwksUri: `${redirecting.origin}/jwks` },
      );
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("reports the issuer mismatch rather than a later URL's 404", async () => {
      const key = await createKey("key-a");
      const { fetch } = mockFetch((url) =>
        url === OAUTH_METADATA_URL
          ? Response.json({ issuer: `${ISSUER}/`, jwks_uri: JWKS_URI })
          : new Response("not found", { status: 404 }),
      );
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      const error = await rejection(
        () => reader.getToken(accessToken),
        ServerError,
      );
      expect(error.message).toContain("does not name the configured issuer");
    });

    it("reports the issuer mismatch rather than an earlier URL's 404", async () => {
      const key = await createKey("key-a");
      const { fetch } = mockFetch((url) =>
        url === OIDC_METADATA_URL
          ? Response.json({ issuer: `${ISSUER}/`, jwks_uri: JWKS_URI })
          : new Response("not found", { status: 404 }),
      );
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      const error = await rejection(
        () => reader.getToken(accessToken),
        ServerError,
      );
      expect(error.message).toContain("does not name the configured issuer");
    });

    it("refuses a discovered jwks_uri that is not https for an https issuer", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === OAUTH_METADATA_URL) {
          return Response.json({
            issuer: ISSUER,
            jwks_uri: "http://auth.example.com/jwks",
          });
        }
        return Response.json({ keys: [key.jwk] });
      });
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
      expect(calls).not.toContain("http://auth.example.com/jwks");
    });

    it("does not follow a redirect from the jwks_uri", async () => {
      const key = await createKey("key-a");
      let followed = false;
      await using elsewhere = await serve(() => {
        followed = true;
        return Response.json({ keys: [key.jwk] });
      });
      await using redirecting = await serve(
        () =>
          new Response(null, {
            status: 302,
            headers: { location: `${elsewhere.origin}/jwks` },
          }),
      );
      const reader = new JwksTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        issuer: ISSUER,
        audience: AUDIENCE,
        jwksUri: `${redirecting.origin}/jwks`,
        getClient: (claims) => ({ id: String(claims.client_id) }),
      });
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
      expect(followed, "keys must come from the configured URL only").toBe(
        false,
      );
    });

    it("throws server_error when the metadata has no jwks_uri", async () => {
      const key = await createKey("key-a");
      const { fetch } = mockFetch(() => Response.json({ issuer: ISSUER }));
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("reuses a discovered jwks_uri across refreshes", async () => {
      const keyA = await createKey("key-a");
      const keyB = await createKey("key-b");
      const state = { keys: [keyA.jwk] };
      const { fetch, calls } = mockFetch((url) => {
        if (url === OAUTH_METADATA_URL) {
          return Response.json({ issuer: ISSUER, jwks_uri: JWKS_URI });
        }
        if (url === JWKS_URI) return Response.json({ keys: state.keys });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, {
        jwksUri: undefined,
        minFetchIntervalMs: 0,
      });
      await reader.getToken(await signToken(keyA, claimsFor()));

      state.keys = [keyB.jwk];
      await reader.getToken(await signToken(keyB, claimsFor()));

      expect(calls.filter((url) => url === OAUTH_METADATA_URL).length).toBe(1);
    });
  });

  describe("caching and rotation", () => {
    it("fetches the JWKS once and serves later tokens from cache", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      await reader.getToken(await signToken(key, claimsFor()));
      await reader.getToken(await signToken(key, claimsFor()));

      expect(calls.length).toBe(1);
    });

    it("refetches on every read when cacheMaxAgeMs keeps the cache stale", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, {
        cacheMaxAgeMs: ALWAYS_STALE,
        minFetchIntervalMs: NEVER_THROTTLED,
      });

      await reader.getToken(await signToken(key, claimsFor()));
      await reader.getToken(await signToken(key, claimsFor()));

      expect(calls.length).toBe(2);
    });

    it("does not turn a known-kid signature refusal into success on refresh", async () => {
      const old = await createKey("shared");
      const current = await createKey("shared");
      const state = { keys: [old.jwk] };
      const { fetch } = jwksFetch(state);
      const reader = createReader(fetch, {
        cacheMaxAgeMs: ALWAYS_STALE,
        minFetchIntervalMs: 0,
      });
      await reader.getToken(await signToken(old, claimsFor()));
      state.keys = [current.jwk];
      const signed = await signToken(current, claimsFor());
      expect(await reader.getToken(signed)).toBeUndefined();
      expect((await reader.getToken(signed))?.client.id).toBe("my-client");
    });

    it("refetches once when a token names an unknown kid", async () => {
      const keyA = await createKey("key-a");
      const keyB = await createKey("key-b");
      const state = { keys: [keyA.jwk] };
      const { fetch, calls } = jwksFetch(state);
      const reader = createReader(fetch, { minFetchIntervalMs: 0 });
      await reader.getToken(await signToken(keyA, claimsFor()));

      state.keys = [keyA.jwk, keyB.jwk];
      const token = await reader.getToken(await signToken(keyB, claimsFor()));

      expect(token?.client.id).toBe("my-client");
      expect(calls.length).toBe(2);
    });

    it("dedupes concurrent refetches for the same unknown kid", async () => {
      const keyA = await createKey("key-a");
      const keyB = await createKey("key-b");
      const state = { keys: [keyA.jwk] };
      const { fetch, calls } = jwksFetch(state);
      const reader = createReader(fetch, { minFetchIntervalMs: 0 });
      await reader.getToken(await signToken(keyA, claimsFor()));

      state.keys = [keyB.jwk];
      const accessToken = await signToken(keyB, claimsFor());
      const results = await Promise.all(
        Array.from({ length: 8 }, () => reader.getToken(accessToken)),
      );

      expect(calls.length).toBe(2);
      for (const result of results) {
        expect(result?.client.id).toBe("my-client");
      }
    });

    it("dedupes the concurrent initial fetch", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await Promise.all(
        Array.from({ length: 8 }, () => reader.getToken(accessToken)),
      );

      expect(calls.length).toBe(1);
    });

    it("does not refetch for unknown kids within the minimum fetch interval", async () => {
      const keyA = await createKey("key-a");
      const keyB = await createKey("key-b");
      const state = { keys: [keyA.jwk] };
      const { fetch, calls } = jwksFetch(state);
      const reader = createReader(fetch, { minFetchIntervalMs: 60_000 });
      await reader.getToken(await signToken(keyA, claimsFor()));

      state.keys = [keyA.jwk, keyB.jwk];
      for (let attempt = 0; attempt < 20; attempt++) {
        const unknown = await createKey(`attacker-${attempt}`);
        expect(
          await reader.getToken(await signToken(unknown, claimsFor())),
        ).toBe(undefined);
      }

      expect(calls.length).toBe(1);
    });

    it("keeps serving cached keys when a refresh fails", async () => {
      const key = await createKey("key-a");
      const state: { keys: PublishedJwk[]; fail?: () => Response } = {
        keys: [key.jwk],
      };
      const { fetch, calls } = jwksFetch(state);
      const reader = createReader(fetch, {
        cacheMaxAgeMs: ALWAYS_STALE,
        minFetchIntervalMs: NEVER_THROTTLED,
      });
      await reader.getToken(await signToken(key, claimsFor()));

      state.fail = () => new Response("boom", { status: 503 });
      const token = await reader.getToken(await signToken(key, claimsFor()));

      expect(token?.client.id).toBe("my-client");
      expect(calls.length).toBe(2);
    });
    it("drops cached keys once refreshes have failed for maxStaleMs", async () => {
      const key = await createKey("key-a");
      const state: { keys: PublishedJwk[]; fail?: () => Response } = {
        keys: [key.jwk],
      };
      const { fetch } = jwksFetch(state);
      let now = Date.now();
      const reader = createReader(fetch, {
        clock: { now: () => now },
        minFetchIntervalMs: NEVER_THROTTLED,
      });
      const tokenAt = (ms: number): Promise<string> =>
        signToken(
          key,
          claimsFor({
            iat: Math.floor(ms / 1000),
            exp: Math.floor(ms / 1000) + 3600,
          }),
        );
      await reader.getToken(await tokenAt(now));
      state.fail = () => new Response("boom", { status: 503 });

      now += 86_400_000;
      expect((await reader.getToken(await tokenAt(now)))?.client.id).toBe(
        "my-client",
      );

      now += 1;
      await rejection(
        async () => reader.getToken(await tokenAt(now)),
        TemporarilyUnavailableError,
      );

      state.fail = undefined;
      expect((await reader.getToken(await tokenAt(now)))?.client.id).toBe(
        "my-client",
      );
    });

    it("keeps serving cached keys while refreshes fail when maxStaleMs is Infinity", async () => {
      const key = await createKey("key-a");
      const state: { keys: PublishedJwk[]; fail?: () => Response } = {
        keys: [key.jwk],
      };
      const { fetch } = jwksFetch(state);
      let now = Date.now();
      const reader = createReader(fetch, {
        clock: { now: () => now },
        maxStaleMs: Infinity,
        minFetchIntervalMs: NEVER_THROTTLED,
      });
      await reader.getToken(await signToken(key, claimsFor()));
      state.fail = () => new Response("boom", { status: 503 });

      now += 30 * 86_400_000;
      const seconds = Math.floor(now / 1000);
      const token = await reader.getToken(
        await signToken(key, claimsFor({ iat: seconds, exp: seconds + 3600 })),
      );

      expect(token?.client.id).toBe("my-client");
    });

    for (const maxStaleMs of [-1, Number.NaN, 29_999]) {
      it(`rejects maxStaleMs ${maxStaleMs} at construction`, () => {
        const { fetch } = jwksFetch({ keys: [] });
        expect(() => createReader(fetch, { maxStaleMs })).toThrow(
          new RangeError(
            "`maxStaleMs` must be zero or more and at least `minFetchIntervalMs`",
          ),
        );
      });
    }

    it("accepts a maxStaleMs equal to minFetchIntervalMs", () => {
      const { fetch } = jwksFetch({ keys: [] });
      createReader(fetch, { maxStaleMs: 30_000 });
      createReader(fetch, { maxStaleMs: 0, minFetchIntervalMs: 0 });
    });
  });

  describe("retrying a failed fetch with no cached keys", () => {
    afterEach(() => {
      vi.restoreAllMocks();
    });

    async function outage(
      options: Parameters<typeof createReader>[1] = {},
      randomByte = 0,
    ) {
      vi.spyOn(crypto, "getRandomValues").mockImplementation((bytes) => {
        if (bytes instanceof Uint8Array) bytes.fill(randomByte);
        return bytes;
      });
      const key = await createKey("key-a");
      const state: { keys: PublishedJwk[]; fail?: () => Response } = {
        keys: [key.jwk],
        fail: () => new Response("down", { status: 503 }),
      };
      const { fetch, calls } = jwksFetch(state);
      const start = Date.now();
      let elapsed = 0;
      const reader = createReader(fetch, {
        clock: { now: () => start + elapsed },
        ...options,
      });
      const readAt = async (ms: number, signer = key) => {
        elapsed = ms;
        const seconds = Math.floor((start + ms) / 1000);
        const signed = await signToken(
          signer,
          claimsFor({ iat: seconds, exp: seconds + 3600 }),
        );
        return await reader.getToken(signed).then(
          (token) => (token ? "valid" : "invalid"),
          (error: unknown) => {
            expect(error).toBeInstanceOf(TemporarilyUnavailableError);
            return "unavailable";
          },
        );
      };
      const advance = (ms: number) => {
        elapsed += ms;
      };
      return { state, calls, readAt, advance };
    }

    it("accepts valid tokens 1 second after a first fetch that failed", async () => {
      const { state, calls, readAt } = await outage();
      expect(await readAt(0)).toBe("unavailable");
      state.fail = undefined;

      expect(await readAt(999)).toBe("unavailable");
      expect(calls.length).toBe(1);
      expect(await readAt(1_000)).toBe("valid");
      expect(calls.length).toBe(2);
    });

    it("doubles the wait after each failure, up to minFetchIntervalMs", async () => {
      const { calls, readAt } = await outage();
      const fetchedAt: number[] = [];
      for (let ms = 0; ms <= 121_000; ms += 500) {
        const before = calls.length;
        await readAt(ms);
        if (calls.length > before) fetchedAt.push(ms);
      }

      expect(fetchedAt).toStrictEqual([
        0, 1_000, 3_000, 7_000, 15_000, 30_000, 60_000, 90_000, 120_000,
      ]);
    });

    it("shortens the wait by up to a quarter at random", async () => {
      const { calls, readAt } = await outage({}, 128);
      await readAt(0);

      await readAt(874);
      expect(calls.length).toBe(1);
      await readAt(875);
      expect(calls.length).toBe(2);
    });

    it("waits a full minFetchIntervalMs when it is under 1 second", async () => {
      const { calls, readAt } = await outage({ minFetchIntervalMs: 200 }, 128);
      const counts: number[] = [];
      for (const ms of [0, 199, 200, 399, 400]) {
        await readAt(ms);
        counts.push(calls.length);
      }

      expect(counts).toStrictEqual([1, 1, 2, 2, 3]);
    });

    it("asks an endpoint that stays down at most 7 times in the first minute", async () => {
      const { calls, readAt } = await outage({}, 255);
      for (let ms = 0; ms < 60_000; ms += 250) await readAt(ms);

      expect(calls.length).toBe(7);
    });

    it("retries no later than minFetchIntervalMs after the first failure", async () => {
      const { state, readAt } = await outage({}, 255);
      for (let ms = 0; ms < 29_000; ms += 250) {
        expect(await readAt(ms)).toBe("unavailable");
      }
      state.fail = undefined;

      expect(await readAt(29_999)).toBe("unavailable");
      expect(await readAt(30_000)).toBe("valid");
    });

    it("retries at once when a failed retry outlasts minFetchIntervalMs", async () => {
      const { state, readAt, advance } = await outage();
      for (const ms of [0, 1_000, 3_000, 7_000]) await readAt(ms);
      state.fail = () => {
        advance(5_000);
        return new Response("down", { status: 503 });
      };
      expect(await readAt(29_000)).toBe("unavailable");
      state.fail = undefined;

      expect(await readAt(34_000)).toBe("valid");
    });

    it("shares one retry between concurrent callers", async () => {
      const { state, calls, readAt } = await outage();
      await readAt(0);
      state.fail = undefined;

      const results = await Promise.all(
        Array.from({ length: 8 }, () => readAt(1_000)),
      );

      expect(results).toStrictEqual(Array.from({ length: 8 }, () => "valid"));
      expect(calls.length).toBe(2);
    });

    it("throttles unknown kids to minFetchIntervalMs once a retry succeeds", async () => {
      const { state, calls, readAt } = await outage();
      const unknown = await createKey("attacker");
      await readAt(0);
      state.fail = undefined;
      await readAt(1_000);

      expect(await readAt(30_999, unknown)).toBe("invalid");
      expect(calls.length).toBe(2);
      expect(await readAt(31_000, unknown)).toBe("invalid");
      expect(calls.length).toBe(3);
    });

    it("waits minFetchIntervalMs after a refresh that fails with keys cached", async () => {
      const { state, calls, readAt } = await outage();
      const unknown = await createKey("attacker");
      const fail = state.fail;
      state.fail = undefined;
      await readAt(0);
      state.fail = fail;

      expect(await readAt(30_000, unknown)).toBe("invalid");
      expect(await readAt(59_999, unknown)).toBe("invalid");
      expect(calls.length).toBe(2);
      expect(await readAt(60_000, unknown)).toBe("invalid");
      expect(calls.length).toBe(3);
    });

    it("waits minFetchIntervalMs after a fetch that succeeds with no keys", async () => {
      const { state, calls, readAt } = await outage();
      state.fail = undefined;
      state.keys = [];
      await readAt(0);

      await readAt(29_999);
      expect(calls.length).toBe(1);
      await readAt(30_000);
      expect(calls.length).toBe(2);
    });

    it("starts again at 1 second when keys fetched after an outage go stale", async () => {
      const { state, calls, readAt } = await outage({ maxStaleMs: 30_000 });
      const fail = state.fail;
      for (const ms of [0, 1_000, 3_000]) await readAt(ms);
      state.fail = undefined;
      expect(await readAt(7_000)).toBe("valid");

      state.fail = fail;
      expect(await readAt(40_000)).toBe("unavailable");
      state.fail = undefined;
      expect(await readAt(41_000)).toBe("valid");
      expect(calls.length).toBe(6);
    });
  });

  describe("rejected tokens", () => {
    it("rejects malformed tokens without touching the network", async () => {
      const { fetch, calls } = jwksFetch({ keys: [] });
      const reader = createReader(fetch);

      for (const malformed of [
        "",
        "not-a-jwt",
        "a.b",
        "a.b.c.d",
        "!!!.???.###",
        "bm90IGpzb24.e30.c2ln",
        `${btoa("[]")}.${btoa("{}")}.sig`,
        `${base64urlEncode(new TextEncoder().encode("[]"))}.${base64urlEncode(new TextEncoder().encode("{}"))}.c2ln`,
      ]) {
        expect(await reader.getToken(malformed)).toBe(undefined);
      }

      expect(calls.length).toBe(0);
    });

    it("rejects a token signed by an unpublished key without refetching", async () => {
      const published = await createKey("key-a");
      const attacker = await createKey("key-a");
      const { fetch, calls } = jwksFetch({ keys: [published.jwk] });
      const reader = createReader(fetch, { minFetchIntervalMs: 0 });

      expect(
        await reader.getToken(await signToken(attacker, claimsFor())),
      ).toBe(undefined);
      expect(calls.length).toBe(1);
    });

    it("rejects a token whose kid is still unknown after a refetch", async () => {
      const published = await createKey("key-a");
      const rotated = await createKey("key-c");
      const { fetch, calls } = jwksFetch({ keys: [published.jwk] });
      const reader = createReader(fetch, { minFetchIntervalMs: 0 });

      expect(await reader.getToken(await signToken(rotated, claimsFor()))).toBe(
        undefined,
      );
      expect(calls.length).toBe(2);
    });

    it("rejects a token from another issuer", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(
        key,
        claimsFor({ iss: "https://evil.example.com" }),
      );

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects a token minted for another audience", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(
        key,
        claimsFor({ aud: "https://other.example.com" }),
      );

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects an expired token", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const now = Math.floor(Date.now() / 1000);
      const accessToken = await signToken(key, claimsFor({ exp: now - 3600 }));

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects a token whose exp is not a number", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor({ exp: "later" }));

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects a token whose nbf is in the future", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const now = Math.floor(Date.now() / 1000);
      const accessToken = await signToken(key, claimsFor({ nbf: now + 3600 }));

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects a token with the wrong typ header", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor(), { typ: "JWT" });

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects an unsigned token claiming alg none", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = `${encodeSegment({
        alg: "none",
        typ: "at+jwt",
        kid: key.kid,
      })}.${encodeSegment(claimsFor())}.`;

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects an HS256 token even when the JWKS publishes a symmetric key", async () => {
      const secret = crypto.getRandomValues(new Uint8Array(32));
      const hmacKey = await crypto.subtle.importKey(
        "raw",
        secret,
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const signingInput = `${encodeSegment({
        alg: "HS256",
        typ: "at+jwt",
        kid: "key-hmac",
      })}.${encodeSegment(claimsFor())}`;
      const signature = await crypto.subtle.sign(
        "HMAC",
        hmacKey,
        encoder.encode(signingInput),
      );
      const accessToken = `${signingInput}.${base64urlEncode(
        new Uint8Array(signature),
      )}`;
      const { fetch } = jwksFetch({
        keys: [
          {
            kty: "oct",
            k: base64urlEncode(secret),
            alg: "HS256",
            kid: "key-hmac",
          },
        ],
      });
      const reader = createReader(fetch);

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("skips a published key of a type it cannot verify with and uses the rest", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [{ kty: "OKP", crv: "Ed25519", x: "x", kid: "key-a" }, key.jwk],
      });
      const reader = createReader(fetch);

      expect(
        (await reader.getToken(await signToken(key, claimsFor())))?.user?.id,
      ).toBe("user-1");
    });

    it("rejects a header alg the published key does not carry", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor(), { alg: "RS256" });

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });

    it("rejects an algorithm outside the configured allowlist", async () => {
      const key = await createKey("key-384", "ES384");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, { algorithms: ["ES256"] });

      expect(await reader.getToken(await signToken(key, claimsFor()))).toBe(
        undefined,
      );
    });

    it("ignores published keys marked for encryption", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [{ ...key.jwk, use: "enc" }] });
      const reader = createReader(fetch);

      expect(await reader.getToken(await signToken(key, claimsFor()))).toBe(
        undefined,
      );
    });
  });

  describe("clock skew", () => {
    for (const clockSkewSeconds of [
      NaN,
      Infinity,
      -Infinity,
      -1,
      Number.MAX_VALUE,
    ]) {
      it(`rejects invalid clock skew ${clockSkewSeconds} at construction`, () => {
        const { fetch } = jwksFetch({ keys: [] });
        thrown(
          () => createReader(fetch, { clockSkewSeconds }),
          RangeError,
          "clockSkewSeconds",
        );
      });
    }

    it("allows zero, fractional and large finite clock skew", () => {
      const { fetch } = jwksFetch({ keys: [] });
      for (const clockSkewSeconds of [0, 0.5, Number.MAX_VALUE / 1000]) {
        createReader(fetch, { clockSkewSeconds });
      }
    });

    it("preserves the default 30-second claim leeway", async () => {
      using _time = new FakeTime("2026-10-02T12:00:00.000Z");
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const now = Date.now() / 1000;
      for (const overrides of [{ exp: now - 29 }, { nbf: now + 30 }]) {
        const accessToken = await signToken(key, claimsFor(overrides));
        expect((await reader.getToken(accessToken))?.client.id).toBe(
          "my-client",
        );
      }
      for (const overrides of [{ exp: now - 30 }, { nbf: now + 31 }]) {
        const accessToken = await signToken(key, claimsFor(overrides));
        expect(await reader.getToken(accessToken)).toBe(undefined);
      }
    });

    it("checks signed exp and nbf at fractional and zero leeway boundaries", async () => {
      using _time = new FakeTime("2026-10-02T12:00:00.000Z");
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const now = Date.now() / 1000;
      const fractionalReader = createReader(fetch, { clockSkewSeconds: 0.5 });
      const zeroReader = createReader(fetch, { clockSkewSeconds: 0 });
      for (const overrides of [{ exp: now - 0.25 }, { nbf: now + 0.5 }]) {
        const accessToken = await signToken(key, claimsFor(overrides));
        expect((await fractionalReader.getToken(accessToken))?.client.id).toBe(
          "my-client",
        );
        expect(await zeroReader.getToken(accessToken)).toBe(undefined);
      }
      for (const overrides of [{ exp: now - 0.5 }, { nbf: now + 0.75 }]) {
        const accessToken = await signToken(key, claimsFor(overrides));
        expect(await fractionalReader.getToken(accessToken)).toBe(undefined);
      }
      const currentToken = await signToken(key, claimsFor({ nbf: now }));
      expect((await zeroReader.getToken(currentToken))?.client.id).toBe(
        "my-client",
      );
    });

    it("keeps the reader claim skew separate from the resource-server expiry skew", async () => {
      using _time = new FakeTime("2026-10-02T12:00:00.000Z");
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, { clockSkewSeconds: 0.5 });
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        {
          resolve: () => ({ services: { tokenService: reader } }),
        },
      );
      const exp = Date.now() / 1000 - 0.25;
      const accessToken = await signToken(key, claimsFor({ exp }));
      expect(
        (await reader.getToken(accessToken))?.accessTokenExpiresAt?.getTime(),
      ).toBe(exp * 1000);
      await rejection(
        () => server.getToken(accessToken, { tokenService: reader }),
        InvalidTokenError,
        "access token has expired",
      );
      server.clockSkewSeconds = 0.5;
      expect(
        (
          await server.getToken(accessToken, { tokenService: reader })
        ).accessToken.expose(),
      ).toBe(accessToken);
    });
  });

  describe("unavailable key material", () => {
    it("throws temporarily_unavailable when the endpoint is unreachable", async () => {
      const key = await createKey("key-a");
      const { fetch } = mockFetch(() => {
        throw new TypeError("network down");
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(
        () => reader.getToken(accessToken),
        TemporarilyUnavailableError,
      );
    });

    it("throws temporarily_unavailable on a 5xx", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [],
        fail: () => new Response("boom", { status: 503 }),
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(
        () => reader.getToken(accessToken),
        TemporarilyUnavailableError,
      );
    });

    it("throws server_error on a 4xx", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [],
        fail: () => new Response("nope", { status: 404 }),
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("throws server_error when the body is not a JWKS", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [],
        fail: () => Response.json({ nope: true }),
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("does not retry a failed fetch within the minimum fetch interval", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = jwksFetch({
        keys: [],
        fail: () => new Response("boom", { status: 503 }),
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(
        () => reader.getToken(accessToken),
        TemporarilyUnavailableError,
      );
      await rejection(
        () => reader.getToken(accessToken),
        TemporarilyUnavailableError,
      );

      expect(calls.length).toBe(1);
    });
  });

  describe("RFC 9068 required claims", () => {
    for (const claim of [
      "iss",
      "exp",
      "aud",
      "sub",
      "client_id",
      "iat",
      "jti",
    ]) {
      it(`rejects a token with no ${claim} claim`, async () => {
        const key = await createKey("key-a");
        const { fetch } = jwksFetch({ keys: [key.jwk] });
        const reader = createReader(fetch);
        const accessToken = await signToken(
          key,
          claimsFor({ [claim]: undefined }),
        );

        expect(await reader.getToken(accessToken)).toBe(undefined);
      });
    }

    for (const [claim, value] of [
      ["sub", 42],
      ["sub", ""],
      ["client_id", ""],
      ["iat", "1700000000"],
      ["iat", null],
      ["jti", 7],
      ["jti", ""],
    ] as const) {
      it(`rejects a token whose ${claim} is ${JSON.stringify(value)}`, async () => {
        const key = await createKey("key-a");
        const { fetch } = jwksFetch({ keys: [key.jwk] });
        const reader = createReader(fetch);
        const accessToken = await signToken(key, claimsFor({ [claim]: value }));

        expect(await reader.getToken(accessToken)).toBe(undefined);
      });
    }

    it("accepts a token carrying every required claim", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const claims = claimsFor();
      const token = await reader.getToken(await signToken(key, claims));

      expect(token?.client.id).toBe("my-client");
      expect(token?.user?.id).toBe("user-1");
      expect(token?.claims).toStrictEqual(claims);
    });

    it("reads the token identifier from a vendor claim when configured", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, { tokenIdClaim: "uti" });
      const vendorToken = await signToken(
        key,
        claimsFor({ jti: undefined, uti: "AbC123" }),
      );
      const missingBoth = await signToken(key, claimsFor({ jti: undefined }));

      expect((await reader.getToken(vendorToken))?.client.id).toBe("my-client");
      expect(await reader.getToken(missingBoth)).toBe(undefined);
    });
  });

  describe("token substitution", () => {
    it("rejects an id_token even when typ and audience would both pass", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, {
        types: ["at+jwt", "jwt"],
        audience: "my-client",
      });
      const now = Math.floor(Date.now() / 1000);
      const idToken = await signToken(
        key,
        {
          iss: ISSUER,
          sub: "user-1",
          aud: "my-client",
          iat: now,
          exp: now + 3600,
          nonce: "n-abc",
          at_hash: "kR8mQ2p",
          auth_time: now,
        },
        { typ: "JWT" },
      );

      expect(await reader.getToken(idToken)).toBe(undefined);
    });

    it("rejects a token carrying id_token-only claims", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);

      for (const claim of ["nonce", "at_hash", "c_hash", "s_hash"]) {
        const accessToken = await signToken(
          key,
          claimsFor({ [claim]: "value" }),
        );
        expect(
          await reader.getToken(accessToken),
          `expected a token carrying ${claim} to be rejected`,
        ).toBe(undefined);
      }
    });

    it("accepts auth_time, acr and amr, which RFC 9068 permits", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const now = Math.floor(Date.now() / 1000);
      const accessToken = await signToken(
        key,
        claimsFor({
          auth_time: now,
          acr: "urn:mace:incommon:iap:silver",
          amr: ["pwd"],
        }),
      );

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
    });

    it("reads the client id from a vendor claim when configured", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch, {
        clientIdClaim: "cid",
        getClient: (claims) => ({ id: String(claims.cid) }),
      });
      const accessToken = await signToken(
        key,
        claimsFor({ client_id: undefined, cid: "okta-client" }),
      );

      expect((await reader.getToken(accessToken))?.client.id).toBe(
        "okta-client",
      );
    });

    it("rejects a token with a crit header it does not understand", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({ keys: [key.jwk] });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor(), {
        crit: ["http://example.invalid/UNDEFINED"],
        "http://example.invalid/UNDEFINED": true,
      });

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });
  });

  describe("rotation without a kid", () => {
    it("refetches when no cached key verifies a kid-less token", async () => {
      const keyA = await createKey("key-a");
      const keyB = await createKey("key-b");
      const { kid: _kidA, ...jwkA } = keyA.jwk;
      const { kid: _kidB, ...jwkB } = keyB.jwk;
      const state = { keys: [jwkA] };
      const { fetch, calls } = jwksFetch(state);
      const reader = createReader(fetch, { minFetchIntervalMs: 0 });
      await reader.getToken(
        await signToken(keyA, claimsFor(), { kid: undefined }),
      );
      expect(calls.length).toBe(1);

      state.keys = [jwkB];
      const token = await reader.getToken(
        await signToken(keyB, claimsFor(), { kid: undefined }),
      );

      expect(token?.client.id).toBe("my-client");
      expect(calls.length).toBe(2);
    });

    it("throttles kid-less refetches to the minimum interval", async () => {
      const keyA = await createKey("key-a");
      const { kid: _kidA, ...jwkA } = keyA.jwk;
      const state = { keys: [jwkA] };
      const { fetch, calls } = jwksFetch(state);
      const reader = createReader(fetch, { minFetchIntervalMs: 60_000 });
      await reader.getToken(
        await signToken(keyA, claimsFor(), { kid: undefined }),
      );

      for (let attempt = 0; attempt < 10; attempt++) {
        const attacker = await createKey(`attacker-${attempt}`);
        expect(
          await reader.getToken(
            await signToken(attacker, claimsFor(), { kid: undefined }),
          ),
        ).toBe(undefined);
      }

      expect(calls.length).toBe(1);
    });
  });

  describe("unresponsive JWKS endpoint", () => {
    it("aborts a request that never responds", async () => {
      const key = await createKey("key-a");
      const reader = createReader(neverRespondingFetch(), {
        fetchTimeoutMs: 10,
      });
      const accessToken = await signToken(key, claimsFor());

      await rejection(
        () => reader.getToken(accessToken),
        TemporarilyUnavailableError,
      );
    });

    it("awaits the initiating refresh while concurrent reads use valid cached keys", async () => {
      const key = await createKey("key-a");
      const state = { hang: false };
      let release: (() => void) | undefined;
      const { fetch, calls } = mockFetch((url) => {
        if (url !== JWKS_URI) return new Response("not found", { status: 404 });
        if (!state.hang) return Response.json({ keys: [key.jwk] });
        return new Promise<Response>((resolve) => {
          release = () => resolve(Response.json({ keys: [key.jwk] }));
        });
      });
      const reader = createReader(fetch, {
        cacheMaxAgeMs: ALWAYS_STALE,
        minFetchIntervalMs: NEVER_THROTTLED,
      });
      await reader.getToken(await signToken(key, claimsFor()));

      state.hang = true;
      const signed = await signToken(key, claimsFor());
      let completed = false;
      const first = reader.getToken(signed).finally(() => {
        completed = true;
      });
      await vi.waitFor(() => expect(release).toBeDefined());
      expect((await reader.getToken(signed))?.client.id).toBe("my-client");
      expect(completed).toBe(false);
      expect(calls.length).toBe(2);
      release!();
      expect((await first)?.client.id).toBe("my-client");
    });

    it("refuses stale keys when a failed refresh crosses the hard deadline", async () => {
      const key = await createKey("key-a");
      let now = Date.now();
      const state: { keys: PublishedJwk[]; fail?: () => Response } = {
        keys: [key.jwk],
      };
      const { fetch } = jwksFetch(state);
      const reader = createReader(fetch, {
        clock: { now: () => now },
        cacheMaxAgeMs: 1,
        maxStaleMs: 10,
        minFetchIntervalMs: 0,
      });
      const signed = await signToken(key, claimsFor());
      await reader.getToken(signed);
      now += 5;
      state.fail = () => {
        now += 6;
        return new Response("boom", { status: 503 });
      };
      await rejection(
        () => reader.getToken(signed),
        TemporarilyUnavailableError,
      );
    });

    it("retries a timed-out fetch on a new connection", async () => {
      const issuer = "https://jwks-reconnect.example.com";
      const key = await createKey("key-a");
      const token = await signToken(key, claimsFor({ iss: issuer }));
      const reader = new JwksTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        issuer,
        audience: "https://api.example.com",
        minFetchIntervalMs: 0,
        getClient: (claims) => ({ id: String(claims.client_id) }),
      });
      const validate = () =>
        reader.getToken(token).then(
          (found) => (found ? "valid" : "invalid"),
          (error: unknown) =>
            error instanceof TemporarilyUnavailableError
              ? "unavailable"
              : String(error),
        );
      using runtime = stubDenoRuntime((input, init) => {
        const { pathname } = new URL(
          input instanceof Request ? input.url : input,
        );
        if (pathname === "/.well-known/oauth-authorization-server") {
          return Promise.resolve(
            Response.json({ issuer, jwks_uri: `${issuer}/jwks` }),
          );
        }
        return init && "client" in init
          ? Promise.resolve(Response.json({ keys: [key.jwk] }))
          : hangUntilAborted(init?.signal);
      });
      using time = new FakeTime();

      const first = validate();
      await time.tickAsync(5_000);
      const outcomes = [await first, await validate(), await validate()];

      expect(outcomes).toStrictEqual(["unavailable", "valid", "valid"]);
      expect(
        runtime.requests.map(({ input }) => String(input)).slice(0, 3),
      ).toStrictEqual([
        `${issuer}/.well-known/oauth-authorization-server`,
        `${issuer}/jwks`,
        `${issuer}/jwks`,
      ]);
      expect(runtime.clients).toHaveLength(1);
      expect(runtime.requests[2]?.init).toHaveProperty(
        "client",
        runtime.clients[0],
      );
    });

    it("hands an injected fetch the request without a transport of its own", async () => {
      const key = await createKey("key-a");
      const inits: RequestInit[] = [];
      const hanging = neverRespondingFetch();
      const reader = createReader(
        (input, init) => {
          inits.push(init ?? {});
          return hanging(input, init);
        },
        { fetchTimeoutMs: 10, minFetchIntervalMs: NEVER_THROTTLED },
      );
      const accessToken = await signToken(key, claimsFor());

      for (let attempt = 0; attempt < 2; attempt++) {
        await rejection(
          () => reader.getToken(accessToken),
          TemporarilyUnavailableError,
        );
      }

      expect(inits.length).toBe(2);
      expect(inits.map((init) => Object.keys(init).sort())).toStrictEqual([
        ["headers", "redirect", "signal"],
        ["headers", "redirect", "signal"],
      ]);
    });
  });

  describe("malformed JWKS documents", () => {
    it("throws server_error for a null body", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [],
        fail: () => Response.json(null),
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("throws server_error when keys is not an array", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [],
        fail: () => Response.json({ keys: "nope" }),
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
    });

    it("drops keys whose members have the wrong types", async () => {
      const key = await createKey("key-a");
      const { fetch } = jwksFetch({
        keys: [
          { ...key.jwk, key_ops: 5 } as unknown as PublishedJwk,
          { ...key.jwk, alg: 5 } as unknown as PublishedJwk,
          null as unknown as PublishedJwk,
          "not-a-key" as unknown as PublishedJwk,
        ],
      });
      const reader = createReader(fetch);
      const accessToken = await signToken(key, claimsFor());

      expect(await reader.getToken(accessToken)).toBe(undefined);
    });
  });

  describe("discovery URL construction", () => {
    const TENANT_ISSUER = "https://auth.example.com/tenants/acme";
    const TENANT_OAUTH_URL =
      "https://auth.example.com/.well-known/oauth-authorization-server/tenants/acme";
    const TENANT_OIDC_INSERTED =
      "https://auth.example.com/.well-known/openid-configuration/tenants/acme";
    const TENANT_OIDC_APPENDED =
      "https://auth.example.com/tenants/acme/.well-known/openid-configuration";

    it("inserts the well-known segment before the issuer path (RFC 8414)", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === TENANT_OAUTH_URL) {
          return Response.json({ issuer: TENANT_ISSUER, jwks_uri: JWKS_URI });
        }
        if (url === JWKS_URI) return Response.json({ keys: [key.jwk] });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, {
        issuer: TENANT_ISSUER,
        jwksUri: undefined,
      });
      const accessToken = await signToken(
        key,
        claimsFor({ iss: TENANT_ISSUER }),
      );

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
      expect(calls[0]).toBe(TENANT_OAUTH_URL);
    });

    it("falls back to the appended OIDC form last", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === TENANT_OIDC_APPENDED) {
          return Response.json({ issuer: TENANT_ISSUER, jwks_uri: JWKS_URI });
        }
        if (url === JWKS_URI) return Response.json({ keys: [key.jwk] });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, {
        issuer: TENANT_ISSUER,
        jwksUri: undefined,
      });
      const accessToken = await signToken(
        key,
        claimsFor({ iss: TENANT_ISSUER }),
      );

      expect((await reader.getToken(accessToken))?.client.id).toBe("my-client");
      expect(calls.slice(0, 3)).toStrictEqual([
        TENANT_OAUTH_URL,
        TENANT_OIDC_INSERTED,
        TENANT_OIDC_APPENDED,
      ]);
    });

    it("tries only one openid-configuration URL for a path-less issuer", async () => {
      const key = await createKey("key-a");
      const { fetch, calls } = mockFetch((url) => {
        if (url === JWKS_URI) return Response.json({ keys: [key.jwk] });
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      await rejection(() => reader.getToken(accessToken), ServerError);
      expect(calls).toStrictEqual([OAUTH_METADATA_URL, OIDC_METADATA_URL]);
    });

    it("reports a transient discovery failure over a later permanent one", async () => {
      const key = await createKey("key-a");
      const { fetch } = mockFetch((url) => {
        if (url === OAUTH_METADATA_URL) {
          return new Response("boom", { status: 503 });
        }
        return new Response("not found", { status: 404 });
      });
      const reader = createReader(fetch, { jwksUri: undefined });
      const accessToken = await signToken(key, claimsFor());

      await rejection(
        () => reader.getToken(accessToken),
        TemporarilyUnavailableError,
      );
    });
  });

  describe("configuration", () => {
    it("rejects an issuer that is not an absolute URL", () => {
      thrown(
        () =>
          createReader(jwksFetch({ keys: [] }).fetch, { issuer: "auth.local" }),
        TypeError,
      );
    });

    it("rejects an algorithm it cannot verify", () => {
      thrown(
        () =>
          createReader(jwksFetch({ keys: [] }).fetch, {
            algorithms: ["HS256"],
          }),
        TypeError,
      );
    });

    it("rejects an empty audience list", () => {
      thrown(
        () => createReader(jwksFetch({ keys: [] }).fetch, { audience: [] }),
        TypeError,
      );
    });
  });
});

async function issueAccessToken(key: SigningKey): Promise<string> {
  const { generateAccessToken: generate } = jwtTokenGenerator({
    signingKeys: new StaticSigningKeyProvider([key]),
    issuer: ISSUER,
    audience: AUDIENCE,
  });
  return Secret.from(
    await generate({
      client: { id: "my-client" },
      user: { id: "user-1" },
      scope: new Scope("read"),
    }),
  ).expose();
}

async function resign(
  key: SigningKey,
  jwt: string,
  header: Record<string, unknown>,
): Promise<string> {
  const [headerPart, payload] = jwt.split(".");
  const original = JSON.parse(
    new TextDecoder().decode(base64urlDecode(headerPart)),
  );
  const signingInput = `${encodeSegment({ ...original, ...header })}.${payload}`;
  const signature = await crypto.subtle.sign(
    key.alg === "ES256"
      ? { name: "ECDSA", hash: "SHA-256" }
      : { name: key.alg },
    key.privateKey,
    encoder.encode(signingInput),
  );
  return `${signingInput}.${base64urlEncode(new Uint8Array(signature))}`;
}

describe.runIf(mlDsaSupported)("JwksTokenReader with ML-DSA (RFC 9964)", () => {
  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
    it(`accepts a ${alg} access token by default`, async () => {
      const key = await generateSigningKey({ alg });
      const { fetch } = jwksFetch({ keys: [key.publicJwk] });
      const reader = createReader(fetch);
      const accessToken = await issueAccessToken(key);

      const token = await reader.getToken(accessToken);

      expect(token?.accessToken?.expose()).toBe(accessToken);
      expect(token?.user?.id).toBe("user-1");
      expect(token?.scope?.toString()).toBe("read");
    });
  }

  it("refuses an ML-DSA token when the allowlist leaves ML-DSA out", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-65" });
    const { fetch } = jwksFetch({ keys: [key.publicJwk] });
    const reader = createReader(fetch, { algorithms: ["ES256"] });

    expect(await reader.getToken(await issueAccessToken(key))).toBeUndefined();
  });

  it("accepts an ML-DSA token when the allowlist names only that level", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-65" });
    const { fetch } = jwksFetch({ keys: [key.publicJwk] });
    const reader = createReader(fetch, { algorithms: ["ML-DSA-65"] });

    expect((await reader.getToken(await issueAccessToken(key)))?.user?.id).toBe(
      "user-1",
    );
  });

  it("refuses a token whose header names another ML-DSA level than its key", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const { fetch } = jwksFetch({ keys: [key.publicJwk] });
    const reader = createReader(fetch);

    expect(
      await reader.getToken(
        await resign(key, await issueAccessToken(key), { alg: "ML-DSA-65" }),
      ),
    ).toBeUndefined();
  });

  it("refuses an AKP key published without an alg", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const { alg: _alg, ...withoutAlg } = key.publicJwk;
    const { fetch } = jwksFetch({ keys: [withoutAlg] });
    const reader = createReader(fetch);

    expect(await reader.getToken(await issueAccessToken(key))).toBeUndefined();
  });

  it("refuses an ES256 token relabelled as ML-DSA against an ES256 key", async () => {
    const key = await generateSigningKey();
    const { fetch } = jwksFetch({ keys: [key.publicJwk] });
    const reader = createReader(fetch);

    expect(
      await reader.getToken(
        await resign(key, await issueAccessToken(key), { alg: "ML-DSA-44" }),
      ),
    ).toBeUndefined();
  });
});
