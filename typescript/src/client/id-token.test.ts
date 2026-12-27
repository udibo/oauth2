import { readFileSync } from "node:fs";
import { createHmac, generateKeyPairSync, sign as nodeSign } from "node:crypto";
import { Secret } from "../models/secret.ts";
import { describe, expect, it, vi } from "vitest";
import { rejection, thrown } from "../_test_assert.ts";
import { ServerError } from "../errors.ts";
import { MemoryAuthRequestStorage } from "./storage.ts";
import { DirectClient, type DirectClientOptions } from "./direct-client.ts";
import { ID_TOKEN_CLOCK_TOLERANCE_SECONDS } from "./_id-token.ts";
import { generateSigningKey, type SigningKey } from "../server/signing-keys.ts";
import {
  MAX_JWKS_KEYS,
  UNKNOWN_KID_REFETCH_INTERVAL_MS,
} from "../utils/_id-token-keys.ts";

const ISSUER = "https://auth.example.com";
const JWKS_URL = `${ISSUER}/jwks`;
const NOW_MS = 1_800_000_000_000;
const NOW = NOW_MS / 1000;
const REFUSED = "returned an id_token that did not verify";
let clockMs = NOW_MS;

const ec = generateKeyPairSync("ec", { namedCurve: "P-256" });
const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
const rsa = generateKeyPairSync("rsa", { modulusLength: 2048 });
const ecJwk = { ...ec.publicKey.export({ format: "jwk" }), kid: "ec-1" };
const rsaJwk = { ...rsa.publicKey.export({ format: "jwk" }), kid: "rsa-1" };

const segment = (value: unknown): string =>
  Buffer.from(JSON.stringify(value)).toString("base64url");

interface SignOptions {
  kid?: string;
  alg?: string;
  key?: "ec" | "other" | "rsa" | "hs256-rsa" | "none";
  header?: Record<string, unknown>;
}

function jwt(claims: Record<string, unknown>, options: SignOptions = {}) {
  const key = options.key ?? "ec";
  const alg =
    options.alg ??
    (key === "rsa"
      ? "RS256"
      : key === "hs256-rsa"
        ? "HS256"
        : key === "none"
          ? "none"
          : "ES256");
  const header = {
    alg,
    kid: options.kid ?? (key === "rsa" ? "rsa-1" : "ec-1"),
    ...options.header,
  };
  const input = `${segment(header)}.${segment(claims)}`;
  let signature: Buffer;
  if (key === "none") signature = Buffer.alloc(0);
  else if (key === "hs256-rsa") {
    const secret = JSON.stringify(rsaJwk);
    signature = createHmac("sha256", secret).update(input).digest();
  } else if (key === "rsa") {
    signature = nodeSign("sha256", Buffer.from(input), rsa.privateKey);
  } else {
    signature = nodeSign("sha256", Buffer.from(input), {
      key: (key === "other" ? other : ec).privateKey,
      dsaEncoding: "ieee-p1363",
    });
  }
  return `${input}.${signature.toString("base64url")}`;
}

const valid = {
  iss: ISSUER,
  aud: "app",
  sub: "user-1",
  iat: NOW,
  exp: NOW + 60,
};

interface Upstream {
  idToken?: unknown;
  jwks?: () => Response | Promise<Response>;
  metadata?: Record<string, unknown>;
  requests: string[];
}

function upstream(overrides: Partial<Upstream> = {}): Upstream {
  return { requests: [], ...overrides };
}

function clientFor(
  up: Upstream,
  options: Partial<DirectClientOptions> & { explicit?: boolean } = {},
): DirectClient {
  const { explicit, ...rest } = options;
  return new DirectClient({
    clientId: "app",
    redirectUri: "https://app.example.com/callback",
    authRequestStorage: new MemoryAuthRequestStorage(),
    clock: { now: () => clockMs },
    ...(explicit
      ? {
          endpoints: {
            authorization: `${ISSUER}/authorize`,
            token: `${ISSUER}/token`,
            jwks: JWKS_URL,
          },
          expectedIssuer: ISSUER,
        }
      : { issuer: ISSUER }),
    ...rest,
    fetch: (input) => {
      const url = input instanceof Request ? input.url : String(input);
      up.requests.push(new URL(url).pathname);
      if (url.includes("/.well-known/")) {
        return Promise.resolve(
          Response.json({
            issuer: ISSUER,
            authorization_endpoint: `${ISSUER}/authorize`,
            token_endpoint: `${ISSUER}/token`,
            jwks_uri: JWKS_URL,
            ...up.metadata,
          }),
        );
      }
      if (url === JWKS_URL) {
        return Promise.resolve(
          up.jwks ? up.jwks() : Response.json({ keys: [ecJwk, rsaJwk] }),
        );
      }
      return Promise.resolve(
        Response.json({
          access_token: "at",
          token_type: "Bearer",
          expires_in: 3600,
          ...(up.idToken === undefined ? {} : { id_token: up.idToken }),
        }),
      );
    },
  });
}

async function exchangeWith(
  idToken: unknown,
  options: Partial<DirectClientOptions> & { explicit?: boolean } = {},
  up: Upstream = upstream(),
) {
  up.idToken = idToken;
  const storage = new MemoryAuthRequestStorage();
  await storage.set("s-1", {
    codeVerifier: new Secret("v".repeat(43)),
    createdAtMs: NOW_MS,
  });
  const client = clientFor(up, { authRequestStorage: storage, ...options });
  return await client.exchangeAuthorizationCode("code", "s-1");
}

async function refusal(
  action: Promise<unknown>,
  detail: string | RegExp,
): Promise<void> {
  const error = await rejection(action, ServerError, REFUSED);
  const cause = (error as Error & { cause?: unknown }).cause;
  if (typeof detail === "string") {
    expect((cause as Error).message).toContain(detail);
  } else {
    expect((cause as Error).message).toMatch(detail);
  }
}

describe("ID tokens from the token endpoint (OIDC Core §3.1.3.7)", () => {
  it("accepts an ES256 ID token signed by a published key", async () => {
    const token = jwt(valid);
    const { tokens } = await exchangeWith(token);
    expect(tokens.idToken?.expose()).toBe(token);
  });

  describe("EdDSA ID tokens", () => {
    const { publicKey, privateKey } = generateKeyPairSync("ed25519");
    const jwk = { ...publicKey.export({ format: "jwk" }), kid: "ed-1" };
    const input = `${segment({ alg: "EdDSA", kid: jwk.kid })}.${segment(valid)}`;
    const signature = nodeSign(null, Buffer.from(input), privateKey);
    const token = `${input}.${signature.toString("base64url")}`;
    const options = { idTokenAlgorithms: ["EdDSA"] };
    const issuer = (key: JsonWebKey = jwk) =>
      upstream({
        metadata: { id_token_signing_alg_values_supported: ["EdDSA"] },
        jwks: () => Response.json({ keys: [key] }),
      });

    it("requires opt-in even when discovery advertises EdDSA", async () => {
      await refusal(exchangeWith(token, {}, issuer()), "alg");
      const { tokens } = await exchangeWith(token, options, issuer());
      expect(tokens.idToken?.expose()).toBe(token);
    });

    it("only accepts the Ed25519 curve", async () => {
      await refusal(
        exchangeWith(token, options, issuer({ ...jwk, crv: "Ed448" })),
        "has no EdDSA key",
      );
    });

    it("checks the signature with the published key", async () => {
      const otherKey = generateKeyPairSync("ed25519").publicKey;
      const up = issuer({ ...jwk, ...otherKey.export({ format: "jwk" }) });
      await refusal(exchangeWith(token, options, up), "did not verify");
    });
  });

  it("accepts an RS256 ID token signed by a published key", async () => {
    await exchangeWith(jwt(valid, { key: "rsa" }));
  });

  it("accepts an aud list that includes this client when azp is this client", async () => {
    await exchangeWith(jwt({ ...valid, aud: ["api", "app"], azp: "app" }));
  });

  it("refuses an aud list without azp", async () => {
    await refusal(
      exchangeWith(jwt({ ...valid, aud: ["api", "app"] })),
      '"azp"',
    );
  });

  it("refuses an ID token whose aud does not include this client", async () => {
    await refusal(
      exchangeWith(jwt({ ...valid, aud: ["api", "other"] })),
      '"aud"',
    );
  });

  it("refuses an ID token from another issuer", async () => {
    await refusal(
      exchangeWith(jwt({ ...valid, iss: "https://evil.example" })),
      '"iss"',
    );
  });

  it("accepts the issuer moved to the origin the login was retargeted at", async () => {
    const up = upstream({
      idToken: jwt({ ...valid, iss: "https://preview.example.com" }),
    });
    const storage = new MemoryAuthRequestStorage();
    await storage.set("s-1", {
      codeVerifier: new Secret("v".repeat(43)),
      createdAtMs: NOW_MS,
    });
    const client = clientFor(up, { authRequestStorage: storage });
    await client.exchangeAuthorizationCode("code", "s-1", {
      origin: "https://preview.example.com",
    });
  });

  it("checks iss against expectedIssuer with explicit endpoints", async () => {
    await exchangeWith(jwt(valid), { explicit: true });
    await refusal(
      exchangeWith(jwt({ ...valid, iss: "https://elsewhere.example" }), {
        explicit: true,
      }),
      '"iss"',
    );
  });

  it("refuses an ID token whose exp plus the clock tolerance has been reached", async () => {
    await refusal(
      exchangeWith(
        jwt({ ...valid, exp: NOW - ID_TOKEN_CLOCK_TOLERANCE_SECONDS }),
      ),
      "expired",
    );
  });

  it("accepts an ID token expired by less than the clock tolerance", async () => {
    await exchangeWith(
      jwt({ ...valid, exp: NOW - ID_TOKEN_CLOCK_TOLERANCE_SECONDS + 1 }),
    );
  });

  it("refuses an ID token without exp", async () => {
    const { exp: _, ...withoutExp } = valid;
    await refusal(exchangeWith(jwt(withoutExp)), "expired");
  });

  it("refuses an ID token without iat", async () => {
    const { iat: _, ...withoutIat } = valid;
    await refusal(exchangeWith(jwt(withoutIat)), '"iat"');
  });

  it.each([
    ["not a JWT", "not-a-jwt"],
    ["a number", 42],
    ["empty", ""],
    [
      "a JSON array payload",
      `${segment({ alg: "ES256" })}.${segment([1])}.c2ln`,
    ],
    [
      "a payload that is not JSON",
      `${segment({ alg: "ES256" })}.${Buffer.from("{").toString("base64url")}.c2ln`,
    ],
  ])("refuses an id_token that is %s", async (_, idToken) => {
    await rejection(exchangeWith(idToken), ServerError, REFUSED);
  });

  it("refuses an unsigned (alg none) ID token", async () => {
    await refusal(exchangeWith(jwt(valid, { key: "none" })), "alg");
  });

  it("refuses an ID token signed by a key the issuer does not publish", async () => {
    await refusal(exchangeWith(jwt(valid, { key: "other" })), "did not verify");
  });

  it("refuses HS256 keyed with the published RSA key (algorithm confusion)", async () => {
    await refusal(exchangeWith(jwt(valid, { key: "hs256-rsa" })), "alg");
  });

  it("refuses a token signed by a key published with use enc", async () => {
    const up = upstream({
      jwks: () => Response.json({ keys: [{ ...ecJwk, use: "enc" }] }),
    });
    await refusal(exchangeWith(jwt(valid), {}, up), "has no ES256 key");
  });

  it("refuses a token whose header alg disagrees with the key's alg", async () => {
    const up = upstream({
      jwks: () => Response.json({ keys: [{ ...ecJwk, alg: "ES384" }] }),
    });
    await refusal(exchangeWith(jwt(valid), {}, up), "has no ES256 key");
  });

  it("refuses an algorithm the discovery document does not list", async () => {
    const up = upstream({
      metadata: { id_token_signing_alg_values_supported: ["RS256"] },
    });
    await refusal(exchangeWith(jwt(valid), {}, up), "alg");
    await exchangeWith(jwt(valid, { key: "rsa" }), {}, up);
  });

  it("refuses an algorithm left out of idTokenAlgorithms", async () => {
    await refusal(
      exchangeWith(jwt(valid, { key: "rsa" }), {
        idTokenAlgorithms: ["ES256"],
      }),
      "alg",
    );
  });

  it("refuses the whole response, storing nothing, when the JWKS is down", async () => {
    const up = upstream({ jwks: () => new Response("", { status: 503 }) });
    await refusal(exchangeWith(jwt(valid), {}, up), "HTTP 503");
  });

  it("refuses a JWKS larger than the key set limit", async () => {
    const up = upstream({
      jwks: () =>
        new Response(
          JSON.stringify({ keys: [ecJwk], pad: "x".repeat(256 * 1024) }),
        ),
    });
    await refusal(exchangeWith(jwt(valid), {}, up), "too large");
  });

  it("refuses a JWKS with more keys than the limit", async () => {
    const up = upstream({
      jwks: () =>
        Response.json({
          keys: Array.from({ length: MAX_JWKS_KEYS + 1 }, () => ecJwk),
        }),
    });
    await refusal(exchangeWith(jwt(valid), {}, up), "keys");
  });

  it("fetches the JWKS once for concurrent sign-ins", async () => {
    const up = upstream({ idToken: jwt(valid) });
    const storage = new MemoryAuthRequestStorage();
    for (const state of ["s-1", "s-2", "s-3"]) {
      await storage.set(state, {
        codeVerifier: new Secret("v".repeat(43)),
        createdAtMs: NOW_MS,
      });
    }
    const client = clientFor(up, { authRequestStorage: storage });
    await Promise.all(
      ["s-1", "s-2", "s-3"].map((state) =>
        client.exchangeAuthorizationCode("code", state),
      ),
    );
    expect(up.requests.filter((path) => path === "/jwks")).toHaveLength(1);
  });

  it("refetches the JWKS for an unknown kid at most once per interval", async () => {
    const up = upstream();
    const storage = new MemoryAuthRequestStorage();
    for (const state of ["s-1", "s-2", "s-3"]) {
      await storage.set(state, {
        codeVerifier: new Secret("v".repeat(43)),
        createdAtMs: NOW_MS,
      });
    }
    const client = clientFor(up, { authRequestStorage: storage });
    up.idToken = jwt(valid);
    await client.exchangeAuthorizationCode("code", "s-1");
    clockMs += UNKNOWN_KID_REFETCH_INTERVAL_MS;
    up.idToken = jwt(
      { ...valid, iat: clockMs / 1000, exp: clockMs / 1000 + 60 },
      { kid: "rotated" },
    );
    try {
      await rejection(
        client.exchangeAuthorizationCode("code", "s-2"),
        ServerError,
        REFUSED,
      );
      await rejection(
        client.exchangeAuthorizationCode("code", "s-3"),
        ServerError,
        REFUSED,
      );
    } finally {
      clockMs = NOW_MS;
    }
    expect(up.requests.filter((path) => path === "/jwks")).toHaveLength(2);
  });

  it("verifies against idTokenKeys without fetching anything", async () => {
    const up = upstream();
    await exchangeWith(
      jwt(valid),
      {
        explicit: true,
        endpoints: {
          authorization: `${ISSUER}/authorize`,
          token: `${ISSUER}/token`,
        },
        idTokenKeys: { keys: [ecJwk] },
      },
      up,
    );
    expect(up.requests).not.toContain("/jwks");
  });

  it("puts nothing from the token in the error message", async () => {
    const error = await rejection(
      exchangeWith(jwt({ ...valid, iss: "https://evil.example\u0000x" })),
      ServerError,
    );
    expect(error.message).not.toContain("evil");
  });
});

describe("the connectors' private skip", () => {
  it("is not reachable from any package entry point", async () => {
    const root = new URL("../../", import.meta.url);
    for (const file of ["package.json", "jsr.json"]) {
      const manifest = JSON.parse(
        readFileSync(new URL(file, root), "utf8"),
      ) as { exports: Record<string, unknown> };
      const targets = JSON.stringify(manifest.exports);
      expect(targets).not.toMatch(/_id-token|\*/);
    }
    const publicClient = await import("./mod.ts");
    expect(Object.keys(publicClient)).not.toContain(
      "ID_TOKEN_VERIFIED_BY_CALLER",
    );
  });

  it.each([
    ["a string key", "idTokenVerifiedByCaller"],
    ["a registered symbol", Symbol.for("udibo.oauth2.idTokenVerifiedByCaller")],
  ])("still verifies when a public caller passes %s", async (_, key) => {
    await refusal(
      exchangeWith(jwt(valid, { key: "other" }), {
        [key]: true,
      } as Partial<DirectClientOptions>),
      "did not verify",
    );
  });
});

describe("refreshed ID tokens", () => {
  it("refuses a refreshed ID token for another client", async () => {
    const up = upstream({ idToken: jwt({ ...valid, aud: "other" }) });
    await refusal(clientFor(up).exchangeRefreshToken("rt"), '"aud"');
  });

  it("refuses a refreshed ID token from another issuer even at the session's origin", async () => {
    const up = upstream({
      idToken: jwt({ ...valid, iss: "https://evil.example" }),
    });
    await refusal(
      clientFor(up).exchangeRefreshToken("rt", {
        origin: "https://preview.example.com",
      }),
      '"iss"',
    );
  });

  it("refuses a refreshed ID token whose sub differs from the session's", async () => {
    const up = upstream({ idToken: jwt({ ...valid, sub: "user-2" }) });
    await refusal(
      clientFor(up).exchangeRefreshToken("rt", { idToken: jwt(valid) }),
      "original",
    );
  });

  it("accepts a refreshed ID token that keeps iss and sub", async () => {
    const up = upstream({ idToken: jwt(valid) });
    await clientFor(up).exchangeRefreshToken("rt", { idToken: jwt(valid) });
  });
});

describe("verifyIdToken", () => {
  it("returns the claims of a verified token", async () => {
    const claims = await clientFor(upstream()).verifyIdToken(jwt(valid));
    expect(claims.sub).toBe("user-1");
  });

  it("refuses a token that does not verify", async () => {
    await rejection(
      clientFor(upstream()).verifyIdToken(jwt(valid, { key: "other" })),
      ServerError,
      REFUSED,
    );
  });
});

describe("ID token settings at construction", () => {
  const base = { clientId: "app" };

  it("refuses explicit endpoints with an authorization endpoint and no key source", () => {
    thrown(
      () =>
        new DirectClient({
          ...base,
          endpoints: {
            authorization: `${ISSUER}/authorize`,
            token: `${ISSUER}/token`,
          },
          expectedIssuer: ISSUER,
        }),
      TypeError,
      "endpoints.jwks",
    );
  });

  it("refuses explicit endpoints with a device authorization endpoint and no key source", () => {
    thrown(
      () =>
        new DirectClient({
          ...base,
          endpoints: {
            deviceAuthorization: `${ISSUER}/device`,
            token: `${ISSUER}/token`,
          },
          expectedIssuer: ISSUER,
        }),
      TypeError,
      "endpoints.jwks",
    );
  });

  it("refuses explicit endpoints that can return ID tokens without expectedIssuer", () => {
    thrown(
      () =>
        new DirectClient({
          ...base,
          endpoints: {
            authorization: `${ISSUER}/authorize`,
            token: `${ISSUER}/token`,
            jwks: JWKS_URL,
          },
        }),
      TypeError,
      "expectedIssuer",
    );
  });

  it("refuses expectedIssuer beside issuer", () => {
    thrown(
      () =>
        new DirectClient({ ...base, issuer: ISSUER, expectedIssuer: ISSUER }),
      TypeError,
      "expectedIssuer",
    );
  });

  it("refuses a key source with explicit endpoints but no expectedIssuer", () => {
    thrown(
      () =>
        new DirectClient({
          ...base,
          endpoints: { token: `${ISSUER}/token` },
          idTokenKeys: { keys: [] },
        }),
      TypeError,
      "expectedIssuer",
    );
  });

  it("refuses endpoints.jwks beside idTokenKeys", () => {
    thrown(
      () =>
        new DirectClient({
          ...base,
          endpoints: { token: `${ISSUER}/token`, jwks: JWKS_URL },
          idTokenKeys: { keys: [] },
        }),
      TypeError,
      "idTokenKeys",
    );
  });

  it.each([["HS256"], ["none"], ["ES512"]])(
    "refuses %s in idTokenAlgorithms",
    (alg) => {
      thrown(
        () =>
          new DirectClient({
            ...base,
            issuer: ISSUER,
            idTokenAlgorithms: [alg],
          }),
        TypeError,
        alg,
      );
    },
  );

  it("refuses an empty idTokenAlgorithms", () => {
    thrown(
      () =>
        new DirectClient({ ...base, issuer: ISSUER, idTokenAlgorithms: [] }),
      TypeError,
      "at least one",
    );
  });

  it("refuses a malformed idTokenKeys", () => {
    thrown(
      () =>
        new DirectClient({
          ...base,
          endpoints: { token: `${ISSUER}/token` },
          idTokenKeys: {} as { keys: JsonWebKey[] },
          expectedIssuer: ISSUER,
        }),
      TypeError,
      '"keys"',
    );
  });

  it("lets a token-only client omit keys, and refuses any response carrying an ID token", async () => {
    const up = upstream({ idToken: jwt(valid) });
    const client = new DirectClient({
      ...base,
      endpoints: { token: `${ISSUER}/token` },
      fetch: () =>
        Promise.resolve(
          Response.json({
            access_token: "at",
            token_type: "Bearer",
            id_token: up.idToken,
          }),
        ),
    });
    await refusal(client.exchangeRefreshToken("rt"), "no key source");
  });
});

describe("DirectClient.verifyLogoutToken (OpenID Connect Back-Channel Logout 1.0 §2.6)", () => {
  const LOGOUT_REFUSED = "the logout_token did not verify";
  const event = {
    "http://schemas.openid.net/event/backchannel-logout": {},
  };
  const logout = {
    iss: ISSUER,
    aud: "app",
    sub: "user-1",
    sid: "sid-1",
    iat: NOW,
    exp: NOW + 120,
    jti: "jti-1",
    events: event,
  };

  async function logoutRefusal(token: string, detail: string): Promise<void> {
    const error = await rejection(
      clientFor(upstream()).verifyLogoutToken(token),
      ServerError,
      LOGOUT_REFUSED,
    );
    expect(
      ((error as Error & { cause?: unknown }).cause as Error).message,
    ).toContain(detail);
  }

  it("returns the sub and sid of a token signed by a published key", async () => {
    const subject = await clientFor(upstream()).verifyLogoutToken(jwt(logout));
    expect(subject.sub).toBe("user-1");
    expect(subject.sid?.expose()).toBe("sid-1");
    expect(JSON.stringify(subject)).not.toContain("sid-1");
  });

  it("accepts a typ of logout+jwt and a token naming only a sid", async () => {
    const { sub: _sub, ...sidOnly } = logout;
    const subject = await clientFor(upstream()).verifyLogoutToken(
      jwt(sidOnly, { header: { typ: "logout+jwt" } }),
    );
    expect(subject.sub).toBeUndefined();
    expect(subject.sid?.expose()).toBe("sid-1");
  });

  it("verifies with explicit endpoints and the expected issuer", async () => {
    expect(
      await clientFor(upstream(), { explicit: true }).verifyLogoutToken(
        jwt({ ...logout, sid: undefined }),
      ),
    ).toEqual({ sub: "user-1" });
  });

  it("refuses a token signed by a key the issuer does not publish", async () => {
    await logoutRefusal(jwt(logout, { key: "other" }), "");
  });

  it("refuses an unsecured token", async () => {
    await logoutRefusal(jwt(logout, { key: "none" }), "alg");
  });

  it("refuses an ID token typ such as at+jwt", async () => {
    await logoutRefusal(jwt(logout, { header: { typ: "at+jwt" } }), "typ");
  });

  it("refuses another issuer, another audience and an expired token", async () => {
    await logoutRefusal(
      jwt({ ...logout, iss: "https://evil.example" }),
      '"iss"',
    );
    await logoutRefusal(jwt({ ...logout, aud: "other" }), '"aud"');
    await logoutRefusal(
      jwt({ ...logout, exp: NOW - ID_TOKEN_CLOCK_TOLERANCE_SECONDS - 1 }),
      "expired",
    );
  });

  it("refuses a token without the back-channel logout event", async () => {
    await logoutRefusal(jwt({ ...logout, events: {} }), "events");
    await logoutRefusal(
      jwt({
        ...logout,
        events: { "http://schemas.openid.net/event/backchannel-logout": "x" },
      }),
      "not an object",
    );
  });

  it("refuses a nonce, a missing jti and a token naming neither sub nor sid", async () => {
    await logoutRefusal(jwt({ ...logout, nonce: "n" }), "nonce");
    await logoutRefusal(jwt({ ...logout, jti: undefined }), "jti");
    await logoutRefusal(
      jwt({ ...logout, sub: undefined, sid: undefined }),
      "neither",
    );
    await logoutRefusal(jwt({ ...logout, sid: "" }), "sid");
    await logoutRefusal(jwt({ ...logout, sid: "[REDACTED]" }), "sid");
  });

  it("refuses an events claim that is missing, an array, or holds an array", async () => {
    await logoutRefusal(jwt({ ...logout, events: undefined }), "events");
    await logoutRefusal(jwt({ ...logout, events: [] }), "events");
    await logoutRefusal(
      jwt({
        ...logout,
        events: { "http://schemas.openid.net/event/backchannel-logout": [] },
      }),
      "not an object",
    );
  });

  it("refuses an algorithm the discovery document does not list", async () => {
    const client = clientFor(
      upstream({
        metadata: { id_token_signing_alg_values_supported: ["RS256"] },
      }),
    );
    const error = await rejection(
      client.verifyLogoutToken(jwt(logout)),
      ServerError,
      LOGOUT_REFUSED,
    );
    expect(
      ((error as Error & { cause?: unknown }).cause as Error).message,
    ).toContain("alg");
    expect(
      await client.verifyLogoutToken(jwt(logout, { key: "rsa" })),
    ).toMatchObject({
      sub: logout.sub,
    });
  });

  it("refuses an empty jti and a sub that is not a string", async () => {
    await logoutRefusal(jwt({ ...logout, jti: "" }), "jti");
    await logoutRefusal(jwt({ ...logout, sub: 7 }), "sub");
  });

  it("refuses a client without a key source and a value that is not a string", async () => {
    const tokenOnly = new DirectClient({
      clientId: "app",
      endpoints: { token: `${ISSUER}/token` },
      clock: { now: () => clockMs },
    });
    await rejection(
      tokenOnly.verifyLogoutToken(jwt(logout)),
      ServerError,
      LOGOUT_REFUSED,
    );
    await rejection(
      clientFor(upstream()).verifyLogoutToken(42 as unknown as string),
      ServerError,
      LOGOUT_REFUSED,
    );
  });
});

const mlDsaSupported = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

async function mlDsaJwt(
  key: SigningKey,
  claims: Record<string, unknown>,
  header: Record<string, unknown> = {},
): Promise<string> {
  const input = `${segment({ alg: key.alg, kid: key.kid, ...header })}.${segment(claims)}`;
  const signature = await crypto.subtle.sign(
    { name: key.alg },
    key.privateKey,
    new TextEncoder().encode(input),
  );
  return `${input}.${Buffer.from(signature).toString("base64url")}`;
}

describe.runIf(mlDsaSupported)("ML-DSA ID tokens (RFC 9964)", () => {
  const withKeys = (...keys: unknown[]): Upstream =>
    upstream({ jwks: () => Response.json({ keys }) });

  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const) {
    it(`accepts a ${alg} ID token when idTokenAlgorithms names it`, async () => {
      const key = await generateSigningKey({ alg });
      const token = await mlDsaJwt(key, valid);
      const { tokens } = await exchangeWith(
        token,
        { idTokenAlgorithms: [alg, "ES256"] },
        withKeys(ecJwk, key.publicJwk),
      );
      expect(tokens.idToken?.expose()).toBe(token);
    });
  }

  it("refuses an ML-DSA ID token unless idTokenAlgorithms names it", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    await refusal(
      exchangeWith(await mlDsaJwt(key, valid), {}, withKeys(key.publicJwk)),
      "alg",
    );
  });

  it("refuses a token whose header names another ML-DSA level than its key", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    await refusal(
      exchangeWith(
        await mlDsaJwt(key, valid, { alg: "ML-DSA-65" }),
        { idTokenAlgorithms: ["ML-DSA-44", "ML-DSA-65"] },
        withKeys(key.publicJwk),
      ),
      "has no ML-DSA-65 key",
    );
  });

  it("refuses an ML-DSA key published without alg", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const { alg: _, ...withoutAlg } = key.publicJwk;
    await refusal(
      exchangeWith(
        await mlDsaJwt(key, valid),
        { idTokenAlgorithms: ["ML-DSA-44"] },
        withKeys(withoutAlg),
      ),
      "has no ML-DSA-44 key",
    );
  });

  it("refuses an ML-DSA ID token signed by a key the issuer does not publish", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const stranger = await generateSigningKey({ alg: "ML-DSA-44" });
    await refusal(
      exchangeWith(
        await mlDsaJwt(stranger, valid, { kid: key.kid }),
        { idTokenAlgorithms: ["ML-DSA-44"] },
        withKeys(key.publicJwk),
      ),
      "did not verify",
    );
  });

  it("verifies an ML-DSA logout token", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const client = clientFor(withKeys(key.publicJwk), {
      idTokenAlgorithms: ["ML-DSA-44"],
    });
    const token = await mlDsaJwt(key, {
      iss: ISSUER,
      aud: "app",
      sub: "user-1",
      iat: NOW,
      exp: NOW + 120,
      jti: "jti-ml",
      events: { "http://schemas.openid.net/event/backchannel-logout": {} },
    });
    expect(await client.verifyLogoutToken(token)).toEqual({ sub: "user-1" });
  });

  it("names the runtime when it cannot verify ML-DSA", async () => {
    const key = await generateSigningKey({ alg: "ML-DSA-44" });
    const token = await mlDsaJwt(key, valid);
    const importKey = vi
      .spyOn(crypto.subtle, "importKey")
      .mockRejectedValue(
        new DOMException("Unrecognized algorithm name", "NotSupportedError"),
      );
    try {
      await refusal(
        exchangeWith(
          token,
          { idTokenAlgorithms: ["ML-DSA-44"] },
          withKeys(key.publicJwk),
        ),
        "Node.js 24.7 or later",
      );
    } finally {
      importKey.mockRestore();
    }
  });
});
