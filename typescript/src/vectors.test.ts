import { scryptSync } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";

import {
  afterEach,
  assert,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";

import * as errors from "./errors.ts";
import { hasUpstreamMark } from "./_upstream.ts";
import {
  checkPermissions,
  type CheckPermissionsResult,
  type CheckResource,
} from "./client/check.ts";
import { isPrivateNetworkHost } from "./client/_network.ts";
import { createIdentifierResolver } from "./identity/identifier.ts";
import { parsePhc } from "./identity/migration.ts";
import {
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  type PasskeyAuthenticationResponse,
  type PasskeyRegistrationResponse,
  PasskeyService,
} from "./identity/passkeys/mod.ts";
import { otpRateKey } from "./identity/otp.ts";
import {
  hashRecoveryCode,
  normalizeRecoveryCode,
} from "./identity/mfa/recovery-codes.ts";
import { parseAuthenticatorData } from "@simplewebauthn/server/helpers";
import { Hono } from "hono";
import { getCookie } from "hono/cookie";

import { EncryptedCookieAuthRequestStorage } from "./adapters/hono/bff/auth-request-store.ts";
import { resolveProxyUrl } from "./adapters/hono/bff/proxy.ts";
import {
  EncryptedCookieSessionStore,
  storedSessionData,
} from "./adapters/hono/bff/session-store.ts";
import { storedAuthRequestRecord } from "./client/storage.ts";
import { generateTotpCode, verifyTotpCode } from "./identity/mfa/totp.ts";
import { hashPassword, verifyPassword } from "./identity/password.ts";
import { Scope, ScopeSyntaxError } from "./models/scope.ts";
import { parseAuthenticationRequest } from "./server/authentication-request.ts";
import { JwksTokenReader } from "./server/jwks-token-reader.ts";
import {
  BUILT_IN_GRANT_TYPES,
  isGrantType,
} from "./server/authorization-server.ts";
import { isPublicSuffix } from "./server/public-suffix/mod.ts";
import { matchRedirectUri } from "./server/redirect-uri.ts";
import { resourceIndicatorOf } from "./server/_resource-indicator.ts";
import { ResourceServer } from "./server/resource-server.ts";
import {
  importSigningKeyJwk,
  signJwt,
  verifyJwt,
} from "./server/signing-keys.ts";
import type { TestClient, TestUser } from "./testing/_test_fixtures.ts";
import { encodeBasicAuth, tryParseBasicAuth } from "./utils/basic-auth.ts";
import { deriveSealKey, seal, unseal } from "./utils/crypto.ts";
import { jwkThumbprint } from "./utils/_jwk-thumbprint.ts";
import { generateCodeChallenge, validateCodeVerifier } from "./utils/pkce.ts";

const vectorsUrl = new URL("../../conformance/vectors/", import.meta.url);

function readVectors<T>(name: string): T {
  return JSON.parse(readFileSync(new URL(name, vectorsUrl), "utf8")) as T;
}

const loaded = new Set<string>();

function vectors<T>(name: string): T {
  loaded.add(name);
  return readVectors<T>(name);
}

const fromHex = (hex: string): Uint8Array =>
  new Uint8Array(Buffer.from(hex, "hex"));
const utf8 = new TextEncoder();

describe("grant-type.json", () => {
  const file = vectors<{
    cases: { name: string; value: string; valid: boolean; known: boolean }[];
  }>("grant-type.json");

  for (const c of file.cases) {
    it(`${c.valid ? "accepts" : "refuses"} ${c.name}${c.known ? " as a known grant type" : ""}`, () => {
      expect(isGrantType(c.value)).toBe(c.valid);
      expect(BUILT_IN_GRANT_TYPES.includes(c.value)).toBe(c.known);
    });
  }

  it("lists every known grant type", () => {
    const known = file.cases.filter((c) => c.known).map((c) => c.value);
    expect(known.toSorted()).toStrictEqual(BUILT_IN_GRANT_TYPES.toSorted());
  });
});

describe("resource-indicator.json", () => {
  const file = vectors<{
    cases: { name: string; value: string; valid: boolean }[];
  }>("resource-indicator.json");

  for (const c of file.cases) {
    it(`${c.valid ? "accepts" : "refuses"} ${c.name}`, () => {
      const read = () =>
        resourceIndicatorOf(new URLSearchParams([["resource", c.value]]));
      if (c.valid) expect(read()).toBe(c.value);
      else expect(read).toThrow(errors.InvalidTargetError);
    });
  }
});

describe("pkce.json", () => {
  const file = vectors<{
    challenges: { name: string; verifier: string; challenge: string }[];
    verifiers: { name: string; verifier: string; valid: boolean }[];
  }>("pkce.json");

  for (const c of file.challenges) {
    it(`S256 challenge: ${c.name}`, async () => {
      expect(await generateCodeChallenge(c.verifier)).toBe(c.challenge);
    });
  }
  for (const c of file.verifiers) {
    it(`verifier: ${c.name}`, () => {
      expect(validateCodeVerifier(c.verifier)).toBe(c.valid);
    });
  }
});

describe("jwk-thumbprint.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      jwk: JsonWebKey;
      thumbprint?: string;
      error?: true;
    }[];
  }>("jwk-thumbprint.json");

  for (const c of file.cases) {
    it(c.name, async () => {
      if (c.error) {
        await expect(jwkThumbprint(c.jwk)).rejects.toThrow(TypeError);
      } else {
        expect(await jwkThumbprint(c.jwk)).toBe(c.thumbprint);
      }
    });
  }
});

describe("jws.json", () => {
  type Jwk = JsonWebKey & { kid: string };
  const file = vectors<{
    now: number;
    issuer: string;
    audience: string;
    keys: Record<string, Jwk>;
    sign: {
      name: string;
      key: string;
      header: Record<string, unknown>;
      payload: Record<string, unknown>;
      token: string;
    }[];
    verify: {
      name: string;
      key: string;
      token: string;
      signature_valid: boolean;
      accepted: boolean;
    }[];
  }>("jws.json");
  const publicJwk = (jwk: Jwk): Jwk => {
    const { d: _d, p: _p, q: _q, dp: _dp, dq: _dq, qi: _qi, ...rest } = jwk;
    return rest;
  };

  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"], now: file.now * 1000 });
  });
  afterEach(() => {
    vi.useRealTimers();
  });

  for (const c of file.sign) {
    it(`sign: ${c.name}`, async () => {
      const key = await importSigningKeyJwk(file.keys[c.key]!);
      const { alg: _alg, kid: _kid, ...header } = c.header;
      const token = await signJwt(key, c.payload, header);
      expect(token).toBe(c.token);
      const [headerPart] = token.split(".");
      expect(
        JSON.parse(Buffer.from(headerPart!, "base64url").toString()),
      ).toEqual(c.header);
    });
  }

  for (const c of file.verify) {
    it(`verify: ${c.name}`, async () => {
      const key = publicJwk(file.keys[c.key]!);
      const payload = await verifyJwt(c.token, key);
      expect(payload !== undefined).toBe(c.signature_valid);

      const reader = new JwksTokenReader<{
        client: TestClient;
        user: TestUser;
      }>({
        issuer: file.issuer,
        audience: file.audience,
        jwksUri: `${file.issuer}/jwks`,
        clockSkewSeconds: 0,
        getClient: (claims) => ({ id: String(claims.client_id) }),
        fetch: () =>
          Promise.resolve(
            Response.json({ keys: Object.values(file.keys).map(publicJwk) }),
          ),
      });
      const token = await reader.getToken(c.token).catch(() => undefined);
      expect(token !== undefined).toBe(c.accepted);
    });
  }
});

describe("pbkdf2.json", () => {
  const file = vectors<{
    cases: {
      password: string;
      salt: string;
      iterations: number;
      hash: string;
    }[];
  }>("pbkdf2.json");

  for (const c of file.cases) {
    it(`${c.iterations} iterations, salt ${c.salt}`, async () => {
      expect(await hashPassword(c.password, c.salt, c.iterations)).toBe(c.hash);
      expect(
        await verifyPassword(c.password, c.salt, c.hash, c.iterations),
      ).toBe(true);
    });
  }
});

describe("phc.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      input: string;
      result: {
        id: string;
        version?: number;
        params: Record<string, string>;
        salt_hex?: string;
        hash_hex?: string;
      } | null;
    }[];
  }>("phc.json");

  for (const c of file.cases) {
    it(c.name, () => {
      const parsed = parsePhc(c.input);
      if (c.result === null) {
        expect(parsed).toBeNull();
        return;
      }
      const { salt_hex, hash_hex, ...rest } = c.result;
      expect(parsed).toEqual({
        ...rest,
        ...(salt_hex !== undefined ? { salt: fromHex(salt_hex) } : {}),
        ...(hash_hex !== undefined ? { hash: fromHex(hash_hex) } : {}),
      });
    });
  }
});

describe("legacy-password-hashes.json", () => {
  type Case = {
    name: string;
    password: string;
    hash: string;
    matches: boolean;
  };
  const file = vectors<{ bcrypt: Case[]; argon2: Case[]; scrypt: Case[] }>(
    "legacy-password-hashes.json",
  );

  for (const c of file.scrypt) {
    it(`scrypt: ${c.name}`, () => {
      const parsed = parsePhc(c.hash);
      expect(parsed?.id).toBe("scrypt");
      const { ln, r, p } = parsed!.params;
      const derived = scryptSync(
        c.password,
        parsed!.salt!,
        parsed!.hash!.length,
        {
          N: 2 ** Number(ln),
          r: Number(r),
          p: Number(p),
        },
      );
      expect(derived.equals(Buffer.from(parsed!.hash!))).toBe(c.matches);
    });
  }
  for (const c of file.argon2) {
    it(`argon2 parses: ${c.name}`, () => {
      expect(parsePhc(c.hash)?.id).toMatch(/^argon2(?:i|d|id)$/);
    });
  }
  for (const c of file.bcrypt) {
    it(`bcrypt is 60 characters: ${c.name}`, () => {
      expect(c.hash).toMatch(/^\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}$/);
    });
  }
});

describe("bff-session-cookie.json", () => {
  const file = vectors<{
    secret: string;
    key_context: string;
    now_ms: number;
    session: Record<string, unknown>;
    minimal: Record<string, unknown>;
    sealed: Record<string, string>;
    sealed_minimal: Record<string, string>;
  }>("bff-session-cookie.json");
  const store = new EncryptedCookieSessionStore({
    secret: file.secret,
    keyContext: file.key_context,
    clock: { now: () => file.now_ms },
  });

  for (const [name, sealed] of Object.entries(file.sealed)) {
    it(`opens ${name}`, async () => {
      const data = await store.read(sealed);
      expect(data && storedSessionData(data)).toMatchObject(file.session);
    });
  }
  for (const [name, sealed] of Object.entries(file.sealed_minimal)) {
    it(`opens minimal ${name}`, async () => {
      const data = await store.read(sealed);
      expect(data && storedSessionData(data)).toMatchObject(file.minimal);
    });
  }
});

describe("bff-auth-request-cookie.json", () => {
  const file = vectors<{
    secret: string;
    key_context: string;
    now_ms: number;
    pending: Record<string, Record<string, unknown>>;
    sealed: Record<string, string>;
  }>("bff-auth-request-cookie.json");
  const storage = new EncryptedCookieAuthRequestStorage({
    secret: file.secret,
    keyContext: file.key_context,
    clock: { now: () => file.now_ms },
  });
  const app = new Hono();
  app.get("/", async (c) => {
    const found = await storage.forRequest(c).get(c.req.query("state")!);
    return c.json(found && storedAuthRequestRecord(found));
  });

  for (const [name, sealed] of Object.entries(file.sealed)) {
    for (const [state, record] of Object.entries(file.pending)) {
      it(`opens ${state} from ${name}`, async () => {
        const response = await app.request(`/?state=${state}`, {
          headers: { cookie: `__Host-oauth2_auth_request=${sealed}` },
        });
        expect(await response.json()).toStrictEqual(record);
      });
    }
  }
});

describe("bff-cookie-header.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      cookie: string;
      cookie_name: string;
      value: string | null;
    }[];
  }>("bff-cookie-header.json");
  const app = new Hono();
  app.get("/", (c) =>
    c.json({ value: getCookie(c, c.req.query("name")!) ?? null }),
  );

  for (const c of file.cases) {
    it(c.name, async () => {
      const response = await app.request(
        `/?name=${encodeURIComponent(c.cookie_name)}`,
        { headers: { cookie: c.cookie } },
      );
      expect(await response.json()).toStrictEqual({ value: c.value });
    });
  }
});

describe("bff-proxy-url.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      base: string;
      request_url: string;
      strip_prefix?: string;
      url?: string;
      error?: string;
    }[];
  }>("bff-proxy-url.json");

  for (const c of file.cases) {
    it(c.name, () => {
      const resolve = () =>
        resolveProxyUrl(new URL(c.base), c.request_url, c.strip_prefix).href;
      if (c.error === undefined) expect(resolve()).toBe(c.url);
      else expect(resolve).toThrow(c.error);
    });
  }
});

describe("passkey-authenticator-data.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      authenticator_data: string;
      expected: { typescript: { credential_public_key: string } };
    }[];
  }>("passkey-authenticator-data.json");

  for (const c of file.cases) {
    it(c.name, () => {
      const parsed = parseAuthenticatorData(
        Uint8Array.from(Buffer.from(c.authenticator_data, "hex")),
      );
      expect(Buffer.from(parsed.credentialPublicKey!).toString("hex")).toBe(
        c.expected.typescript.credential_public_key,
      );
    });
  }
});

describe("totp.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      secret_hex?: string;
      secret_base32?: string;
      algorithm: "SHA-1" | "SHA-256" | "SHA-512";
      digits: number;
      period_seconds: number;
      time: number;
      code: string;
    }[];
  }>("totp.json");

  for (const c of file.cases) {
    it(c.name, async () => {
      const options = {
        secret:
          c.secret_hex !== undefined ? fromHex(c.secret_hex) : c.secret_base32!,
        algorithm: c.algorithm,
        digits: c.digits,
        periodSeconds: c.period_seconds,
        timestamp: c.time * 1000,
      };
      expect(await generateTotpCode(options)).toBe(c.code);
      expect(
        await verifyTotpCode({ ...options, code: c.code, windows: 0 }),
      ).toMatchObject({ valid: true });
    });
  }
});

describe("recovery-codes.json", () => {
  const file = vectors<{
    format: string;
    normalized_length: number;
    cases: { input: string; normalized: string; hash: string }[];
  }>("recovery-codes.json");

  for (const c of file.cases) {
    it(`normalizes and hashes ${JSON.stringify(c.input)}`, async () => {
      expect(normalizeRecoveryCode(c.input)).toBe(c.normalized);
      expect(c.normalized).toHaveLength(file.normalized_length);
      expect(await hashRecoveryCode(c.input)).toBe(c.hash);
    });
  }

  it("generates codes in the format", async () => {
    const { generateRecoveryCodes } =
      await import("./identity/mfa/recovery-codes.ts");
    const { codes } = await generateRecoveryCodes({ count: 50 });
    for (const code of codes) {
      expect(code.expose()).toMatch(new RegExp(file.format));
    }
  });
});

describe("seal.json", () => {
  const file = vectors<{
    secret: string;
    info: string;
    open: { name?: string; sealed: string; plaintext: string | null }[];
  }>("seal.json");

  for (const [index, c] of file.open.entries()) {
    it(`opens: ${c.name ?? `value ${index + 1}`}`, async () => {
      const key = await deriveSealKey(file.secret, file.info);
      const opened = await unseal(key, c.sealed);
      expect(opened === null ? null : new TextDecoder().decode(opened)).toBe(
        c.plaintext,
      );
    });
  }

  it("seals values that open with the same key and info", async () => {
    const key = await deriveSealKey(file.secret, file.info);
    const sealed = await seal(key, utf8.encode("round trip"));
    expect(Buffer.from(sealed, "base64url")).toHaveLength(12 + 10 + 16);
    expect(new TextDecoder().decode((await unseal(key, sealed))!)).toBe(
      "round trip",
    );
  });
});

describe("redirect-uri.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      registered: string[];
      redirect_uri: string;
      public_suffix_list: boolean;
      match: string | null;
    }[];
  }>("redirect-uri.json");

  for (const c of file.cases) {
    it(c.name, () => {
      expect(
        matchRedirectUri(
          c.registered,
          c.redirect_uri,
          c.public_suffix_list ? isPublicSuffix : undefined,
        ) ?? null,
      ).toBe(c.match);
    });
  }
});

describe("scope.json", () => {
  const file = vectors<{
    cases: { name: string; input: string; tokens: string[] | null }[];
  }>("scope.json");

  for (const c of file.cases) {
    it(c.name, () => {
      if (c.tokens === null) {
        expect(() => new Scope(c.input)).toThrow(ScopeSyntaxError);
        return;
      }
      const scope = new Scope(c.input);
      expect([...scope]).toEqual(c.tokens);
      expect(scope.toString()).toBe(c.tokens.join(" "));
    });
  }
});

describe("basic-auth.json", () => {
  const file = vectors<{
    parse: {
      name: string;
      header: string;
      credentials: { name: string; pass: string } | null;
    }[];
    encode: { client_id: string; client_secret: string; header: string }[];
  }>("basic-auth.json");

  for (const c of file.parse) {
    it(`parses: ${c.name}`, () => {
      expect(tryParseBasicAuth(c.header) ?? null).toEqual(c.credentials);
    });
  }
  for (const c of file.encode) {
    it(`encodes ${JSON.stringify(c.client_id)}`, () => {
      expect(encodeBasicAuth(c.client_id, c.client_secret)).toBe(c.header);
      expect(tryParseBasicAuth(c.header)).toEqual({
        name: c.client_id,
        pass: c.client_secret,
      });
    });
  }
});

type JsonValue =
  | string
  | number
  | boolean
  | null
  | JsonValue[]
  | { [key: string]: JsonValue };

describe("error-responses.json", () => {
  type Body = { content_type: string; body: Record<string, unknown> };
  const file = vectors<{
    cases: {
      name: string;
      code: string;
      message?: string;
      error_uri?: string;
      extensions?: Record<string, JsonValue>;
      status: number;
      oauth2: Body;
      problem_details: Body;
    }[];
  }>("error-responses.json");
  const errorTypes = Object.values(errors).filter(
    (value): value is errors.OAuth2ErrorClass =>
      typeof value === "function" &&
      value.prototype instanceof Error &&
      value !== errors.OAuth2Error,
  );

  for (const c of file.cases) {
    for (const format of ["oauth2", "problem-details"] as const) {
      it(`${format}: ${c.name}`, async () => {
        const ErrorType = errorTypes.find(
          (type) => new type().extensions.error === c.code,
        )!;
        const error = new ErrorType(c.message, {
          extensions: {
            ...(c.error_uri ? { error_uri: c.error_uri } : {}),
            ...c.extensions,
          },
        });
        const server = new ResourceServer<{
          client: TestClient;
          user: TestUser;
        }>({
          resolve: () => ({}) as never,
          errorFormat: format,
        });
        const response = server.createErrorResponse(error);
        const expected = format === "oauth2" ? c.oauth2 : c.problem_details;
        expect(response.status).toBe(c.status);
        expect(response.headers.get("content-type")).toBe(
          expected.content_type,
        );
        expect(await response.json()).toEqual(expected.body);
      });
    }
  }
});

describe("check-answer.json", () => {
  const file = vectors<{
    cases: {
      name: string;
      rule: string;
      permissions: string[];
      resource: CheckResource | null;
      answer: unknown;
      accepted: boolean;
      result?: CheckPermissionsResult;
    }[];
  }>("check-answer.json");
  for (const c of file.cases) {
    it(c.name, async () => {
      const answering = (() =>
        Promise.resolve(Response.json(c.answer))) as unknown as typeof fetch;
      const check = checkPermissions({
        endpoint: "https://tenant.example.com/api/check",
        accessToken: "token-1",
        permissions: c.permissions,
        ...(c.resource ? { resource: c.resource } : {}),
        fetch: answering,
      });
      if (c.accepted) {
        expect(await check).toStrictEqual(c.result);
      } else {
        const error = await check.then(
          () => undefined,
          (thrown: unknown) => thrown,
        );
        assert(error instanceof errors.ServerError, `${c.name} was accepted`);
        assert(hasUpstreamMark(error), `${c.name} is not marked upstream`);
      }
    });
  }
});

describe("conformance/vectors/private-address.json", () => {
  const file = vectors<{
    cases: { name: string; url: string; address: string; public: boolean }[];
  }>("private-address.json");

  for (const c of file.cases) {
    it(c.name, () => {
      const { hostname } = new URL(c.url);
      expect(hostname.replace(/^\[|\]$/g, "")).toBe(c.address);
      expect(isPrivateNetworkHost(hostname)).toBe(!c.public);
    });
  }
});

describe("conformance/vectors/text.json", () => {
  const file = vectors<{
    identifiers: { name: string; input: string; kind: string; value: string }[];
    emailFold: { name: string; input: string; output: string }[];
    formDecode: { name: string; body: string; pairs: [string, string][] }[];
    nonNegativeInteger: { name: string; input: string; value: number | null }[];
  }>("text.json");

  for (const c of file.identifiers) {
    it(`identifiers: ${c.name}`, async () => {
      const seen: [string, string][] = [];
      const resolve = createIdentifierResolver({
        email: (value) => void seen.push(["email", value]),
        username: (value) => void seen.push(["username", value]),
        phone: (value) => void seen.push(["phone", value]),
      });
      await resolve(c.input);
      expect(seen).toEqual([[c.kind, c.value]]);
    });
  }

  for (const c of file.emailFold) {
    it(`emailFold: ${c.name}`, () => {
      expect(otpRateKey("sign-in", c.input)).toBe(`otp:sign-in:${c.output}`);
    });
  }

  for (const c of file.formDecode) {
    it(`formDecode: ${c.name}`, () => {
      expect([...new URLSearchParams(c.body)]).toEqual(c.pairs);
    });
  }

  for (const c of file.nonNegativeInteger) {
    it(`nonNegativeInteger: ${c.name}`, () => {
      const params = new URLSearchParams([["max_age", c.input]]);
      if (c.value === null) {
        expect(() => parseAuthenticationRequest(params, [])).toThrow(
          errors.InvalidRequestError,
        );
      } else {
        expect(parseAuthenticationRequest(params, []).maxAge).toBe(c.value);
      }
    });
  }
});

describe("conformance/vectors", () => {
  it("has a loader for every vector file", () => {
    const files = readdirSync(vectorsUrl).filter((name) =>
      name.endsWith(".json"),
    );
    expect(files.toSorted((a, b) => a.localeCompare(b))).toEqual(
      [...loaded].toSorted((a, b) => a.localeCompare(b)),
    );
  });

  it("describes every vector file", () => {
    for (const name of loaded) {
      expect(
        readVectors<{ description?: unknown }>(name).description,
        name,
      ).toEqual(expect.any(String));
    }
  });
});

describe("passkey-ceremonies.json", () => {
  interface Case {
    name: string;
    ceremony: "registration" | "authentication";
    relying_party: { id: string; origins: string[] };
    user_verification: "preferred" | "required";
    challenge: {
      challenge: string;
      ceremony: "registration" | "authentication";
      user_id?: string;
    };
    user_id?: string;
    stored?: {
      credential_id: string;
      user_id: string;
      rp_id: string;
      public_key: string;
      sign_count: number;
      multi_device: boolean;
    };
    response: unknown;
    expected: Record<string, unknown>;
  }
  const file = vectors<{ cases: Case[] }>("passkey-ceremonies.json");
  const farFuture = Date.UTC(2100, 0, 1);
  const refused = { configuration_refused: true } as const;
  async function configured<T>(
    finish: () => Promise<T>,
  ): Promise<T | typeof refused> {
    try {
      return await finish();
    } catch (error) {
      if (
        error instanceof TypeError &&
        error.message.startsWith("relyingParty.")
      ) {
        return refused;
      }
      throw error;
    }
  }

  for (const c of file.cases) {
    it(c.name, async () => {
      const store = new MemoryPasskeyStore();
      const challenges = new MemoryPasskeyChallengeStore();
      const service = new PasskeyService({
        store,
        challenges,
        userVerification: c.user_verification,
      });
      await challenges.put("vector-ceremony", {
        challenge: c.challenge.challenge,
        ceremony: c.challenge.ceremony,
        rpId: c.relying_party.id,
        ...(c.challenge.user_id === undefined
          ? {}
          : { userId: c.challenge.user_id }),
        expiresAt: farFuture,
      });
      if (c.ceremony === "registration") {
        const result = await configured(() =>
          service.finishRegistration({
            relyingParty: { ...c.relying_party, name: "Vectors" },
            ceremonyId: "vector-ceremony",
            userId: c.user_id!,
            response: c.response as PasskeyRegistrationResponse,
          }),
        );
        const answer =
          "configuration_refused" in result
            ? refused
            : result.registered
              ? {
                  registered: true,
                  credential_id: result.passkey.credentialId,
                  public_key: Buffer.from(result.passkey.publicKey).toString(
                    "base64url",
                  ),
                  sign_count: result.passkey.signCount,
                  multi_device: result.passkey.multiDevice,
                  backed_up: result.passkey.backedUp,
                  user_verified: result.userVerified,
                  transports: result.passkey.transports,
                }
              : { registered: false, reason: result.reason };
        expect(answer).toMatchObject(c.expected);
        return;
      }
      const stored = c.stored!;
      await store.addPasskey(
        {
          credentialId: stored.credential_id,
          userId: stored.user_id,
          rpId: stored.rp_id,
          publicKey: Uint8Array.from(
            Buffer.from(stored.public_key, "base64url"),
          ),
          signCount: stored.sign_count,
          transports: [],
          aaguid: "00000000-0000-0000-0000-000000000000",
          multiDevice: stored.multi_device,
          backedUp: false,
          name: "Passkey",
          createdAt: new Date(0),
          lastUsedAt: null,
        },
        25,
      );
      const result = await configured(() =>
        service.finishAuthentication({
          relyingParty: { ...c.relying_party, name: "Vectors" },
          ceremonyId: "vector-ceremony",
          response: c.response as PasskeyAuthenticationResponse,
        }),
      );
      const answer =
        "configuration_refused" in result
          ? refused
          : result.valid
            ? {
                valid: true,
                user_id: result.userId,
                sign_count: result.passkey.signCount,
                user_verified: result.userVerified,
                backed_up: result.passkey.backedUp,
              }
            : { valid: false, reason: result.reason };
      expect(answer).toMatchObject(c.expected);
    });
  }
});
