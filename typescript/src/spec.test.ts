import { Secret } from "./models/secret.ts";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { isoBase64URL, isoCBOR } from "@simplewebauthn/server/helpers";

import { Ajv2020 } from "ajv/dist/2020.js";
import { assert, describe, expect, it, vi } from "vitest";
import { parse } from "yaml";

import {
  CODE_ERROR_HEADERS,
  RESPONSE_ERROR_HEADERS,
} from "./_error-headers.ts";
import * as errors from "./errors.ts";
import {
  identityErrorStatus,
  type IdentityErrorCode,
} from "./identity/errors.ts";
import {
  DEFAULT_PBKDF2_ITERATIONS,
  LEGACY_PBKDF2_ITERATIONS,
} from "./identity/password.ts";
import {
  DEFAULT_PASSKEY_ALGORITHMS,
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  type PasskeyAlgorithm,
  type PasskeyRelyingParty,
  PasskeyService,
  type PasskeyServiceOptions,
} from "./identity/passkeys/service.ts";
import { isJwtExpired, isPast } from "./utils/_expiry.ts";
import {
  AuthorizationServer,
  type AuthorizationServerGrants,
  BUILT_IN_GRANT_TYPES,
  ENDPOINT_METHODS,
  ENDPOINT_PATHS,
  type EndpointKey,
} from "./server/authorization-server.ts";
import { MemoryDpopReplayStore } from "./server/dpop.ts";
import { AuthorizationCodeGrant } from "./server/grants/authorization-code.ts";
import { ClientCredentialsGrant } from "./server/grants/client-credentials.ts";
import { DeviceAuthorizationGrant } from "./server/grants/device-authorization.ts";
import { JwksTokenReader } from "./server/jwks-token-reader.ts";
import { Scope } from "./models/scope.ts";
import { ResourceServer } from "./server/resource-server.ts";
import {
  DEFAULT_MAX_ACCESS_TOKEN_BYTES,
  DEFAULT_MAX_ID_TOKEN_BYTES,
  generateSigningKey,
  signJwt,
  StaticSigningKeyProvider,
} from "./server/signing-keys.ts";
import { JWKS_FETCH_TIMEOUT_MS, REQUEST_TIMEOUT_MS } from "./client/_http.ts";
import { ID_TOKEN_EXPIRY_LEEWAY_SECONDS } from "./identity/external/_shared.ts";
import { ID_TOKEN_CLOCK_TOLERANCE_SECONDS } from "./client/_id-token.ts";
import { TestPasskeyAuthenticator } from "./testing/passkey-authenticator.ts";
import {
  passkeyCeremonyVectors,
  replayPasskeyCeremony,
} from "./_test_passkey-ceremonies.ts";
import {
  basicAuthHeader,
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenStore,
  MemoryUserService,
  type TestClient,
  type TestUser,
  tokenRequest,
  testChallenge,
  testVerifier,
} from "./testing/_test_fixtures.ts";
import {
  DEFAULT_MAX_BODY_BYTES,
  DEFAULT_MAX_KEY_SET_BYTES,
  DEFAULT_MAX_RESPONSE_BYTES,
  DEFAULT_MAX_TOKEN_BODY_BYTES,
} from "./utils/_body.ts";
import {
  type CodeExchange,
  defaultTokenPolicy,
  opaqueTokenGenerator,
} from "./server/services/token.ts";

const tokenPolicy = defaultTokenPolicy<{
  client: TestClient;
  user: TestUser;
}>();
const tokenGenerator = opaqueTokenGenerator<{
  client: TestClient;
  user: TestUser;
}>();

const specUrl = new URL("../../spec/", import.meta.url);

function readSpec<T>(name: string): T {
  return parse(readFileSync(new URL(name, specUrl), "utf8")) as T;
}

interface ErrorSpec {
  code: string;
  headers?: string[];
  status: number;
  title: string;
  default_description: string;
  bearer_challenge: boolean;
  dpop_challenge: boolean;
  error_type: boolean;
}
interface HeaderSpec {
  name: string;
  value: string;
  when?: { status?: number[]; request_header?: string };
}
interface ErrorsFile {
  errors: ErrorSpec[];
  responses: Record<string, { endpoints: string[]; headers: HeaderSpec[] }>;
}
interface EndpointSpec {
  key: EndpointKey;
  path: string;
  methods: string[];
  metadata_field?: string;
}
interface DefaultSpec {
  name: string;
  value: number | string;
}
interface MetadataField {
  name: string;
  when: string[];
  value?: unknown;
}
interface MetadataFile {
  grant_type_order: string[];
  conditions: { name: string }[];
  fields: MetadataField[];
}

const errorsSpec = readSpec<ErrorsFile>("errors.yaml");
const endpointsSpec = readSpec<{ endpoints: EndpointSpec[] }>(
  "endpoints.yaml",
).endpoints;
const defaultsSpec = new Map(
  readSpec<{ defaults: DefaultSpec[] }>("defaults.yaml").defaults.map(
    (entry) => [entry.name, entry.value],
  ),
);
const metadataSpec = readSpec<MetadataFile>("metadata.yaml");
const passkeysSpec = readSpec<{
  algorithms: { default: PasskeyAlgorithm[]; opt_in: PasskeyAlgorithm[] };
  defaults: DefaultSpec[];
  rules: { id: string; vectors?: string[] }[];
}>("passkeys.yaml");
type ExpiryCase =
  | {
      kind: "jwt";
      exp?: unknown;
      required?: boolean;
      now_ms: number;
      skew_seconds?: number;
      expired: boolean;
    }
  | {
      kind: "stored";
      expires_at_ms: number;
      now_ms: number;
      skew_seconds?: number;
      expired: boolean;
    };
const expirySpec = readSpec<{ cases: ExpiryCase[] }>("expiry.yaml");

interface ScopeCase {
  granted?: string;
  required: string;
  predicate: "containment" | "always";
  satisfied: boolean;
}
const scopeSpec = readSpec<{ cases: ScopeCase[] }>("scope.yaml");

interface ExchangeAction {
  consume: boolean;
  replay_check: boolean | "lost_consume";
  error: string | null;
  description?: string;
}
type ExchangeOutcome =
  | "exchanged"
  | "claimed"
  | "refused"
  | "refused_server_error"
  | "failed_client_error"
  | "failed_server_error"
  | "failed_other";
const exchangeSpec = readSpec<{
  outcomes: {
    outcome: ExchangeOutcome;
    description: string;
    grants: { authorization_code: ExchangeAction; device_code: ExchangeAction };
  }[];
}>("exchange.yaml");
const passkeyDefaults = new Map(
  passkeysSpec.defaults.map((entry) => [entry.name, entry.value]),
);

function specDefault(name: string): number | string {
  const value = defaultsSpec.get(name);
  if (value === undefined) throw new Error(`spec has no default ${name}`);
  return value;
}

const byText = (a: string, b: string): number => a.localeCompare(b);

const ISSUER = "https://auth.example.com";
const DEVICE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

describe("spec files", () => {
  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    strictRequired: false,
  });
  const specFiles = readdirSync(specUrl).filter((name) =>
    name.endsWith(".yaml"),
  );

  it("has a schema for every spec file and a spec file for every schema", () => {
    const schemas = readdirSync(new URL("schema/", specUrl));
    expect(schemas.toSorted(byText)).toEqual(
      specFiles
        .map((name) => name.replace(/\.yaml$/, ".schema.json"))
        .toSorted(byText),
    );
  });

  for (const name of specFiles) {
    it(`${name} matches its JSON Schema`, () => {
      const schema = JSON.parse(
        readFileSync(
          new URL(`schema/${name.replace(/\.yaml$/, ".schema.json")}`, specUrl),
          "utf8",
        ),
      ) as object;
      const validate = ajv.compile(schema);
      const valid = validate(readSpec(name));
      expect(validate.errors ?? []).toEqual([]);
      expect(valid).toBe(true);
    });
  }

  it("has only the files and sections these tests check", () => {
    const checked: Record<string, string[]> = {
      "bff.yaml": ["defaults", "rules"],
      "check.yaml": ["rules"],
      "defaults.yaml": ["defaults"],
      "endpoints.yaml": ["endpoints"],
      "errors.yaml": ["errors", "responses"],
      "exchange.yaml": ["outcomes"],
      "identity.yaml": ["defaults", "errors", "rules"],
      "expiry.yaml": ["cases", "rules", "scope"],
      "scope.yaml": ["cases", "rules"],
      "metadata.yaml": ["conditions", "fields", "grant_type_order"],
      "passkeys.yaml": ["algorithms", "defaults", "rules"],
      "presence.yaml": ["fields"],
      "text.yaml": ["rules"],
    };
    expect(
      Object.fromEntries(
        specFiles.map((name) => [
          name,
          Object.keys(readSpec<object>(name)).toSorted(byText),
        ]),
      ),
    ).toEqual(checked);
  });

  it("replays every text rule in a text.json section and names every section", () => {
    const rules = readSpec<{ rules: { id: string; vector?: string }[] }>(
      "text.yaml",
    ).rules;
    for (const { vector } of rules) {
      if (vector?.endsWith(".json")) {
        expect(
          existsSync(new URL(`../conformance/vectors/${vector}`, specUrl)),
        ).toBe(true);
      }
    }
    const sections = Object.keys(
      JSON.parse(
        readFileSync(
          new URL("../conformance/vectors/text.json", specUrl),
          "utf8",
        ),
      ) as object,
    ).filter((key) => key !== "description");
    expect(new Set(rules.map((rule) => rule.id)).size).toBe(rules.length);
    expect(
      [
        ...new Set(
          rules.flatMap(({ vector }) =>
            vector === undefined || vector.endsWith(".json") ? [] : [vector],
          ),
        ),
      ].toSorted(byText),
    ).toEqual(sections.toSorted(byText));
  });

  it("lists each error code, endpoint, default and metadata field once", () => {
    const names = [
      errorsSpec.errors.map((entry) => entry.code),
      endpointsSpec.map((entry) => entry.key),
      metadataSpec.fields.map((entry) => entry.name),
      metadataSpec.conditions.map((entry) => entry.name),
      passkeysSpec.defaults.map((entry) => entry.name),
      passkeysSpec.rules.map((entry) => entry.id),
    ];
    for (const list of names) expect(new Set(list).size).toBe(list.length);
    expect(
      readSpec<{ defaults: DefaultSpec[] }>("defaults.yaml").defaults.length,
    ).toBe(defaultsSpec.size);
  });

  it("names only declared conditions and endpoints", () => {
    const conditions = new Set(metadataSpec.conditions.map((c) => c.name));
    for (const field of metadataSpec.fields) {
      for (const condition of field.when) {
        expect(conditions, field.name).toContain(condition);
      }
    }
    const keys = new Set(endpointsSpec.map((entry) => entry.key));
    for (const response of Object.values(errorsSpec.responses)) {
      for (const endpoint of response.endpoints) {
        expect(keys).toContain(endpoint);
      }
    }
    const fields = new Set(metadataSpec.fields.map((field) => field.name));
    for (const endpoint of endpointsSpec) {
      if (endpoint.metadata_field) {
        expect(fields).toContain(endpoint.metadata_field);
      }
    }
  });
});

describe("TypeScript matches spec/identity.yaml", () => {
  const spec = readSpec<{
    errors: { code: string; status: number; retry_after: string }[];
  }>("identity.yaml");
  const codes: Record<IdentityErrorCode, true> = {
    invalid_credentials: true,
    invalid_token: true,
    rate_limited: true,
    weak_password: true,
    identifier_taken: true,
    email_not_verified: true,
    mfa_not_enrolled: true,
    mfa_already_enrolled: true,
    passkey_limit_reached: true,
    passkey_not_registered: true,
    captcha_failed: true,
    forbidden_origin: true,
  };

  it("has exactly the identity error codes", () => {
    expect(Object.keys(codes).toSorted(byText)).toEqual(
      spec.errors.map((entry) => entry.code).toSorted(byText),
    );
  });

  for (const entry of spec.errors) {
    it(`${entry.code} answers status ${entry.status}`, () => {
      expect(identityErrorStatus(entry.code as IdentityErrorCode)).toBe(
        entry.status,
      );
    });
  }
});

describe("TypeScript matches spec/errors.yaml", () => {
  const errorTypes = Object.values(errors).flatMap((value) => {
    if (typeof value !== "function" || !(value.prototype instanceof Error)) {
      return [];
    }
    if (value === errors.OAuth2Error) return [];
    const instance = new (value as errors.OAuth2ErrorClass)();
    return [instance];
  });

  it("has one error type for each code marked error_type", () => {
    expect(
      errorTypes
        .map((error) => String(error.extensions.error))
        .toSorted(byText),
    ).toEqual(
      errorsSpec.errors
        .filter((entry) => entry.error_type)
        .map((entry) => entry.code)
        .toSorted(byText),
    );
  });

  for (const entry of errorsSpec.errors) {
    it(`${entry.code} has the status, title and default description`, () => {
      const error = entry.error_type
        ? errorTypes.find(
            (candidate) => candidate.extensions.error === entry.code,
          )
        : new errors.OAuth2Error(undefined, {
            status: entry.status,
            extensions: { error: entry.code },
          });
      expect(error?.status).toBe(entry.status);
      expect(error?.detail).toBe(entry.default_description);
      if (entry.error_type) expect(error?.name).toBe(entry.title);
    });
  }

  it("names exactly the bearer_challenge codes in a Bearer challenge", () => {
    const server = new ResourceServer<{ client: TestClient; user: TestUser }>({
      resolve: () => ({ services: {} }) as never,
    });
    for (const entry of errorsSpec.errors) {
      const error = new errors.OAuth2Error("failed", {
        status: entry.status,
        extensions: { error: entry.code },
      });
      const challenge = server.buildWwwAuthenticate(error);
      expect(challenge.includes(`error="${entry.code}"`), entry.code).toBe(
        entry.bearer_challenge,
      );
    }
  });

  it("names exactly the dpop_challenge codes in a DPoP challenge", () => {
    const server = new ResourceServer<{ client: TestClient; user: TestUser }>({
      resolve: () => ({ services: {} }) as never,
      dpop: { replayStore: new MemoryDpopReplayStore() },
    });
    for (const entry of errorsSpec.errors) {
      const error = new errors.OAuth2Error("failed", {
        status: entry.status,
        extensions: { error: entry.code },
      });
      const dpop = server.buildWwwAuthenticate(error).split(", DPoP ")[1];
      expect(dpop?.includes(`error="${entry.code}"`), entry.code).toBe(
        entry.dpop_challenge,
      );
    }
  });

  it("sends the bearer_protected headers from a resource server", () => {
    const server = new ResourceServer<{ client: TestClient; user: TestUser }>({
      resolve: () => ({ services: {} }) as never,
    });
    const realm = String(specDefault("realm"));
    for (const header of errorsSpec.responses.bearer_protected!.headers) {
      for (const status of header.when?.status ?? []) {
        const response = server.handleAuthError(
          new errors.OAuth2Error("failed", {
            status: status,
            extensions: { error: "insufficient_permissions" },
          }),
        );
        expect(response.headers.get(header.name)).toBe(
          header.value.replace("{realm}", realm),
        );
      }
    }
  });

  for (const endpoint of errorsSpec.responses.client_authenticated!.endpoints) {
    it(`sends the client_authenticated headers from ${endpoint}`, async () => {
      const { server } = await createServer({ deviceGrant: true });
      const realm = String(specDefault("realm"));
      const url = `http://localhost${ENDPOINT_PATHS[endpoint as EndpointKey]}`;
      const headers = errorsSpec.responses.client_authenticated!.headers;
      for (const withAuthorization of [true, false]) {
        const request = tokenRequest(
          withAuthorization
            ? { grant_type: "client_credentials", token: "x" }
            : {
                grant_type: "client_credentials",
                token: "x",
                client_id: "client-1",
                client_secret: "wrong",
              },
          withAuthorization ? basicAuthHeader("client-1", "wrong") : {},
        );
        const response = await handle(
          server,
          endpoint,
          new Request(url, request),
        );
        expect(response.status).toBe(401);
        for (const header of headers) {
          const applies =
            (header.when?.status?.includes(response.status) ?? true) &&
            (header.when?.request_header === undefined ||
              request.headers.has(header.when.request_header));
          expect(response.headers.get(header.name), header.name).toBe(
            applies ? header.value.replace("{realm}", realm) : null,
          );
        }
      }
    });
  }
});

describe("TypeScript filters error headers as spec/errors.yaml lists", () => {
  const foreign = ["Set-Cookie", "Location", "X-Application"];
  const allowedFor = (entry: ErrorSpec) => [
    ...Object.values(errorsSpec.responses).flatMap((response) =>
      response.headers.map((header) => header.name),
    ),
    ...(entry.headers ?? []),
  ];

  it("allows the headers the spec names, and no others", () => {
    expect(new Set(RESPONSE_ERROR_HEADERS)).toEqual(
      new Set(
        Object.values(errorsSpec.responses).flatMap((response) =>
          response.headers.map((header) => header.name.toLowerCase()),
        ),
      ),
    );
    expect(CODE_ERROR_HEADERS).toEqual(
      Object.fromEntries(
        errorsSpec.errors
          .filter((entry) => entry.headers)
          .map((entry) => [
            entry.code,
            entry.headers!.map((name) => name.toLowerCase()),
          ]),
      ),
    );
  });

  for (const entry of errorsSpec.errors) {
    it(`keeps only the allowed headers on ${entry.code}`, () => {
      const allowed = allowedFor(entry);
      const error = new errors.OAuth2Error("failed", {
        status: entry.status,
        extensions: { error: entry.code },
        headers: Object.fromEntries(
          [...allowed, ...foreign].map((name) => [name, "value"]),
        ),
      });
      const server = new ResourceServer<{ client: TestClient; user: TestUser }>(
        { resolve: () => ({ services: {} }) as never },
      );
      const response = server.createErrorResponse(error);
      for (const name of allowed) {
        expect(response.headers.get(name), name).not.toBe(null);
      }
      for (const name of foreign) {
        expect(response.headers.get(name), name).toBe(null);
      }
    });
  }

  it("drops a foreign header an application error carries at the token endpoint", async () => {
    const { server } = await createServer({
      acceptedScope: () =>
        Promise.reject(
          new errors.TemporarilyUnavailableError("busy", {
            headers: {
              "Retry-After": "5",
              "Set-Cookie": "planted=1",
              "X-Application": "1",
            },
          }),
        ),
    });
    const response = await server.handleTokenRequest(
      new Request(
        "http://localhost/token",
        tokenRequest(
          { grant_type: "client_credentials" },
          basicAuthHeader("client-1", "secret-1"),
        ),
      ),
    );
    expect(response.status).toBe(503);
    expect(response.headers.get("retry-after")).toBe("5");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("set-cookie")).toBe(null);
    expect(response.headers.get("x-application")).toBe(null);
  });
});

describe("TypeScript matches spec/endpoints.yaml", () => {
  it("serves every endpoint at the spec path and methods", () => {
    expect(
      Object.fromEntries(endpointsSpec.map((e) => [e.key, e.path])),
    ).toEqual(ENDPOINT_PATHS);
    expect(
      Object.fromEntries(endpointsSpec.map((e) => [e.key, e.methods])),
    ).toEqual(ENDPOINT_METHODS);
  });

  it("advertises each endpoint under its metadata_field", async () => {
    const { server, context } = await createServer({
      deviceGrant: true,
      signingKeys: true,
      endSession: true,
    });
    const metadata = server.getMetadata(context) as unknown as Record<
      string,
      unknown
    >;
    for (const endpoint of endpointsSpec) {
      if (!endpoint.metadata_field) continue;
      expect(metadata[endpoint.metadata_field], endpoint.key).toBe(
        `${ISSUER}${endpoint.path}`,
      );
    }
  });
});

describe("TypeScript matches spec/defaults.yaml", () => {
  it("checks every default the spec declares", () => {
    const checked = [
      "authorization_code_lifetime",
      "access_token_lifetime",
      "refresh_token_lifetime",
      "device_code_lifetime",
      "device_code_interval",
      "pbkdf2_iterations",
      "pbkdf2_legacy_iterations",
      "max_request_body_bytes",
      "max_token_body_bytes",
      "max_response_bytes",
      "max_key_set_bytes",
      "max_id_token_bytes",
      "max_access_token_bytes",
      "resource_server_clock_skew",
      "jwks_token_reader_clock_skew",
      "request_timeout",
      "jwks_fetch_timeout",
      "id_token_clock_tolerance",
      "realm",
      "discovery_cache_control",
      "jwks_cache_control",
    ];
    expect(checked.toSorted(byText)).toEqual(
      [...defaultsSpec.keys()].toSorted(byText),
    );
  });

  it("uses the token and code lifetimes", async () => {
    const userService = new MemoryUserService();
    const clientService = new MemoryClientService({ userService });
    const now = Date.parse("2026-01-01T00:00:00Z");
    const tokenPolicy = defaultTokenPolicy({ clock: { now: () => now } });
    const client = { id: "client" };
    const lifetimeOf = (expiresAt: Date | undefined): number | undefined =>
      expiresAt && (expiresAt.getTime() - now) / 1000;
    const codeService = new MemoryAuthorizationCodeService({
      clientService,
      userService,
    });
    const deviceService = new MemoryDeviceAuthorizationService({
      clientService,
      userService,
    });
    expect({
      authorization_code_lifetime: codeService.lifetimeSeconds,
      access_token_lifetime: lifetimeOf(
        await tokenPolicy.accessTokenExpiresAt(client, undefined),
      ),
      refresh_token_lifetime: lifetimeOf(
        await tokenPolicy.refreshTokenExpiresAt(client, {}),
      ),
      device_code_lifetime: deviceService.lifetimeSeconds,
      device_code_interval: deviceService.intervalSeconds,
    }).toEqual({
      authorization_code_lifetime: specDefault("authorization_code_lifetime"),
      access_token_lifetime: specDefault("access_token_lifetime"),
      refresh_token_lifetime: specDefault("refresh_token_lifetime"),
      device_code_lifetime: specDefault("device_code_lifetime"),
      device_code_interval: specDefault("device_code_interval"),
    });
  });

  it("uses the request and JWKS fetch timeouts", () => {
    expect({
      request_timeout: REQUEST_TIMEOUT_MS / 1000,
      jwks_fetch_timeout: JWKS_FETCH_TIMEOUT_MS / 1000,
    }).toEqual({
      request_timeout: specDefault("request_timeout"),
      jwks_fetch_timeout: specDefault("jwks_fetch_timeout"),
    });
  });

  it("uses the password, size and skew defaults", () => {
    const resourceServer = new ResourceServer<{
      client: TestClient;
      user: TestUser;
    }>({
      resolve: () => ({ services: {} }) as never,
    });
    expect({
      pbkdf2_iterations: DEFAULT_PBKDF2_ITERATIONS,
      pbkdf2_legacy_iterations: LEGACY_PBKDF2_ITERATIONS,
      max_request_body_bytes: DEFAULT_MAX_BODY_BYTES,
      max_token_body_bytes: DEFAULT_MAX_TOKEN_BODY_BYTES,
      max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
      max_key_set_bytes: DEFAULT_MAX_KEY_SET_BYTES,
      max_id_token_bytes: DEFAULT_MAX_ID_TOKEN_BYTES,
      max_access_token_bytes: DEFAULT_MAX_ACCESS_TOKEN_BYTES,
      resource_server_clock_skew: resourceServer.clockSkewSeconds,
      id_token_clock_tolerance: ID_TOKEN_EXPIRY_LEEWAY_SECONDS,
      realm: resourceServer.realm,
    }).toEqual(
      Object.fromEntries(
        [
          "pbkdf2_iterations",
          "pbkdf2_legacy_iterations",
          "max_request_body_bytes",
          "max_token_body_bytes",
          "max_response_bytes",
          "max_key_set_bytes",
          "max_id_token_bytes",
          "max_access_token_bytes",
          "resource_server_clock_skew",
          "id_token_clock_tolerance",
          "realm",
        ].map((name) => [name, specDefault(name)]),
      ),
    );
  });

  it("uses one id_token clock tolerance in connectors and clients", () => {
    expect(ID_TOKEN_CLOCK_TOLERANCE_SECONDS).toStrictEqual(
      ID_TOKEN_EXPIRY_LEEWAY_SECONDS,
    );
  });

  it("accepts a JWT up to jwks_token_reader_clock_skew past its expiry", async () => {
    const skew = Number(specDefault("jwks_token_reader_clock_skew"));
    const key = await generateSigningKey();
    const jwks = await new StaticSigningKeyProvider([key]).getPublicJwks();
    const reader = new JwksTokenReader<{ client: TestClient; user: TestUser }>({
      issuer: ISSUER,
      audience: "api",
      jwksUri: `${ISSUER}/jwks`,
      getClient: () => ({ id: "client-1" }),
      fetch: () => Promise.resolve(Response.json(jwks)),
    });
    const now = Math.floor(Date.now() / 1000);
    const tokenExpiredBy = (seconds: number): Promise<string> =>
      signJwt(
        key,
        {
          iss: ISSUER,
          aud: "api",
          sub: "user-1",
          client_id: "client-1",
          iat: now - 600,
          exp: now - seconds,
          jti: crypto.randomUUID(),
        },
        { typ: "at+jwt" },
      );
    const inside = await reader.getToken(await tokenExpiredBy(skew - 2));
    const outside = await reader.getToken(await tokenExpiredBy(skew + 2));
    expect(inside).toBeDefined();
    expect(outside).toBeUndefined();
  });

  it("sends the discovery and JWKS Cache-Control", async () => {
    const { server } = await createServer({ signingKeys: true });
    const metadata = await server.handleMetadataRequest(
      new Request(`${ISSUER}${ENDPOINT_PATHS.metadata}`),
    );
    const oidc = await server.handleOidcMetadataRequest(
      new Request(`${ISSUER}${ENDPOINT_PATHS.oidcMetadata}`),
    );
    const jwks = await server.handleJwksRequest(
      new Request(`${ISSUER}${ENDPOINT_PATHS.jwks}`),
    );
    expect(metadata.headers.get("cache-control")).toBe(
      specDefault("discovery_cache_control"),
    );
    expect(oidc.headers.get("cache-control")).toBe(
      specDefault("discovery_cache_control"),
    );
    expect(jwks.headers.get("cache-control")).toBe(
      specDefault("jwks_cache_control"),
    );
  });
});

describe("TypeScript matches spec/metadata.yaml", () => {
  const configurations: ServerConfiguration[] = [
    {},
    { authorizationCodeGrant: true },
    { authorizationCodeGrant: true, challengeMethods: false },
    { deviceGrant: true, scopesSupported: true, claimsSupported: true },
    { dpop: true },
    { signingKeys: true },
    { signingKeys: true, endSession: true, acrValues: true },
    {
      authorizationCodeGrant: true,
      signingKeys: true,
      endSession: true,
      acrValues: true,
      dpop: true,
      deviceGrant: true,
      scopesSupported: true,
      claimsSupported: true,
    },
  ];

  for (const configuration of configurations) {
    const holding = conditionsOf(configuration);
    it(`advertises the fields whose conditions hold: ${[...holding].join(", ") || "none"}`, async () => {
      const { server, context } = await createServer(configuration);
      const metadata = server.getMetadata(context) as unknown as Record<
        string,
        unknown
      >;
      const expected = metadataSpec.fields.filter((field) =>
        field.when.every((condition) => holding.has(condition)),
      );
      expect(Object.keys(metadata).toSorted(byText)).toEqual(
        expected.map((field) => field.name).toSorted(byText),
      );
      for (const field of expected) {
        if ("value" in field) {
          expect(metadata[field.name], field.name).toEqual(field.value);
        }
      }
    });
  }

  it("orders the built-in grant types as grant_type_order lists them", async () => {
    expect(BUILT_IN_GRANT_TYPES).toStrictEqual(metadataSpec.grant_type_order);
    const { server, context } = await createServer({
      authorizationCodeGrant: true,
      deviceGrant: true,
    });
    expect(server.getMetadata(context).grant_types_supported).toStrictEqual(
      metadataSpec.grant_type_order.filter((grantType) =>
        [
          "authorization_code",
          "client_credentials",
          "urn:ietf:params:oauth:grant-type:device_code",
        ].includes(grantType),
      ),
    );
  });

  it("covers every declared condition", () => {
    const covered = new Set(
      configurations.flatMap((c) => [...conditionsOf(c)]),
    );
    expect([...covered].toSorted(byText)).toEqual(
      metadataSpec.conditions
        .map((condition) => condition.name)
        .toSorted(byText),
    );
  });

  it("answers 404 not_found for the OpenID configuration without signing keys", async () => {
    const { server } = await createServer({});
    const response = await server.handleOidcMetadataRequest(
      new Request(`${ISSUER}${ENDPOINT_PATHS.oidcMetadata}`),
    );
    expect(response.status).toBe(404);
    expect(await response.json()).toMatchObject({ error: "not_found" });
  });
});

interface ServerConfiguration {
  authorizationCodeGrant?: boolean;
  challengeMethods?: boolean;
  deviceGrant?: boolean;
  scopesSupported?: boolean;
  claimsSupported?: boolean;
  dpop?: boolean;
  signingKeys?: boolean;
  endSession?: boolean;
  acrValues?: boolean;
  acceptedScope?: () => Promise<never>;
}

function conditionsOf(configuration: ServerConfiguration): Set<string> {
  const holding = new Set<string>();
  if (configuration.authorizationCodeGrant) {
    holding.add("authorization_code_grant");
    if (configuration.challengeMethods !== false) {
      holding.add("challenge_methods");
    }
  }
  if (configuration.deviceGrant) holding.add("device_authorization");
  if (configuration.scopesSupported) holding.add("scopes_supported");
  if (configuration.claimsSupported) holding.add("claims_supported");
  if (configuration.dpop) holding.add("dpop");
  if (configuration.signingKeys) holding.add("signing_keys");
  if (configuration.endSession) holding.add("end_session");
  if (configuration.acrValues) holding.add("acr_values");
  return holding;
}

const signingKey = await generateSigningKey();

async function createServer(configuration: ServerConfiguration) {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  await clientService.add(
    {
      id: "client-1",
      grants: ["client_credentials", DEVICE_GRANT_TYPE],
      redirectUris: ["https://example.com/callback"],
    },
    "secret-1",
  );
  const services = {
    clientService,
    tokenService: new MemoryTokenStore<{ client: TestClient; user: TestUser }>({
      clientService,
      userService,
    }),
    tokenPolicy: configuration.acceptedScope
      ? { ...tokenPolicy, acceptedScope: configuration.acceptedScope }
      : tokenPolicy,
    tokenGenerator,
    authorizationCodeService: new MemoryAuthorizationCodeService<{
      client: TestClient;
      user: TestUser;
    }>({ clientService, userService }),
    deviceAuthorizationService: new MemoryDeviceAuthorizationService<{
      client: TestClient;
      user: TestUser;
    }>({ clientService, userService }),
  };
  const grants: AuthorizationServerGrants<
    { client: TestClient; user: TestUser },
    typeof services
  > = {
    clientCredentials: new ClientCredentialsGrant(),
  };
  if (configuration.authorizationCodeGrant) {
    grants.authorizationCode = new AuthorizationCodeGrant({
      ...(configuration.challengeMethods === false
        ? { challengeMethods: {}, requirePKCE: false }
        : {}),
    });
  }
  if (configuration.deviceGrant) {
    grants.deviceCode = new DeviceAuthorizationGrant();
  }
  const context = {
    services,
    issuer: ISSUER,
    verificationUri: `${ISSUER}/device`,
  };
  const server = new AuthorizationServer({
    resolve: () => context,
    grants,
    ...(configuration.scopesSupported
      ? { scopesSupported: ["read", "write"] }
      : {}),
    ...(configuration.claimsSupported ? { claimsSupported: ["sub"] } : {}),
    ...(configuration.dpop
      ? { dpop: { replayStore: new MemoryDpopReplayStore() } }
      : {}),
    ...(configuration.signingKeys
      ? { signingKeys: new StaticSigningKeyProvider([signingKey]) }
      : {}),
    ...(configuration.endSession
      ? { endSession: () => Promise.resolve() }
      : {}),
    ...(configuration.acrValues ? { acrValuesSupported: ["urn:mace"] } : {}),
  });
  return { server, context };
}

function handle(
  server: AuthorizationServer<{ client: TestClient; user: TestUser }>,
  endpoint: string,
  request: Request,
): Promise<Response> {
  switch (endpoint) {
    case "token":
      return server.handleTokenRequest(request);
    case "revocation":
      return server.handleRevocationRequest(request);
    case "introspection":
      return server.handleIntrospectionRequest(request);
    case "deviceAuthorization":
      return server.handleDeviceAuthorizationRequest(request);
    default:
      throw new Error(`no handler for ${endpoint}`);
  }
}

describe("TypeScript matches spec/scope.yaml", () => {
  for (const entry of scopeSpec.cases) {
    it(`answers ${JSON.stringify(entry)}`, () => {
      const server = new ResourceServer({
        resolve: () => {
          throw new Error("not called");
        },
        ...(entry.predicate === "always" ? { scopeSatisfies: () => true } : {}),
      });
      const granted =
        entry.granted === undefined ? undefined : new Scope(entry.granted);
      expect(server.scopeSatisfies(granted, new Scope(entry.required))).toBe(
        entry.satisfied,
      );
    });
  }
});

describe("spec/check.yaml is replayed by conformance/vectors/check-answer.json", () => {
  const rules = readSpec<{ rules: { id: string }[] }>("check.yaml").rules.map(
    (rule) => rule.id,
  );
  const { cases } = JSON.parse(
    readFileSync(
      new URL("../../conformance/vectors/check-answer.json", import.meta.url),
      "utf8",
    ),
  ) as { cases: { name: string; rule: string }[] };

  it("names a rule in every case and exercises every rule", () => {
    expect(
      cases
        .filter((entry) => !rules.includes(entry.rule))
        .map((entry) => entry.name),
    ).toEqual([]);
    expect(new Set(cases.map((entry) => entry.rule))).toEqual(new Set(rules));
  });
});

describe("TypeScript matches spec/expiry.yaml", () => {
  for (const entry of expirySpec.cases) {
    it(`answers ${JSON.stringify(entry)}`, () => {
      const expired =
        entry.kind === "jwt"
          ? isJwtExpired(
              entry.exp,
              entry.now_ms,
              entry.skew_seconds,
              entry.required,
            )
          : isPast(entry.expires_at_ms, entry.now_ms, entry.skew_seconds);
      expect(expired).toBe(entry.expired);
    });
  }

  it("treats an exp, skew or expiry that is not a valid time as expired", () => {
    expect(isJwtExpired(Number.NaN, 0)).toBe(true);
    expect(isJwtExpired(Number.POSITIVE_INFINITY, 0)).toBe(true);
    expect(isJwtExpired(1000, 0, Number.NaN)).toBe(true);
    expect(isJwtExpired(1000, 0, Number.POSITIVE_INFINITY)).toBe(true);
    expect(isPast(new Date(Number.NaN), 0)).toBe(true);
    expect(isPast(1000, 0, Number.NaN)).toBe(true);
  });
});

describe("TypeScript matches spec/passkeys.yaml", () => {
  const origin = "https://login.example.com";
  const relyingParty: PasskeyRelyingParty = {
    id: "login.example.com",
    name: "Example",
    origins: [origin],
  };
  const user = { id: "user-ada", name: "ada@example.com" };

  function passkeyDefault(name: string): number | string {
    const value = passkeyDefaults.get(name);
    if (value === undefined) throw new Error(`spec has no passkey ${name}`);
    return value;
  }

  function createPasskeys(
    options: Partial<PasskeyServiceOptions> = {},
  ): PasskeyService {
    return new PasskeyService({
      store: new MemoryPasskeyStore(),
      challenges: new MemoryPasskeyChallengeStore(),
      ...options,
    });
  }

  async function registerRsaKey(modulus: Uint8Array) {
    const passkeys = createPasskeys();
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty,
      user,
    });
    const response = await new TestPasskeyAuthenticator({ origin }).register(
      options,
    );
    const attestation = isoCBOR.decodeFirst<Map<string, unknown>>(
      isoBase64URL.toBuffer(response.response.attestationObject),
    );
    const authData = attestation.get("authData") as Uint8Array;
    const keyStart = 55 + ((authData[53]! << 8) | authData[54]!);
    const rsaKey = isoCBOR.encode(
      new Map<number, unknown>([
        [1, 3],
        [3, -257],
        [-1, modulus],
        [-2, new Uint8Array([1, 0, 1])],
      ]) as never,
    );
    const rewritten = new Uint8Array(keyStart + rsaKey.length);
    rewritten.set(authData.subarray(0, keyStart));
    rewritten.set(rsaKey, keyStart);
    attestation.set("authData", rewritten);
    return await passkeys.finishRegistration({
      relyingParty,
      ceremonyId,
      userId: user.id,
      response: {
        ...response,
        response: {
          ...response.response,
          attestationObject: isoBase64URL.fromBuffer(
            isoCBOR.encode(attestation as never),
          ),
        },
      },
    });
  }

  async function register(
    passkeys: PasskeyService,
    authenticator: TestPasskeyAuthenticator,
    overrides: Parameters<TestPasskeyAuthenticator["register"]>[1] = {},
  ) {
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty,
      user,
    });
    return await passkeys.finishRegistration({
      relyingParty,
      ceremonyId,
      userId: user.id,
      response: await authenticator.register(options, overrides),
    });
  }

  it("checks every default the spec declares", () => {
    const checked = [
      "challenge_ttl",
      "max_passkeys_per_user",
      "max_user_handle_bytes",
      "max_name_length",
      "resident_key",
      "registration_user_verification",
      "authentication_user_verification",
      "attestation",
    ];
    expect(checked.toSorted(byText)).toEqual(
      [...passkeyDefaults.keys()].toSorted(byText),
    );
  });

  it("offers the default algorithms and accepts the opt-in ones", () => {
    expect([...DEFAULT_PASSKEY_ALGORITHMS]).toEqual(
      passkeysSpec.algorithms.default,
    );
    expect(
      () =>
        new PasskeyService({
          store: new MemoryPasskeyStore(),
          challenges: new MemoryPasskeyChallengeStore(),
          algorithms: [
            ...passkeysSpec.algorithms.opt_in,
            ...passkeysSpec.algorithms.default,
          ],
        }),
    ).not.toThrow();
  });

  it("uses the ceremony options and limits", async () => {
    const passkeys = createPasskeys();
    const registration = await passkeys.startRegistration({
      relyingParty,
      user,
    });
    const authentication = await passkeys.startAuthentication({
      relyingParty,
    });
    expect({
      challenge_ttl: registration.options.timeout! / 1000,
      max_passkeys_per_user: passkeys.maxPasskeysPerUser,
      resident_key: registration.options.authenticatorSelection?.residentKey,
      registration_user_verification:
        registration.options.authenticatorSelection?.userVerification,
      authentication_user_verification: authentication.options.userVerification,
      attestation: registration.options.attestation,
    }).toEqual({
      challenge_ttl: passkeyDefault("challenge_ttl"),
      max_passkeys_per_user: passkeyDefault("max_passkeys_per_user"),
      resident_key: passkeyDefault("resident_key"),
      registration_user_verification: passkeyDefault(
        "registration_user_verification",
      ),
      authentication_user_verification: passkeyDefault(
        "authentication_user_verification",
      ),
      attestation: passkeyDefault("attestation"),
    });
    expect(authentication.options.timeout! / 1000).toBe(
      passkeyDefault("challenge_ttl"),
    );
  });

  it("caps the user handle and the passkey name", async () => {
    const passkeys = createPasskeys();
    const handleBytes = passkeyDefault("max_user_handle_bytes") as number;
    await expect(
      passkeys.startRegistration({
        relyingParty,
        user: { id: "u".repeat(handleBytes), name: "max" },
      }),
    ).resolves.toBeDefined();
    await expect(
      passkeys.startRegistration({
        relyingParty,
        user: { id: "u".repeat(handleBytes + 1), name: "over" },
      }),
    ).rejects.toThrow(TypeError);

    const nameLength = passkeyDefault("max_name_length") as number;
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty,
      user,
    });
    const result = await passkeys.finishRegistration({
      relyingParty,
      ceremonyId,
      userId: user.id,
      response: await new TestPasskeyAuthenticator({ origin }).register(
        options,
      ),
      name: "🔑".repeat(nameLength + 1),
    });
    assert(result.registered);
    expect([...result.passkey.name]).toHaveLength(nameLength);
  });

  const ruleProbes: Record<string, () => Promise<void>> = {
    "backup-eligibility-unchanged": async () => {
      const passkeys = createPasskeys();
      const authenticator = new TestPasskeyAuthenticator({ origin });
      expect((await register(passkeys, authenticator)).registered).toBe(true);
      const { ceremonyId, options } = await passkeys.startAuthentication({
        relyingParty,
      });
      expect(
        await passkeys.finishAuthentication({
          relyingParty,
          ceremonyId,
          response: await authenticator.authenticate(options, {
            synced: false,
          }),
        }),
      ).toEqual({ valid: false, reason: "invalid" });
    },
    "unrequested-attestation-ignored": async () => {
      const passkeys = createPasskeys();
      const volunteered = await register(
        passkeys,
        new TestPasskeyAuthenticator({ origin }),
        {
          attestation: {
            format: "packed",
            statement: new Map<string, unknown>([
              ["alg", -7],
              ["sig", new Uint8Array(8)],
            ]),
          },
        },
      );
      expect(volunteered.registered).toBe(true);
      const malformed = await register(
        passkeys,
        new TestPasskeyAuthenticator({ origin }),
        {
          attestation: {
            format: "packed",
            statement: "not a map" as unknown as Map<string, unknown>,
          },
        },
      );
      expect(malformed).toEqual({ registered: false, reason: "invalid" });
    },
    "relying-party-origins": async () => {
      const passkeys = createPasskeys();
      for (const refused of [
        "http://login.example.com",
        "https://example.com",
        "https://login.example.com.evil.test",
        "https://login.example.com/",
        "https://login.example.com:443",
      ]) {
        await expect(
          passkeys.startAuthentication({
            relyingParty: {
              id: "login.example.com",
              name: "Example",
              origins: [refused],
            },
          }),
        ).rejects.toThrow(TypeError);
      }
      for (const [id, accepted] of [
        ["example.com", "https://login.example.com"],
        ["localhost", "http://localhost:3000"],
        ["app.localhost", "http://app.localhost:3000"],
      ] as const) {
        await expect(
          passkeys.startAuthentication({
            relyingParty: { id, name: "Example", origins: [accepted] },
          }),
        ).resolves.toMatchObject({ ceremonyId: expect.any(String) });
      }
      for (const refused of [
        "http://login.shop.example",
        "https://login.shop.example/",
        "https://login.shop.example:443",
        "login.shop.example",
      ]) {
        await expect(
          passkeys.startAuthentication({
            relyingParty: {
              id: "login.example.com",
              name: "Example",
              origins: ["https://login.example.com"],
              relatedOrigins: [refused],
            },
          }),
        ).rejects.toThrow(TypeError);
      }
      await expect(
        passkeys.startAuthentication({
          relyingParty: {
            id: "login.example.com",
            name: "Example",
            origins: ["https://login.example.com"],
            relatedOrigins: [
              "https://login.shop.example",
              "http://shop.localhost:3000",
            ],
          },
        }),
      ).resolves.toMatchObject({ ceremonyId: expect.any(String) });
    },
    "rsa-key-size": async () => {
      const modulus = (bytes: number, leadingZeros = 0) => {
        const out = new Uint8Array(leadingZeros + bytes).fill(0xc5);
        out.fill(0, 0, leadingZeros);
        return out;
      };
      expect((await registerRsaKey(modulus(256))).registered).toBe(true);
      expect((await registerRsaKey(modulus(1024))).registered).toBe(true);
      expect((await registerRsaKey(modulus(256, 1))).registered).toBe(true);
      for (const tooSmallOrLarge of [
        modulus(128),
        modulus(255, 1),
        modulus(1025),
      ]) {
        expect(await registerRsaKey(tooSmallOrLarge)).toEqual({
          registered: false,
          reason: "invalid",
        });
      }

      const authenticator = new TestPasskeyAuthenticator({ origin });
      const registered = await register(createPasskeys(), authenticator);
      assert(registered.registered);
      const store = new MemoryPasskeyStore();
      await store.addPasskey(
        {
          ...registered.passkey,
          publicKey: isoCBOR.encode(
            new Map<number, unknown>([
              [1, 3],
              [3, -257],
              [-1, modulus(128)],
              [-2, new Uint8Array([1, 0, 1])],
            ]) as never,
          ),
        },
        25,
      );
      const stored = createPasskeys({ store });
      const { ceremonyId, options } = await stored.startAuthentication({
        relyingParty,
      });
      expect(
        await stored.finishAuthentication({
          relyingParty,
          ceremonyId,
          response: await authenticator.authenticate(options),
        }),
      ).toEqual({ valid: false, reason: "invalid" });
    },
    "cross-origin-refused": async () => {
      const portal = "https://portal.example.net";
      type Corner = { topOrigin?: string; crossOrigin?: boolean };
      const refusedCorners: Corner[] = [
        { crossOrigin: true },
        { topOrigin: portal, crossOrigin: false },
        { topOrigin: "https://evil.example" },
      ];
      const plain = createPasskeys();
      const plainRegistration = await plain.startRegistration({
        relyingParty,
        user,
      });
      expect(
        await plain.finishRegistration({
          relyingParty,
          ceremonyId: plainRegistration.ceremonyId,
          userId: user.id,
          response: await new TestPasskeyAuthenticator({ origin }).register(
            plainRegistration.options,
            { topOrigin: portal },
          ),
        }),
      ).toEqual({ registered: false, reason: "invalid" });

      const party = { ...relyingParty, topOrigins: [portal] };
      const passkeys = createPasskeys();
      const authenticator = new TestPasskeyAuthenticator({ origin });
      const registerWith = async (corner: Corner) => {
        const { ceremonyId, options } = await passkeys.startRegistration({
          relyingParty: party,
          user,
        });
        return await passkeys.finishRegistration({
          relyingParty: party,
          ceremonyId,
          userId: user.id,
          response: await authenticator.register(options, corner),
        });
      };
      expect((await registerWith({ topOrigin: portal })).registered).toBe(true);
      for (const corner of refusedCorners) {
        expect(await registerWith(corner)).toEqual({
          registered: false,
          reason: "invalid",
        });
      }
      const signInWith = async (corner: Corner) => {
        const { ceremonyId, options } = await passkeys.startAuthentication({
          relyingParty: party,
        });
        return await passkeys.finishAuthentication({
          relyingParty: party,
          ceremonyId,
          response: await authenticator.authenticate(options, corner),
        });
      };
      expect((await signInWith({ topOrigin: portal })).valid).toBe(true);
      expect((await signInWith({})).valid).toBe(true);
      for (const corner of refusedCorners) {
        expect(await signInWith(corner)).toEqual({
          valid: false,
          reason: "invalid",
        });
      }
    },
    "user-verification-required": async () => {
      const passkeys = createPasskeys({ userVerification: "required" });
      const registration = await passkeys.startRegistration({
        relyingParty,
        user,
      });
      expect(
        registration.options.authenticatorSelection?.userVerification,
      ).toBe("required");
      expect(
        await passkeys.finishRegistration({
          relyingParty,
          ceremonyId: registration.ceremonyId,
          userId: user.id,
          response: await new TestPasskeyAuthenticator({
            origin,
            userVerified: false,
          }).register(registration.options),
        }),
      ).toEqual({ registered: false, reason: "invalid" });
      const authenticator = new TestPasskeyAuthenticator({ origin });
      expect((await register(passkeys, authenticator)).registered).toBe(true);
      const { ceremonyId, options } = await passkeys.startAuthentication({
        relyingParty,
      });
      expect(options.userVerification).toBe("required");
      expect(
        await passkeys.finishAuthentication({
          relyingParty,
          ceremonyId,
          response: await authenticator.authenticate(options, {
            userVerified: false,
          }),
        }),
      ).toEqual({ valid: false, reason: "invalid" });
    },
  };

  const ceremonyVectors = passkeyCeremonyVectors();
  for (const rule of passkeysSpec.rules) {
    if (rule.vectors === undefined || rule.id in ruleProbes) continue;
    const named = rule.vectors;
    ruleProbes[rule.id] = async () => {
      for (const name of named) {
        const c = ceremonyVectors.find((v) => v.name === name);
        assert(c, `no ceremony vector ${name}`);
        assert.deepInclude(await replayPasskeyCeremony(c), c.expected, name);
      }
    };
  }

  it("has a probe for every rule", () => {
    expect(Object.keys(ruleProbes).toSorted(byText)).toEqual(
      passkeysSpec.rules.map((rule) => rule.id).toSorted(byText),
    );
  });

  for (const [id, probe] of Object.entries(ruleProbes)) {
    it(`follows the ${id} rule`, probe);
  }
});

describe("TypeScript matches spec/exchange.yaml", () => {
  const STORE_ERRORS: Record<ExchangeOutcome, () => unknown> = {
    exchanged: () => undefined,
    claimed: () => undefined,
    refused: () => new errors.InvalidTargetError("refused by the store"),
    refused_server_error: () => new errors.ServerError("store failed"),
    failed_client_error: () =>
      new errors.InvalidTargetError("refused by the store"),
    failed_server_error: () =>
      new errors.TemporarilyUnavailableError("store unavailable"),
    failed_other: () =>
      new Error("operational-error-sentinel: store connection lost"),
  };

  function stubExchange<T>(
    outcome: ExchangeOutcome,
    real: () => Promise<CodeExchange<T>>,
  ): Promise<CodeExchange<T>> {
    switch (outcome) {
      case "exchanged":
        return real();
      case "claimed":
        return Promise.resolve({ kind: "claimed" });
      case "refused":
      case "refused_server_error":
        return Promise.resolve({
          kind: "refused",
          error: STORE_ERRORS[outcome]() as errors.OAuth2Error,
        });
      case "failed_client_error":
      case "failed_server_error":
      case "failed_other":
        return Promise.reject(STORE_ERRORS[outcome]());
    }
  }

  async function exchangeServer() {
    const userService = new MemoryUserService();
    const clientService = new MemoryClientService({ userService });
    const authorizationCodeService = new MemoryAuthorizationCodeService({
      clientService,
      userService,
    });
    const deviceAuthorizationService = new MemoryDeviceAuthorizationService({
      clientService,
      userService,
    });
    const tokenService = new MemoryTokenStore({
      clientService,
      userService,
      authorizationCodeService,
      deviceAuthorizationService,
    });
    const user: TestUser = { id: "user-1", username: "user" };
    const client: TestClient = {
      id: "client-1",
      grants: ["authorization_code", DEVICE_GRANT_TYPE],
    };
    await userService.add(user, "pw");
    await clientService.add(client, "secret", user.id);
    await authorizationCodeService.save({
      code: new Secret("spec-code"),
      challenge: testChallenge,
      expiresAt: new Date(Date.now() + 60_000),
      client,
      user,
    });
    await deviceAuthorizationService.save({
      deviceCode: new Secret("spec-device-code"),
      userCode: new Secret("SPEC-CODE"),
      expiresAt: new Date(Date.now() + 60_000),
      intervalSeconds: 0,
      client,
      user,
      authorized: true,
    });
    const server = new AuthorizationServer<{
      client: TestClient;
      user: TestUser;
    }>({
      resolve: () => ({
        services: {
          clientService,
          tokenService,
          tokenPolicy,
          tokenGenerator,
          authorizationCodeService,
          deviceAuthorizationService,
        },
        issuer: ISSUER,
      }),
      grants: {
        authorizationCode: new AuthorizationCodeGrant(),
        deviceCode: new DeviceAuthorizationGrant(),
      },
    });
    return {
      server,
      tokenService,
      authorizationCodeService,
      deviceAuthorizationService,
    };
  }

  async function expectAction(
    response: Response,
    outcome: ExchangeOutcome,
    action: ExchangeAction,
    observed: {
      consumed: boolean;
      replayChecked: boolean;
      lostConsume: boolean;
    },
  ): Promise<void> {
    const body = await response.json();
    if (action.error === null) {
      expect(response.status, JSON.stringify(body)).toBe(200);
    } else {
      const storeError = STORE_ERRORS[outcome]();
      expect(body.error).toBe(
        action.error === "store" && errors.isOAuth2Error(storeError)
          ? storeError.extensions.error
          : action.error,
      );
      if (action.description) {
        expect(body.error_description).toBe(action.description);
      }
    }
    expect(observed.consumed, "consume").toBe(action.consume);
    expect(observed.replayChecked, "replay_check").toBe(
      action.replay_check === "lost_consume"
        ? observed.lostConsume
        : action.replay_check,
    );
  }

  it("limits no row to a language, so every implementation replays every row", () => {
    for (const row of exchangeSpec.outcomes) {
      expect(Object.keys(row).toSorted(byText)).toEqual(
        ["description", "grants", "outcome"].toSorted(byText),
      );
    }
  });

  function leavesCodeClaimable(action: ExchangeAction): boolean {
    return (
      !action.consume &&
      (action.error === "store" || action.error === "server_error")
    );
  }

  async function expectRedacted(
    response: Response,
    outcome: ExchangeOutcome,
  ): Promise<void> {
    const storeError = STORE_ERRORS[outcome]();
    if (errors.isOAuth2Error(storeError) || !(storeError instanceof Error)) {
      return;
    }
    const body: Record<string, unknown> = await response.clone().json();
    expect(
      Object.keys(body).toSorted(byText),
      "the answer is the standard server_error shape, with no cause, stack or extension member",
    ).toEqual(["error", "error_description"]);
    expect(body.error).toBe("server_error");
    expect(
      JSON.stringify(body),
      "the answer must carry nothing from the store's operational error",
    ).not.toContain(storeError.message);
  }

  for (const { outcome, grants } of exchangeSpec.outcomes) {
    it.each([false, true])(
      `answers the authorization code grant's ${outcome} outcome as the spec says (consume finds the code gone: %s)`,
      async (lostConsume) => {
        const fixture = await exchangeServer();
        const real = fixture.tokenService.exchangeCode.bind(
          fixture.tokenService,
        );
        using exchange = vi
          .spyOn(fixture.tokenService, "exchangeCode")
          .mockImplementation((...args) =>
            stubExchange(outcome, () => real(...args)),
          );
        using consume = vi.spyOn(fixture.authorizationCodeService, "revoke");
        if (lostConsume) consume.mockResolvedValue(false);
        using replay = vi.spyOn(fixture.tokenService, "revokeCode");
        const request = () =>
          fixture.server.handleTokenRequest(
            tokenRequest(
              {
                grant_type: "authorization_code",
                code: "spec-code",
                code_verifier: testVerifier,
              },
              basicAuthHeader("client-1", "secret"),
            ),
          );

        const response = await request();

        await expectRedacted(response, outcome);
        await expectAction(response, outcome, grants.authorization_code, {
          consumed: consume.mock.calls.some(([code]) => code === "spec-code"),
          replayChecked: replay.mock.calls.length > 0,
          lostConsume,
        });
        if (leavesCodeClaimable(grants.authorization_code)) {
          exchange.mockRestore();
          consume.mockRestore();
          const retry = await request();
          expect(
            retry.status,
            "a retry after the store recovers redeems the same code",
          ).toBe(200);
        }
      },
    );

    it(`answers the device code grant's ${outcome} outcome as the spec says`, async () => {
      const fixture = await exchangeServer();
      const real = fixture.tokenService.exchangeDeviceCode.bind(
        fixture.tokenService,
      );
      using exchange = vi
        .spyOn(fixture.tokenService, "exchangeDeviceCode")
        .mockImplementation((...args) =>
          stubExchange(outcome, () => real(...args)),
        );
      using consume = vi.spyOn(fixture.deviceAuthorizationService, "revoke");
      using replay = vi.spyOn(fixture.tokenService, "revokeCode");
      const request = () =>
        fixture.server.handleTokenRequest(
          tokenRequest(
            { grant_type: DEVICE_GRANT_TYPE, device_code: "spec-device-code" },
            basicAuthHeader("client-1", "secret"),
          ),
        );

      const response = await request();

      await expectRedacted(response, outcome);
      await expectAction(response, outcome, grants.device_code, {
        consumed: consume.mock.calls.length > 0,
        replayChecked: replay.mock.calls.length > 0,
        lostConsume: false,
      });
      if (leavesCodeClaimable(grants.device_code)) {
        exchange.mockRestore();
        const retry = await request();
        expect(
          retry.status,
          "a retry after the store recovers redeems the same device code",
        ).toBe(200);
      }
    });
  }
});

describe("spec/bff.yaml names the BFF scenarios that check it", () => {
  const bffSpec = readSpec<{
    defaults: { name: string; checked_by: string[] }[];
    rules: { id: string; checked_by: string[] }[];
  }>("bff.yaml");
  const scenarioDir = new URL(
    "../../conformance/bff-scenarios/",
    import.meta.url,
  );
  const scenarioIds = readdirSync(scenarioDir)
    .filter((name) => name.endsWith(".yaml"))
    .flatMap(
      (name) =>
        parse(readFileSync(new URL(name, scenarioDir), "utf8")) as {
          scenarios: { id: string }[];
        },
    )
    .flatMap((file) => file.scenarios.map(({ id }) => id));
  const named = [...bffSpec.defaults, ...bffSpec.rules].flatMap(
    (entry) => entry.checked_by,
  );

  it("lists each default and rule once", () => {
    for (const list of [
      bffSpec.defaults.map(({ name }) => name),
      bffSpec.rules.map(({ id }) => id),
    ]) {
      expect(new Set(list).size).toBe(list.length);
    }
  });

  it("names only scenarios that exist", () => {
    expect(named.filter((id) => !scenarioIds.includes(id))).toEqual([]);
  });

  it("names every BFF scenario at least once", () => {
    expect(scenarioIds.filter((id) => !named.includes(id))).toEqual([]);
  });
});
