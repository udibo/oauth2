/**
 * Configuration for the development identity provider: the shape of the JSON
 * file `idp dev` reads, the built-in demo defaults, and the validation that
 * turns untrusted JSON into a {@link DevIdpConfig}.
 *
 * @module
 */

import { readFile } from "node:fs/promises";
import {
  SIGNING_ALGORITHMS,
  type SigningAlgorithm,
} from "../../server/signing-keys.ts";

/** Grant types the development identity provider will serve. */
export interface DevIdpGrantsConfig {
  /** Authorization code grant with PKCE. */
  authorization_code: boolean;
  /** Client credentials grant (machine-to-machine). */
  client_credentials: boolean;
  /** Refresh token grant. */
  refresh_token: boolean;
  /** Resource owner password credentials grant. */
  password: boolean;
}

/** A user seeded into the development identity provider at startup. */
export interface DevIdpUserConfig {
  /** Subject identifier: the `sub` claim and the id the admin API takes. */
  id: string;
  /** Login name typed into the sign-in form. */
  username: string;
  /** Password the sign-in form accepts. Plaintext, because this is a dev tool. */
  password: string;
  /**
   * Extra claims for this user's id_token and UserInfo response. A standard
   * claim is released only with the scope OpenID Connect Core §5.4 maps it to
   * (`name` with `profile`, `email` with `email`); any other claim always is.
   */
  claims: Record<string, unknown>;
}

/** A client registered with the development identity provider at startup. */
export interface DevIdpClientConfig {
  /** The `client_id` the application authenticates with. */
  id: string;
  /** Omit for a public (PKCE-only) client; set for a confidential one. */
  secret?: string;
  /**
   * Redirect URIs, matched exactly — list every one your app sends. An entry
   * on `127.0.0.1` or `[::1]` also matches the same URI on any port.
   */
  redirectUris: string[];
  /**
   * Where the end-session endpoint may send the browser after a logout this
   * client starts, matched as exact strings. Every entry of `redirectUris` is
   * accepted as well, so list only the extra ones (a "signed out" page).
   */
  postLogoutRedirectUris?: string[];
  /** Grant types this client may use. */
  grants: string[];
  /**
   * User the client-credentials grant puts on the token. Omit it — the
   * default — for a machine token with no user, which introspection reports
   * with a `client_id` and no `sub`. Set it only to model a dedicated
   * service-account user, never a human owner.
   */
  ownerUserId?: string;
  /**
   * `"opaque"` (the default) issues random access tokens that only this
   * server can resolve, through introspection or UserInfo. `"jwt"` issues
   * RFC 9068 `at+jwt` access tokens signed with the key `/jwks` publishes,
   * so an API can verify them offline with `JwksTokenReader`. Every grant
   * and `/__admin/tokens` honour it.
   */
  accessTokenFormat?: DevIdpAccessTokenFormat;
  /**
   * The algorithm this client's ID tokens are signed with
   * (`id_token_signed_response_alg`). Defaults to the provider's default key,
   * ES256 unless the config says otherwise. The provider must hold a key for
   * it, or startup fails.
   */
  idTokenSignedResponseAlg?: SigningAlgorithm;
  /**
   * The algorithm this client's JWT access tokens are signed with. Defaults
   * to the provider's default key. Only meaningful with
   * `accessTokenFormat: "jwt"`; the provider must hold a key for it, or
   * startup fails.
   */
  accessTokenSignedResponseAlg?: SigningAlgorithm;
  /**
   * The `aud` claim of this client's JWT access tokens. Defaults to the
   * client id. Only meaningful with `accessTokenFormat: "jwt"`; the config
   * parser refuses it on an opaque client.
   */
  audience?: string;
}

/** How a client's access tokens are minted. */
export type DevIdpAccessTokenFormat = "opaque" | "jwt";

/**
 * The `aud` a client's JWT access tokens carry: its `audience`, else its id.
 * `undefined` for a client whose access tokens are opaque, which ignores any
 * `audience` it sets.
 */
export function jwtAudienceOf(client: DevIdpClientConfig): string | undefined {
  if (client.accessTokenFormat !== "jwt") return undefined;
  return client.audience ?? client.id;
}

/**
 * Every URI the end-session endpoint accepts as this client's
 * `post_logout_redirect_uri`: its `postLogoutRedirectUris`, then its
 * `redirectUris`.
 */
export function postLogoutRedirectUrisOf(client: DevIdpClientConfig): string[] {
  return [
    ...new Set([
      ...(client.postLogoutRedirectUris ?? []),
      ...client.redirectUris,
    ]),
  ];
}

function webOriginOf(uri: string): string | undefined {
  let url: URL;
  try {
    url = new URL(uri);
  } catch {
    return undefined;
  }
  return url.protocol === "http:" || url.protocol === "https:"
    ? url.origin
    : undefined;
}

function isExactWebOrigin(entry: string): boolean {
  return !entry.includes("*") && webOriginOf(entry) === entry;
}

/**
 * The browser origins the provider answers CORS for: the `http(s)` origin of
 * every client redirect URI and post-logout redirect URI, plus each
 * `corsOrigins` entry that is itself a bare `http(s)` origin. Compare a
 * request's `Origin` header to these as exact strings; `null` and `*` are
 * never members.
 */
export function corsOriginsOf(config: DevIdpConfig): Set<string> {
  const origins = new Set<string>();
  for (const client of config.clients) {
    for (const uri of postLogoutRedirectUrisOf(client)) {
      const origin = webOriginOf(uri);
      if (origin !== undefined) origins.add(origin);
    }
  }
  for (const entry of config.corsOrigins ?? []) {
    if (isExactWebOrigin(entry)) origins.add(entry);
  }
  return origins;
}

/**
 * A fully resolved configuration. Every field the server needs is present:
 * {@link parseDevIdpConfig} fills the defaults so nothing downstream has to.
 */
export interface DevIdpConfig {
  /**
   * Issuer identifier stamped into tokens and discovery. When omitted it is
   * pinned at startup to the bound address (`localhost` for a wildcard bind
   * such as `0.0.0.0`); set it when clients reach the server under another
   * name, such as a CI service hostname.
   */
  issuer?: string;
  /** Interface to bind. */
  hostname: string;
  /** Port to bind. `0` asks the OS for a free one. */
  port: number;
  /** `"prompt"` shows a consent screen; `"auto"` grants the requested scope. */
  consent: "auto" | "prompt";
  /**
   * Whether every authorization request must carry a PKCE `code_challenge`.
   * Defaults to `true`. `false` also lets a public client skip PKCE, so set
   * it only to test a client that cannot send one.
   */
  requirePKCE: boolean;
  /** Scope vocabulary advertised in discovery. */
  scopesSupported: string[];
  /** Access token lifetime in seconds — shorten it to test expiry handling. */
  accessTokenLifetime: number;
  /** Grant types the server enables. */
  grants: DevIdpGrantsConfig;
  /**
   * Private JWK, as printed by `oidc keygen`, or one per algorithm with the
   * default first. Pins the signing keys so tokens and JWKS survive a
   * restart. `OIDC_SIGNING_KEY` overrides it.
   */
  signingKey?:
    | (JsonWebKey & { kid?: string })
    | (JsonWebKey & { kid?: string })[];
  /**
   * Algorithms to generate per-process signing keys for when no key is
   * pinned, default first. Defaults to `["ES256"]`; add `"RS256"` to serve
   * relying parties that need it, or an ML-DSA level (which needs a runtime
   * whose Web Crypto implements it). Cannot be combined with `signingKey`.
   */
  signingAlgorithms?: SigningAlgorithm[];
  /** Users to seed. */
  users: DevIdpUserConfig[];
  /** Clients to register. */
  clients: DevIdpClientConfig[];
  /**
   * Browser origins allowed to call the discovery, token, revocation, UserInfo
   * and JWKS endpoints cross-origin, beyond the origins of the clients'
   * redirect URIs, which are always allowed. Each is a bare `http(s)` origin
   * such as `http://localhost:4200`; the config parser refuses anything else.
   */
  corsOrigins?: string[];
}

const DEFAULT_PORT = 9000;
const DEFAULT_HOSTNAME = "127.0.0.1";
const DEFAULT_ACCESS_TOKEN_LIFETIME = 3600;
const DEFAULT_SCOPES = ["openid", "profile", "email", "offline_access"];
const DEFAULT_GRANTS: DevIdpGrantsConfig = {
  authorization_code: true,
  client_credentials: true,
  refresh_token: true,
  password: false,
};
const DEFAULT_REDIRECT_URIS = [
  "http://localhost:3000/callback",
  "http://localhost:5173/callback",
  "http://localhost:8000/callback",
];
const DEFAULT_CLIENT_GRANTS = ["authorization_code", "refresh_token"];

const CONFIG_FIELDS = [
  "issuer",
  "hostname",
  "port",
  "consent",
  "requirePKCE",
  "scopesSupported",
  "accessTokenLifetime",
  "grants",
  "signingKey",
  "signingAlgorithms",
  "users",
  "clients",
  "corsOrigins",
];
const USER_FIELDS = ["id", "username", "password", "claims"];
const CLIENT_FIELDS = [
  "id",
  "secret",
  "redirectUris",
  "postLogoutRedirectUris",
  "grants",
  "ownerUserId",
  "accessTokenFormat",
  "audience",
  "idTokenSignedResponseAlg",
  "accessTokenSignedResponseAlg",
];

/**
 * The configuration used when `idp dev` runs without `--config`: one
 * confidential client, one public client, and one user, all on well-known
 * localhost ports.
 */
export function defaultDevIdpConfig(): DevIdpConfig {
  return {
    hostname: DEFAULT_HOSTNAME,
    port: DEFAULT_PORT,
    consent: "auto",
    requirePKCE: true,
    scopesSupported: [...DEFAULT_SCOPES],
    accessTokenLifetime: DEFAULT_ACCESS_TOKEN_LIFETIME,
    grants: { ...DEFAULT_GRANTS },
    users: [
      {
        id: "user-alice",
        username: "alice@example.com",
        password: "password",
        claims: {
          name: "Alice Example",
          email: "alice@example.com",
          email_verified: true,
        },
      },
    ],
    clients: [
      {
        id: "dev-client",
        secret: "dev-secret",
        redirectUris: [...DEFAULT_REDIRECT_URIS],
        grants: ["authorization_code", "refresh_token", "client_credentials"],
        ownerUserId: "user-alice",
        accessTokenFormat: "opaque",
      },
      {
        id: "dev-public-client",
        redirectUris: [...DEFAULT_REDIRECT_URIS],
        grants: [...DEFAULT_CLIENT_GRANTS],
        accessTokenFormat: "opaque",
      },
    ],
  };
}

function fail(path: string, expectation: string): never {
  throw new Error(`${path} ${expectation}`);
}

function record(value: unknown, path: string): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    fail(path, "must be an object");
  }
  return value as Record<string, unknown>;
}

function rejectUnknown(
  value: Record<string, unknown>,
  path: string,
  allowed: string[],
): void {
  for (const key of Object.keys(value)) {
    if (!allowed.includes(key)) {
      fail(
        `${path}.${key}`,
        `is not a known option (expected one of: ${allowed.join(", ")})`,
      );
    }
  }
}

function string(value: unknown, path: string): string {
  if (typeof value !== "string" || value.length === 0) {
    fail(path, "must be a non-empty string");
  }
  return value;
}

function optionalString(value: unknown, path: string): string | undefined {
  return value === undefined ? undefined : string(value, path);
}

function stringArray(value: unknown, path: string): string[] {
  if (!Array.isArray(value)) fail(path, "must be an array of strings");
  return value.map((entry, index) => string(entry, `${path}[${index}]`));
}

function integer(value: unknown, path: string, min: number): number {
  if (typeof value !== "number" || !Number.isInteger(value) || value < min) {
    fail(path, `must be an integer >= ${min}`);
  }
  return value;
}

function boolean(value: unknown, path: string): boolean {
  if (typeof value !== "boolean") fail(path, "must be true or false");
  return value;
}

function array(value: unknown, path: string): unknown[] {
  if (!Array.isArray(value)) fail(path, "must be an array");
  return value;
}

function parseGrants(value: unknown, path: string): DevIdpGrantsConfig {
  const source = record(value, path);
  rejectUnknown(source, path, Object.keys(DEFAULT_GRANTS));
  const grants = { ...DEFAULT_GRANTS };
  for (const key of Object.keys(
    DEFAULT_GRANTS,
  ) as (keyof DevIdpGrantsConfig)[]) {
    if (source[key] !== undefined) {
      grants[key] = boolean(source[key], `${path}.${key}`);
    }
  }
  return grants;
}

function parseUser(value: unknown, path: string): DevIdpUserConfig {
  const source = record(value, path);
  rejectUnknown(source, path, USER_FIELDS);
  const username = string(source.username, `${path}.username`);
  return {
    id: optionalString(source.id, `${path}.id`) ?? username,
    username,
    password: string(source.password, `${path}.password`),
    claims:
      source.claims === undefined
        ? {}
        : record(source.claims, `${path}.claims`),
  };
}

function parseClient(value: unknown, path: string): DevIdpClientConfig {
  const source = record(value, path);
  rejectUnknown(source, path, CLIENT_FIELDS);
  const grants =
    source.grants === undefined
      ? [...DEFAULT_CLIENT_GRANTS]
      : stringArray(source.grants, `${path}.grants`);
  const redirectUris =
    source.redirectUris === undefined
      ? []
      : stringArray(source.redirectUris, `${path}.redirectUris`);
  if (grants.includes("authorization_code") && redirectUris.length === 0) {
    fail(
      `${path}.redirectUris`,
      "must list at least one URI for a client using the authorization_code grant",
    );
  }
  const id = string(source.id, `${path}.id`);
  const accessTokenFormat =
    source.accessTokenFormat === undefined
      ? "opaque"
      : parseAccessTokenFormat(
          source.accessTokenFormat,
          `${path}.accessTokenFormat`,
        );
  const audience = optionalString(source.audience, `${path}.audience`);
  if (audience !== undefined && accessTokenFormat !== "jwt") {
    fail(
      `${path}.audience`,
      'only applies with "accessTokenFormat": "jwt" (opaque tokens carry no audience)',
    );
  }
  if (
    source.accessTokenSignedResponseAlg !== undefined &&
    accessTokenFormat !== "jwt"
  ) {
    fail(
      `${path}.accessTokenSignedResponseAlg`,
      'only applies with "accessTokenFormat": "jwt" (opaque tokens are not signed)',
    );
  }
  return {
    id,
    secret: optionalString(source.secret, `${path}.secret`),
    redirectUris,
    ...(source.postLogoutRedirectUris === undefined
      ? {}
      : {
          postLogoutRedirectUris: stringArray(
            source.postLogoutRedirectUris,
            `${path}.postLogoutRedirectUris`,
          ),
        }),
    grants,
    ownerUserId: optionalString(source.ownerUserId, `${path}.ownerUserId`),
    accessTokenFormat,
    ...(accessTokenFormat === "jwt" ? { audience: audience ?? id } : {}),
    ...(source.idTokenSignedResponseAlg === undefined
      ? {}
      : {
          idTokenSignedResponseAlg: parseSigningAlgorithm(
            source.idTokenSignedResponseAlg,
            `${path}.idTokenSignedResponseAlg`,
          ),
        }),
    ...(source.accessTokenSignedResponseAlg === undefined
      ? {}
      : {
          accessTokenSignedResponseAlg: parseSigningAlgorithm(
            source.accessTokenSignedResponseAlg,
            `${path}.accessTokenSignedResponseAlg`,
          ),
        }),
  };
}

function parseSigningAlgorithm(value: unknown, path: string): SigningAlgorithm {
  if (!SIGNING_ALGORITHMS.includes(value as SigningAlgorithm)) {
    fail(path, `must be one of ${SIGNING_ALGORITHMS.join(", ")}`);
  }
  return value as SigningAlgorithm;
}

function parseSigningAlgorithms(
  value: unknown,
  path: string,
): SigningAlgorithm[] {
  if (!Array.isArray(value) || value.length === 0) {
    fail(path, "must be a non-empty array");
  }
  const algorithms = value.map((entry, index) =>
    parseSigningAlgorithm(entry, `${path}[${index}]`),
  );
  if (new Set(algorithms).size !== algorithms.length) {
    fail(path, "must not repeat an algorithm");
  }
  return algorithms;
}

function parseAccessTokenFormat(
  value: unknown,
  path: string,
): DevIdpAccessTokenFormat {
  if (value !== "opaque" && value !== "jwt") {
    fail(path, 'must be "opaque" or "jwt"');
  }
  return value;
}

function parseCorsOrigins(value: unknown, path: string): string[] {
  return stringArray(value, path).map((entry, index) => {
    if (!isExactWebOrigin(entry)) {
      fail(
        `${path}[${index}]`,
        'must be an http(s) origin with no path or wildcard, such as "http://localhost:3000"',
      );
    }
    return entry;
  });
}

function parseConsent(value: unknown, path: string): "auto" | "prompt" {
  const consent = string(value, path);
  if (consent !== "auto" && consent !== "prompt") {
    fail(path, 'must be "auto" or "prompt"');
  }
  return consent;
}

function parseSigningJwk(
  value: unknown,
  path: string,
): JsonWebKey & { kid?: string } {
  const jwk = record(value, path);
  string(jwk.kty, `${path}.kty`);
  string(jwk.d, `${path}.d`);
  return jwk as JsonWebKey & { kid?: string };
}

function parseSigningKey(
  value: unknown,
  path: string,
): NonNullable<DevIdpConfig["signingKey"]> {
  if (!Array.isArray(value)) return parseSigningJwk(value, path);
  if (value.length === 0) fail(path, "must list at least one key");
  return value.map((entry, index) =>
    parseSigningJwk(entry, `${path}[${index}]`),
  );
}

/**
 * Validates parsed JSON and fills in defaults, so the caller gets a config
 * with no optional plumbing left to resolve.
 *
 * Unknown fields are rejected rather than ignored — a typo in a dev config is
 * otherwise a silent no-op that costs an hour.
 *
 * @throws {Error} When a field is missing, mistyped, or unrecognized. The
 * message names the offending path (e.g. `users[0].password`).
 */
export function parseDevIdpConfig(value: unknown): DevIdpConfig {
  const source = record(value, "config");
  rejectUnknown(source, "config", CONFIG_FIELDS);
  const defaults = defaultDevIdpConfig();

  const users =
    source.users === undefined
      ? defaults.users
      : array(source.users, "config.users").map((entry, index) =>
          parseUser(entry, `users[${index}]`),
        );
  const clients =
    source.clients === undefined
      ? defaults.clients
      : array(source.clients, "config.clients").map((entry, index) =>
          parseClient(entry, `clients[${index}]`),
        );

  const seenUserIds = new Set<string>();
  for (const user of users) {
    if (seenUserIds.has(user.id)) {
      fail(`users`, `contains more than one user with id "${user.id}"`);
    }
    seenUserIds.add(user.id);
  }
  if (
    source.signingKey !== undefined &&
    source.signingAlgorithms !== undefined
  ) {
    fail(
      "config.signingAlgorithms",
      'cannot be combined with "signingKey": pinned keys choose the algorithms',
    );
  }
  const seenClientIds = new Set<string>();
  for (const client of clients) {
    if (seenClientIds.has(client.id)) {
      fail(`clients`, `contains more than one client with id "${client.id}"`);
    }
    seenClientIds.add(client.id);
  }

  return {
    issuer: optionalString(source.issuer, "config.issuer"),
    hostname:
      optionalString(source.hostname, "config.hostname") ?? defaults.hostname,
    port:
      source.port === undefined
        ? defaults.port
        : integer(source.port, "config.port", 0),
    consent:
      source.consent === undefined
        ? defaults.consent
        : parseConsent(source.consent, "config.consent"),
    requirePKCE:
      source.requirePKCE === undefined
        ? defaults.requirePKCE
        : boolean(source.requirePKCE, "config.requirePKCE"),
    scopesSupported:
      source.scopesSupported === undefined
        ? defaults.scopesSupported
        : stringArray(source.scopesSupported, "config.scopesSupported"),
    accessTokenLifetime:
      source.accessTokenLifetime === undefined
        ? defaults.accessTokenLifetime
        : integer(source.accessTokenLifetime, "config.accessTokenLifetime", 1),
    grants:
      source.grants === undefined
        ? defaults.grants
        : parseGrants(source.grants, "config.grants"),
    signingKey:
      source.signingKey === undefined
        ? undefined
        : parseSigningKey(source.signingKey, "config.signingKey"),
    ...(source.signingAlgorithms === undefined
      ? {}
      : {
          signingAlgorithms: parseSigningAlgorithms(
            source.signingAlgorithms,
            "config.signingAlgorithms",
          ),
        }),
    users,
    clients,
    corsOrigins:
      source.corsOrigins === undefined
        ? []
        : parseCorsOrigins(source.corsOrigins, "config.corsOrigins"),
  };
}

/**
 * Reads and validates a config file.
 *
 * @throws {Error} When the file is unreadable, is not valid JSON, or fails
 * {@link parseDevIdpConfig}. Every message names the file.
 */
export async function loadDevIdpConfig(path: string): Promise<DevIdpConfig> {
  let text: string;
  try {
    text = await readFile(path, "utf8");
  } catch (error) {
    throw new Error(
      `cannot read config ${path}: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new Error(
      `${path} is not valid JSON: ${
        error instanceof Error ? error.message : String(error)
      }`,
    );
  }
  try {
    return parseDevIdpConfig(parsed);
  } catch (error) {
    throw new Error(
      `${path}: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
}
