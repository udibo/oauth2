/**
 * The TypeScript server harness for the language-neutral conformance suite:
 * the package's real endpoints through the Hono adapter, in-memory stores,
 * and the control API `conformance/HARNESS.md` defines. Run it with
 * `node conformance/harness.ts`; it prints `Listening on <url>`.
 *
 * @module
 */
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { serve } from "@hono/node-server";
import { Hono } from "hono";

import { HonoAuthorizationServer } from "../src/adapters/hono/authorization-server.ts";
import { HonoResourceServer } from "../src/adapters/hono/resource-server.ts";
import type { AuthenticationContext } from "../src/models/authentication.ts";
import type { ClientInterface } from "../src/models/client.ts";
import { BasicScope } from "../src/models/scope.ts";
import type { AuthorizationServerOptions } from "../src/server/authorization-server.ts";
import { AuthorizationCodeGrant } from "../src/server/grants/authorization-code.ts";
import { ClientCredentialsGrant } from "../src/server/grants/client-credentials.ts";
import { DeviceAuthorizationGrant } from "../src/server/grants/device-authorization.ts";
import { PasswordGrant } from "../src/server/grants/password.ts";
import { RefreshTokenGrant } from "../src/server/grants/refresh-token.ts";
import {
  TOKEN_EXCHANGE_GRANT_TYPE,
  TokenExchangeGrant,
} from "../src/server/grants/token-exchange.ts";
import { type DpopOptions, MemoryDpopReplayStore } from "../src/server/dpop.ts";
import { ManualClock } from "../src/testing/clock.ts";
import {
  createJwtAccessTokenGenerator,
  importSigningKeyJwk,
  type SigningAlgorithm,
  StaticSigningKeyProvider,
} from "../src/server/signing-keys.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryDeviceAuthorizationService,
  MemoryTokenService,
  MemoryUserService,
} from "../src/testing/services.ts";

interface HarnessUser {
  id: string;
  username: string;
  claims: Record<string, unknown>;
}

interface SeedClient {
  id: string;
  secret?: string;
  redirect_uris?: string[];
  post_logout_redirect_uris?: string[];
  grant_types: string[];
  token_endpoint_auth_method?: string;
  access_token_format?: "opaque" | "jwt";
  id_token_signed_response_alg?: SigningAlgorithm;
  access_token_signed_response_alg?: SigningAlgorithm;
  owner_user_id?: string;
  scopes?: string[];
  audience?: string;
  dpop_bound_access_tokens?: boolean;
}

/** The `login` block of a seed: who `/authorize` treats as signed in and what they approve. */
export interface SeedLogin {
  user: string | null;
  approve?: "requested" | "deny" | string[];
  acr?: string;
  amr?: string[];
  auth_time?: number;
}

/** The body of `POST /__conformance/reset`; `conformance/schema/seed.schema.json` is its schema. */
export interface Seed {
  issuer?: string;
  clock?: number;
  random?: "system" | { seed: string };
  signing_keys?: (JsonWebKey & { kid: string; alg: string })[];
  scopes?: string[];
  users?: {
    id: string;
    username: string;
    password: string;
    claims?: Record<string, unknown>;
  }[];
  clients: SeedClient[];
  login?: SeedLogin;
  options?: Record<string, unknown>;
}

/** The seed's default `clock`, 2026-01-01T00:00:00Z, per `conformance/HARNESS.md`. */
const DEFAULT_CLOCK_SECONDS = 1767225600;

/**
 * Applies a `POST /__conformance/clock` body, `{ set }` or `{ advance }` in
 * epoch seconds, and returns why it was refused, if it was.
 */
export function moveClock(
  clock: ManualClock,
  body: unknown,
): string | undefined {
  const move = (body ?? {}) as { set?: unknown; advance?: unknown };
  if (Number.isInteger(move.set) && move.advance === undefined) {
    clock.set((move.set as number) * 1000);
    return undefined;
  }
  if (
    Number.isInteger(move.advance) &&
    (move.advance as number) > 0 &&
    move.set === undefined
  ) {
    clock.advance((move.advance as number) * 1000);
    return undefined;
  }
  return "the body is { set: <epoch seconds> } or { advance: <positive seconds> }";
}

/** Thrown for a seed this harness cannot build; the control API answers `400`. */
export class UnsupportedSeedError extends Error {}

const DEVICE_CODE_GRANT_TYPE = "urn:ietf:params:oauth:grant-type:device_code";

const SUPPORTED_OPTIONS = new Set([
  "resource_indicators",
  "device_code_lifetime",
  "dpop",
  "dpop_nonce",
  "require_pkce",
  "access_token_lifetime",
  "refresh_token_lifetime",
]);

const TYPED_GRANTS = new Set([
  "authorization_code",
  "refresh_token",
  "client_credentials",
  "password",
  TOKEN_EXCHANGE_GRANT_TYPE,
  DEVICE_CODE_GRANT_TYPE,
]);

function unsupported(message: string): never {
  throw new UnsupportedSeedError(message);
}

function checkSupported(seed: Seed): void {
  if (seed.random !== undefined && seed.random !== "system") {
    unsupported(
      "random: deterministic randomness needs the test seam from #290",
    );
  }
  for (const key of Object.keys(seed.options ?? {})) {
    if (!SUPPORTED_OPTIONS.has(key))
      unsupported(`option ${key} is not supported by this harness yet`);
  }
  for (const client of seed.clients) {
    for (const grant of client.grant_types) {
      if (!TYPED_GRANTS.has(grant))
        unsupported(`grant ${grant} is not supported by this harness yet`);
    }
    if (client.audience !== undefined)
      unsupported("client audience is not supported by this harness yet");
    if (client.scopes !== undefined)
      unsupported("per-client scopes are not supported by this harness yet");
    if (client.dpop_bound_access_tokens && seed.options?.dpop !== true)
      unsupported("dpop_bound_access_tokens needs options.dpop");
  }
}

function claimsFor(
  user: HarnessUser,
  scope: BasicScope | null | undefined,
): Record<string, unknown> {
  const granted = new Set(scope?.toString().split(" ") ?? []);
  const claims: Record<string, unknown> = {};
  if (granted.has("profile")) {
    for (const key of [
      "name",
      "given_name",
      "family_name",
      "preferred_username",
    ]) {
      if (user.claims[key] !== undefined) claims[key] = user.claims[key];
    }
  }
  if (granted.has("email")) {
    for (const key of ["email", "email_verified"]) {
      if (user.claims[key] !== undefined) claims[key] = user.claims[key];
    }
  }
  return claims;
}

async function requestState(request: Request): Promise<string | null> {
  if (request.method === "POST") {
    const form = await request.clone().formData();
    const state = form.get("state");
    return typeof state === "string" ? state : null;
  }
  return new URL(request.url).searchParams.get("state");
}

async function loginRequired(
  request: Request,
  redirectUri: string | undefined,
  issuer: string,
): Promise<Response | null> {
  if (!redirectUri) return null;
  const location = new URL(redirectUri);
  location.searchParams.set("error", "login_required");
  const state = await requestState(request);
  if (state !== null) location.searchParams.set("state", state);
  location.searchParams.set("iss", issuer);
  return new Response(null, {
    status: 302,
    headers: { location: location.href, "cache-control": "no-store" },
  });
}

function dpopOptions(requireNonce: boolean, clock: ManualClock): DpopOptions {
  const nonce = crypto.randomUUID();
  return {
    replayStore: new MemoryDpopReplayStore({ clock }),
    ...(requireNonce
      ? { nonce: { issue: () => nonce, check: (value) => value === nonce } }
      : {}),
  };
}

/** A server built from one seed, plus the login block `/authorize` reads. */
interface Built {
  app: Hono;
  clock: ManualClock;
  login: SeedLogin;
  decideDevice(decision: DeviceDecision): Promise<string | undefined>;
}

/** The body of `POST /__conformance/device`: the user's decision on a device code. */
export interface DeviceDecision {
  user_code: string;
  approve?: "requested" | "deny" | string[];
  user?: string;
}

/** Builds the authorization server, its stores and its routes from a seed. */
export async function buildFromSeed(
  seed: Seed,
  origin: string,
): Promise<Built> {
  checkSupported(seed);
  const issuer = seed.issuer ?? origin;
  const options = seed.options ?? {};
  const clock = new ManualClock((seed.clock ?? DEFAULT_CLOCK_SECONDS) * 1000);
  const userService = new MemoryUserService<HarnessUser>();
  const clientService = new MemoryClientService<ClientInterface, HarnessUser>(
    userService,
  );
  const authorizationCodeService = new MemoryAuthorizationCodeService<
    ClientInterface,
    HarnessUser,
    BasicScope
  >({ clientService, userService, clock });
  const deviceAuthorizationService = new MemoryDeviceAuthorizationService<
    ClientInterface,
    HarnessUser,
    BasicScope
  >({
    clientService,
    userService,
    clock,
    ...(typeof options.device_code_lifetime === "number"
      ? { lifetime: options.device_code_lifetime }
      : {}),
  });
  const tokenService = new MemoryTokenService<
    ClientInterface,
    HarnessUser,
    BasicScope
  >({
    clientService,
    userService,
    authorizationCodeService,
    deviceAuthorizationService,
    clock,
    ...(typeof options.access_token_lifetime === "number"
      ? { accessTokenLifetime: options.access_token_lifetime }
      : {}),
    ...(typeof options.refresh_token_lifetime === "number"
      ? { refreshTokenLifetime: options.refresh_token_lifetime }
      : {}),
  });

  const resources = Array.isArray(options.resource_indicators)
    ? (options.resource_indicators as string[])
    : undefined;
  if (resources) {
    Object.assign(tokenService, {
      acceptedResource: (
        _client: ClientInterface,
        _user: HarnessUser | undefined,
        resource: string | undefined,
      ): Promise<boolean> =>
        Promise.resolve(resource === undefined || resources.includes(resource)),
    });
  }
  const grantTypes = new Set(
    seed.clients.flatMap((client) => client.grant_types),
  );
  const grants: AuthorizationServerOptions<
    ClientInterface,
    HarnessUser,
    BasicScope
  >["grants"] = {};
  if (grantTypes.has("authorization_code")) {
    grants.authorization_code = new AuthorizationCodeGrant({
      resolve: () => ({
        clientService,
        tokenService,
        authorizationCodeService,
      }),
      allowRefreshToken: grantTypes.has("refresh_token"),
      requirePKCE: options.require_pkce !== false,
      resourceIndicators: resources !== undefined,
      clock,
    });
  }
  if (grantTypes.has("refresh_token")) {
    grants.refresh_token = new RefreshTokenGrant({
      resolve: () => ({ clientService, tokenService }),
      resourceIndicators: resources !== undefined,
      clock,
    });
  }
  if (grantTypes.has("client_credentials")) {
    grants.client_credentials = new ClientCredentialsGrant({
      resolve: () => ({ clientService, tokenService }),
      resourceIndicators: resources !== undefined,
      clock,
    });
  }
  if (grantTypes.has(DEVICE_CODE_GRANT_TYPE)) {
    grants[DEVICE_CODE_GRANT_TYPE] = new DeviceAuthorizationGrant({
      resolve: () => ({
        clientService,
        tokenService,
        deviceAuthorizationService,
      }),
      allowRefreshToken: grantTypes.has("refresh_token"),
      clock,
    });
  }
  if (grantTypes.has("password")) {
    grants.password = new PasswordGrant({
      resolve: () => ({ clientService, tokenService, userService }),
      clock,
    });
  }

  const built: Built = {
    app: new Hono(),
    clock,
    login: seed.login ?? { user: null },
    decideDevice: async (decision) => {
      const authorization = await deviceAuthorizationService.getByUserCode(
        decision.user_code,
      );
      if (!authorization) return "unknown user_code";
      const approve = decision.approve ?? "requested";
      if (approve === "deny") {
        await deviceAuthorizationService.deny(authorization);
        return undefined;
      }
      const id = decision.user ?? built.login.user;
      const user = id ? await userService.get(id) : undefined;
      if (!user) return "no user to approve as";
      await deviceAuthorizationService.approve(
        authorization,
        user,
        approve === "requested" ? undefined : new BasicScope(approve.join(" ")),
      );
      return undefined;
    },
  };
  const keys = await Promise.all(
    (seed.signing_keys ?? []).map((jwk) => importSigningKeyJwk(jwk)),
  );
  const signingKeys =
    keys.length > 0 ? new StaticSigningKeyProvider(keys) : undefined;
  if (signingKeys) {
    tokenService.generateAccessToken = createJwtAccessTokenGenerator({
      signingKeys,
      issuer,
      clock,
      userClaims: (user, scope) =>
        claimsFor(user as HarnessUser, scope as BasicScope),
    });
  }
  if (grantTypes.has(TOKEN_EXCHANGE_GRANT_TYPE)) {
    grants[TOKEN_EXCHANGE_GRANT_TYPE] = new TokenExchangeGrant({
      resolve: () => ({ clientService, tokenService }),
      issuer,
      resourceIndicators: resources !== undefined,
      ...(signingKeys ? { signingKeys } : {}),
      clock,
    });
  }
  const dpop =
    options.dpop === true
      ? dpopOptions(options.dpop_nonce === true, clock)
      : undefined;
  const resourceServer = new HonoResourceServer<
    ClientInterface,
    HarnessUser,
    BasicScope
  >({
    resolve: () => ({ services: { tokenService }, origin }),
    clock,
    ...(dpop ? { dpop } : {}),
  });
  const server = new HonoAuthorizationServer<
    ClientInterface,
    HarnessUser,
    BasicScope
  >({
    resolve: () => ({
      services: { clientService, tokenService },
      issuer,
      verificationUri: `${issuer}/device`,
    }),
    grants,
    clock,
    ...(seed.scopes ? { scopesSupported: seed.scopes } : {}),
    ...(signingKeys ? { signingKeys } : {}),
    ...(dpop ? { dpop } : {}),
    userClaims: (user, scope, authenticationContext) => ({
      ...claimsFor(user, scope),
      ...(authenticationContext?.amr ? { amr: authenticationContext.amr } : {}),
    }),
    endSession: () => {
      built.login = { ...built.login, user: null };
    },
  });

  for (const user of seed.users ?? []) {
    await userService.add(
      { id: user.id, username: user.username, claims: user.claims ?? {} },
      user.password,
    );
  }
  for (const client of seed.clients) {
    await clientService.add(
      {
        id: client.id,
        grants: client.grant_types,
        ...(client.redirect_uris ? { redirectUris: client.redirect_uris } : {}),
        ...(client.post_logout_redirect_uris
          ? { postLogoutRedirectUris: client.post_logout_redirect_uris }
          : {}),
        accessTokenFormat: client.access_token_format ?? "opaque",
        ...(client.dpop_bound_access_tokens
          ? { dpopBoundAccessTokens: true }
          : {}),
        ...(client.id_token_signed_response_alg
          ? { idTokenSignedResponseAlg: client.id_token_signed_response_alg }
          : {}),
        ...(client.access_token_signed_response_alg
          ? {
              accessTokenSignedResponseAlg:
                client.access_token_signed_response_alg,
            }
          : {}),
      },
      client.secret,
      client.owner_user_id,
    );
  }

  built.app.route(
    "/",
    server.routes({
      authenticateUser: async (c, authentication) => {
        const id = built.login.user;
        const user = id === null ? undefined : await userService.get(id);
        if (!user) {
          return await loginRequired(
            c.req.raw,
            authentication?.redirectUri,
            issuer,
          );
        }
        const authenticationContext: AuthenticationContext = {
          auth_time: built.login.auth_time ?? Math.floor(clock.now() / 1000),
          ...(built.login.acr ? { acr: built.login.acr } : {}),
          ...(built.login.amr ? { amr: built.login.amr } : {}),
        };
        return { user, authenticationContext };
      },
      handleConsent: async () => {
        const approve = built.login.approve ?? "requested";
        if (approve === "deny") return { approved: false };
        if (approve === "requested") return { approved: true };
        return { approved: true, scope: new BasicScope(approve.join(" ")) };
      },
    }),
  );
  built.app.get("/__resource", resourceServer.protect(), (c) => {
    const context = resourceServer.getContext(c);
    return c.json({
      sub: context.user?.id ?? null,
      client_id: context.client.id,
      scope: context.scope?.toString() ?? null,
    });
  });
  return built;
}

function controlError(status: number, message: string): Response {
  return Response.json(
    { error: "invalid_request", error_description: message },
    { status },
  );
}

/** The harness as a `fetch` handler; `origin` is its own URL, the default issuer. */
export function createHarness(
  origin: () => string,
): (request: Request) => Promise<Response> {
  let current: Built | undefined;
  return async (request) => {
    const { pathname } = new URL(request.url);
    if (pathname === "/__conformance/info") {
      return Response.json({
        language: "typescript",
        version: process.env.npm_package_version ?? "dev",
        features: [],
      });
    }
    if (pathname.startsWith("/__conformance/")) {
      if (request.method !== "POST")
        return controlError(405, "control requests are POST");
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        return controlError(400, "the body must be JSON");
      }
      switch (pathname) {
        case "/__conformance/reset":
          try {
            current = await buildFromSeed(body as Seed, origin());
          } catch (error) {
            current = undefined;
            return controlError(
              400,
              error instanceof Error ? error.message : String(error),
            );
          }
          return new Response(null, { status: 204 });
        case "/__conformance/login":
          if (!current) return controlError(400, "reset first");
          current.login = body as SeedLogin;
          return new Response(null, { status: 204 });
        case "/__conformance/device": {
          if (!current) return controlError(400, "reset first");
          const problem = await current.decideDevice(body as DeviceDecision);
          if (problem) return controlError(400, problem);
          return new Response(null, { status: 204 });
        }
        case "/__conformance/clock": {
          if (!current) return controlError(400, "reset first");
          const problem = moveClock(current.clock, body);
          if (problem) return controlError(400, problem);
          return Response.json({
            now: Math.floor(current.clock.now() / 1000),
          });
        }
        default:
          return controlError(404, `no control route ${pathname}`);
      }
    }
    if (!current)
      return Response.json({ error: "not_seeded" }, { status: 503 });
    return await current.app.fetch(request);
  };
}

/** Starts the harness on `127.0.0.1` and resolves with its URL once it accepts connections. */
export async function startHarness(
  port = 0,
): Promise<{ url: string; close(): Promise<void> }> {
  let url = "";
  const server = serve({
    fetch: createHarness(() => url),
    port,
    hostname: "127.0.0.1",
    overrideGlobalObjects: false,
  }) as Server;
  await new Promise<void>((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return {
    url,
    close: () =>
      new Promise((resolve) => {
        server.close(() => resolve());
        server.closeAllConnections();
      }),
  };
}

if (import.meta.main) {
  const index = process.argv.indexOf("--port");
  const harness = await startHarness(
    index === -1 ? 0 : Number(process.argv[index + 1]),
  );
  console.log(`Listening on ${harness.url}`);
  const stop = (): void => {
    void harness.close().then(() => process.exit(0));
  };
  if (process.argv.includes("--exit-with-stdin")) {
    process.stdin.on("end", stop);
    process.stdin.on("close", stop);
    process.stdin.resume();
  }
  process.on("SIGTERM", stop);
  process.on("SIGINT", stop);
}
