/**
 * The TypeScript client harness for the language-neutral conformance suite:
 * `DirectClient` behind the client control API `conformance/HARNESS.md`
 * defines. Run it with `node conformance/client-harness.ts`; it prints
 * `Listening on <url>`.
 *
 * @module
 */
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { serve } from "@hono/node-server";

import { DirectClient } from "../src/client/direct-client.ts";
import {
  MemoryAuthRequestStorage,
  MemoryRefreshTokenStorage,
  MemoryTokenStorage,
} from "../src/client/storage.ts";
import { isOAuth2Error } from "../src/errors.ts";
import { ManualClock } from "../src/testing/clock.ts";
import { DEFAULT_CLOCK_SECONDS, moveClock } from "./clock.ts";

/** The body of `POST /__conformance/client/configure`. */
export interface ClientConfiguration {
  issuer: string;
  client_id: string;
  client_secret?: string;
  token_endpoint_auth_method?: string;
  redirect_uri?: string;
  dpop?: boolean;
  timeout_ms?: number;
  allow_private_network?: boolean;
  endpoints?: {
    authorization: string;
    token: string;
    jwks: string;
    device_authorization?: string;
  };
}

/** Thrown for a configuration this harness cannot honour; answers `400` `client_error`. */
export class UnsupportedConfigurationError extends Error {}

interface Session {
  client: DirectClient;
  tokens: MemoryTokenStorage;
  refreshTokens: MemoryRefreshTokenStorage;
}

function configure(body: ClientConfiguration, clock: ManualClock): Session {
  const method = body.token_endpoint_auth_method;
  if (
    method !== undefined &&
    method !== "client_secret_basic" &&
    method !== "client_secret_post" &&
    method !== "none"
  ) {
    throw new UnsupportedConfigurationError(
      `token_endpoint_auth_method ${method} is not supported by DirectClient`,
    );
  }
  const tokens = new MemoryTokenStorage();
  const refreshTokens = new MemoryRefreshTokenStorage();
  const fixed = body.endpoints;
  const client = new DirectClient({
    ...(fixed
      ? {
          endpoints: {
            authorization: fixed.authorization,
            token: fixed.token,
            jwks: fixed.jwks,
            ...(fixed.device_authorization
              ? { deviceAuthorization: fixed.device_authorization }
              : {}),
          },
          expectedIssuer: body.issuer,
        }
      : { issuer: body.issuer }),
    clientId: body.client_id,
    ...(body.client_secret ? { clientSecret: body.client_secret } : {}),
    ...(body.redirect_uri ? { redirectUri: body.redirect_uri } : {}),
    ...(body.dpop ? { dpop: {} } : {}),
    ...(method === "client_secret_post" && body.client_secret
      ? { tokenEndpointAuthMethod: method }
      : {}),
    ...(body.timeout_ms !== undefined ? { timeoutMs: body.timeout_ms } : {}),
    ...(body.allow_private_network === false
      ? { allowPrivateNetwork: false }
      : {}),
    allowInsecureEndpoints: true,
    clock,
    tokenStorage: tokens,
    refreshTokenStorage: refreshTokens,
    authRequestStorage: new MemoryAuthRequestStorage({ clock }),
  });
  return { client, tokens, refreshTokens };
}

async function tokenResponse(
  session: Session,
): Promise<Record<string, unknown>> {
  const bundle = await session.tokens.get();
  const refreshToken = await session.refreshTokens.get();
  return {
    access_token: bundle?.accessToken.expose(),
    token_type: bundle?.tokenType,
    ...(bundle?.scope !== undefined ? { scope: bundle.scope } : {}),
    ...(bundle?.idToken !== undefined
      ? { id_token: bundle.idToken.expose() }
      : {}),
    ...(bundle?.accessTokenExpiresAtMs !== undefined
      ? { expires_at: Math.floor(bundle.accessTokenExpiresAtMs / 1000) }
      : {}),
    ...(refreshToken ? { refresh_token: refreshToken.expose() } : {}),
  };
}

function timedOut(error: unknown): boolean {
  for (let cause = error; cause instanceof Error; cause = cause.cause) {
    if (cause.name === "TimeoutError") return true;
  }
  return false;
}

function errorResponse(error: unknown): Response {
  const code =
    isOAuth2Error(error) && !timedOut(error)
      ? (error.extensions.error ?? "client_error")
      : "client_error";
  const description = error instanceof Error ? error.message : String(error);
  return Response.json(
    { error: code, error_description: description },
    { status: 400 },
  );
}

async function run(
  session: Session | undefined,
  clock: ManualClock,
  name: string,
  body: Record<string, unknown>,
): Promise<{ session?: Session; result: unknown }> {
  if (name === "reset") return { result: {} };
  if (name === "configure") {
    return {
      session: configure(body as unknown as ClientConfiguration, clock),
      result: {},
    };
  }
  if (!session) throw new UnsupportedConfigurationError("configure first");
  const { client } = session;
  switch (name) {
    case "authorize": {
      const extra = (body.extra ?? {}) as Record<string, string>;
      const redirect = await client.login({
        ...(typeof body.scope === "string" ? { scope: body.scope } : {}),
        ...(Object.keys(extra).length > 0 ? { extraParams: extra } : {}),
      });
      return { result: { url: redirect.url } };
    }
    case "callback":
      await client.handleAuthorizationCallback(
        new URL(String(body.url)).searchParams,
      );
      return { result: await tokenResponse(session) };
    case "refresh":
      await client.refresh();
      return { result: await tokenResponse(session) };
    case "device_authorize":
      return {
        result: await client.startDeviceAuthorization(
          typeof body.scope === "string" ? { scope: body.scope } : {},
        ),
      };
    case "device_poll":
      await client.pollDeviceToken(String(body.device_code), {
        ...(typeof body.interval === "number"
          ? { intervalSeconds: body.interval }
          : {}),
      });
      return { result: await tokenResponse(session) };
    case "logout":
      await client.logout();
      return {
        result: { cleared: (await session.refreshTokens.get()) === null },
      };
    case "revoke": {
      const hint =
        body.token_type_hint === "refresh_token"
          ? "refresh_token"
          : "access_token";
      const token =
        hint === "refresh_token"
          ? await session.refreshTokens.get()
          : (await session.tokens.get())?.accessToken;
      if (!token) throw new UnsupportedConfigurationError(`no ${hint} held`);
      await client.revoke(token, { tokenTypeHint: hint });
      return { result: {} };
    }
    case "request": {
      const response = await client.fetch(String(body.url), {
        method: typeof body.method === "string" ? body.method : "GET",
        ...(body.body === undefined ? {} : { body: JSON.stringify(body.body) }),
      });
      const text = await response.text();
      let parsed: unknown = text;
      try {
        parsed = text ? JSON.parse(text) : null;
      } catch {
        parsed = text;
      }
      return {
        result: {
          status: response.status,
          headers: Object.fromEntries(response.headers),
          body: parsed,
        },
      };
    }
    default:
      throw new UnsupportedConfigurationError(`no client command ${name}`);
  }
}

/** The client harness as a `fetch` handler. */
export function createClientHarness(): (request: Request) => Promise<Response> {
  let session: Session | undefined;
  let clock = new ManualClock(DEFAULT_CLOCK_SECONDS * 1000);
  return async (request) => {
    const { pathname } = new URL(request.url);
    if (pathname === "/__conformance/info") {
      return Response.json({ language: "typescript", role: "client" });
    }
    if (request.method !== "POST") {
      return Response.json(
        {
          error: "invalid_request",
          error_description: "control requests are POST",
        },
        { status: 405 },
      );
    }
    if (pathname === "/__conformance/clock") {
      let move: unknown;
      try {
        move = await request.json();
      } catch {
        move = undefined;
      }
      const problem = moveClock(clock, move);
      if (problem) {
        return Response.json(
          { error: "invalid_request", error_description: problem },
          { status: 400 },
        );
      }
      return Response.json({ now: Math.floor(clock.now() / 1000) });
    }
    const match = /^\/__conformance\/client\/([a-z_]+)$/.exec(pathname);
    if (!match) return new Response(null, { status: 404 });
    let body: Record<string, unknown>;
    try {
      body = ((await request.json()) ?? {}) as Record<string, unknown>;
    } catch {
      body = {};
    }
    const name = match[1]!;
    try {
      const outcome = await run(session, clock, name, body);
      if (name === "reset") {
        session = undefined;
        clock = new ManualClock(DEFAULT_CLOCK_SECONDS * 1000);
      }
      if (outcome.session) session = outcome.session;
      return Response.json(outcome.result);
    } catch (error) {
      return errorResponse(error);
    }
  };
}

/** Starts the client harness on `127.0.0.1` and resolves with its URL once it accepts connections. */
export async function startClientHarness(
  port = 0,
): Promise<{ url: string; close(): Promise<void> }> {
  const server = serve({
    fetch: createClientHarness(),
    port,
    hostname: "127.0.0.1",
    overrideGlobalObjects: false,
  }) as Server;
  await new Promise<void>((resolve, reject) => {
    server.once("listening", resolve);
    server.once("error", reject);
  });
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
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
  const harness = await startClientHarness(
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
