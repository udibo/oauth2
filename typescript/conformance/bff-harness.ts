/**
 * The TypeScript BFF harness for the language-neutral conformance suite:
 * `HonoBff` over a `DirectClient`, behind the BFF control API
 * `conformance/HARNESS.md` defines. Run it with
 * `node conformance/bff-harness.ts`; it prints `Listening on <url>`.
 *
 * @module
 */
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { serve } from "@hono/node-server";
import { Hono } from "hono";
import { createLocalJWKSet, jwtVerify } from "jose";

import {
  type BackchannelLogoutSubject,
  HonoBff,
} from "../src/adapters/hono/bff/bff.ts";
import {
  EncryptedCookieAuthRequestStorage,
  MemoryAuthRequestStorageFactory,
} from "../src/adapters/hono/bff/auth-request-store.ts";
import {
  EncryptedCookieSessionStore,
  MemorySessionStore,
} from "../src/adapters/hono/bff/session-store.ts";
import { DirectClient } from "../src/client/direct-client.ts";
import { ManualClock } from "../src/testing/clock.ts";
import { DEFAULT_CLOCK_SECONDS, moveClock } from "./clock.ts";

/** The body of `POST /__conformance/bff/configure`. */
export interface BffConfiguration {
  issuer: string;
  client_id: string;
  client_secret?: string;
  scope?: string;
  origin?: string;
  api_prefix?: string;
  api_upstream?: string;
  default_return_to?: string;
  refresh_skew_seconds?: number;
  cookie?: { same_site?: "Lax" | "Strict" | "None"; secure?: boolean };
  csrf?: { enabled?: boolean };
  session_store?: "memory" | "cookie";
  rp_initiated_logout?: boolean;
  backchannel_logout?: { max_body_bytes?: number };
}

const KEYS: Record<string, readonly string[]> = {
  "": [
    "issuer",
    "client_id",
    "client_secret",
    "scope",
    "origin",
    "api_prefix",
    "api_upstream",
    "default_return_to",
    "refresh_skew_seconds",
    "cookie",
    "csrf",
    "session_store",
    "rp_initiated_logout",
    "backchannel_logout",
  ],
  cookie: ["same_site", "secure"],
  csrf: ["enabled"],
  backchannel_logout: ["max_body_bytes"],
};

const BACKCHANNEL_LOGOUT_EVENT =
  "http://schemas.openid.net/event/backchannel-logout";

function logoutTokenVerifier(
  client: DirectClient,
  issuer: string,
  clientId: string,
  clock: ManualClock,
): (logoutToken: string) => Promise<BackchannelLogoutSubject | null> {
  return async (logoutToken) => {
    const metadata = await client.discover();
    if (!metadata.jwks_uri) return null;
    const jwks = await (await fetch(metadata.jwks_uri)).json();
    const { payload } = await jwtVerify(logoutToken, createLocalJWKSet(jwks), {
      issuer,
      audience: clientId,
      currentDate: new Date(clock.now()),
      requiredClaims: ["iat", "exp", "events"],
    });
    const events = payload.events;
    if (
      typeof events !== "object" ||
      events === null ||
      Array.isArray(events) ||
      !(BACKCHANNEL_LOGOUT_EVENT in events) ||
      "nonce" in payload
    ) {
      return null;
    }
    const sid = typeof payload.sid === "string" ? payload.sid : undefined;
    return {
      ...(payload.sub !== undefined ? { sub: payload.sub } : {}),
      ...(sid !== undefined ? { sid } : {}),
    };
  };
}

const COOKIE_SECRET = "conformance-bff-cookie-secret-0123456789abcdef";

function unknownKey(body: Record<string, unknown>): string | undefined {
  for (const [scope, allowed] of Object.entries(KEYS)) {
    const value = scope ? body[scope] : body;
    if (value === undefined) continue;
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      return `${scope} must be an object`;
    }
    for (const key of Object.keys(value)) {
      if (!allowed.includes(key))
        return `unknown field ${scope ? `${scope}.` : ""}${key}`;
    }
  }
  return undefined;
}

function invalid(description: string): Response {
  return Response.json(
    { error: "invalid_request", error_description: description },
    { status: 400 },
  );
}

function build(
  body: BffConfiguration,
  listening: string,
  clock: ManualClock,
): (request: Request) => Response | Promise<Response> {
  const problem = unknownKey(body as unknown as Record<string, unknown>);
  if (problem) throw new TypeError(problem);
  if (typeof body.issuer !== "string" || typeof body.client_id !== "string") {
    throw new TypeError("issuer and client_id are required");
  }
  const origin =
    body.origin === undefined ? listening : new URL(body.origin).origin;
  const sessionStore = body.session_store ?? "memory";
  if (sessionStore !== "memory" && sessionStore !== "cookie") {
    throw new TypeError(
      `session_store ${String(sessionStore)} is not memory or cookie`,
    );
  }
  const client = new DirectClient({
    issuer: body.issuer,
    clientId: body.client_id,
    ...(body.client_secret ? { clientSecret: body.client_secret } : {}),
    redirectUri: `${origin}/auth/callback`,
    allowInsecureEndpoints: true,
    clock,
  });
  const bff = new HonoBff({
    client,
    ...(sessionStore === "cookie"
      ? {
          sessionStore: new EncryptedCookieSessionStore({
            secret: COOKIE_SECRET,
            keyContext: origin,
            clock,
          }),
          authRequestStorage: new EncryptedCookieAuthRequestStorage({
            secret: COOKIE_SECRET,
            keyContext: origin,
            clock,
          }),
        }
      : {
          sessionStore: new MemorySessionStore({ clock }),
          authRequestStorage: new MemoryAuthRequestStorageFactory({ clock }),
        }),
    clock,
    ...(body.scope !== undefined ? { scope: body.scope } : {}),
    ...(body.default_return_to !== undefined
      ? { defaultReturnTo: body.default_return_to }
      : {}),
    ...(body.refresh_skew_seconds !== undefined
      ? { refreshSkewSeconds: body.refresh_skew_seconds }
      : {}),
    cookie: {
      ...(body.cookie?.secure !== undefined
        ? { secure: body.cookie.secure }
        : {}),
      ...(body.cookie?.same_site ? { sameSite: body.cookie.same_site } : {}),
    },
    ...(body.rp_initiated_logout !== undefined
      ? { rpInitiatedLogout: body.rp_initiated_logout }
      : {}),
    ...(body.csrf?.enabled !== undefined
      ? { csrf: { enabled: body.csrf.enabled } }
      : {}),
    ...(body.backchannel_logout
      ? {
          backchannelLogout: {
            verifyLogoutToken: logoutTokenVerifier(
              client,
              body.issuer,
              body.client_id,
              clock,
            ),
            ...(body.backchannel_logout.max_body_bytes !== undefined
              ? { maxBodyBytes: body.backchannel_logout.max_body_bytes }
              : {}),
          },
        }
      : {}),
  });
  const app = new Hono();
  app.route("/auth", bff.routes());
  if (body.api_upstream !== undefined) {
    const prefix = (body.api_prefix ?? "/api").replace(/\/+$/, "");
    app.all(
      `${prefix}/*`,
      bff.proxy(body.api_upstream, { stripPrefix: prefix }),
    );
  }
  return (request) => app.fetch(request);
}

/** The BFF harness as a `fetch` handler; `origin` is where it is served. */
export function createBffHarness(
  origin: () => string,
): (request: Request) => Promise<Response> {
  let clock = new ManualClock(DEFAULT_CLOCK_SECONDS * 1000);
  let handle: ((request: Request) => Response | Promise<Response>) | undefined;
  return async (request) => {
    const { pathname } = new URL(request.url);
    if (pathname === "/__conformance/info") {
      return Response.json({ language: "typescript", role: "bff" });
    }
    if (pathname.startsWith("/__conformance/")) {
      if (request.method !== "POST") {
        return Response.json(
          {
            error: "invalid_request",
            error_description: "control requests are POST",
          },
          { status: 405 },
        );
      }
      let body: unknown;
      try {
        body = await request.json();
      } catch {
        body = undefined;
      }
      switch (pathname) {
        case "/__conformance/clock": {
          const problem = moveClock(clock, body);
          if (problem) return invalid(problem);
          return Response.json({ now: Math.floor(clock.now() / 1000) });
        }
        case "/__conformance/bff/reset":
          clock = new ManualClock(DEFAULT_CLOCK_SECONDS * 1000);
          handle = undefined;
          return new Response(null, { status: 204 });
        case "/__conformance/bff/configure":
          try {
            handle = build((body ?? {}) as BffConfiguration, origin(), clock);
          } catch (error) {
            return invalid(
              error instanceof Error ? error.message : String(error),
            );
          }
          return new Response(null, { status: 204 });
        default:
          return new Response(null, { status: 404 });
      }
    }
    if (!handle) return Response.json({ error: "not_seeded" }, { status: 503 });
    return await handle(request);
  };
}

/** Starts the BFF harness on `127.0.0.1` and resolves with its URL once it accepts connections. */
export async function startBffHarness(
  port = 0,
): Promise<{ url: string; close(): Promise<void> }> {
  let url = "";
  const server = serve({
    fetch: createBffHarness(() => url),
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
  const harness = await startBffHarness(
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
