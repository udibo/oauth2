/** Shared BFF harness configuration and control endpoints. @module */
import type { BffOptions } from "../src/adapters/_shared/bff/bff.ts";
import {
  EncryptedCookieSessionStore,
  MemorySessionStore,
} from "../src/adapters/_shared/bff/session-store.ts";
import { DirectClient } from "../src/client/direct-client.ts";
import { MemoryDpopReplayStore } from "../src/server/dpop.ts";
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
  backchannel_logout?: { max_body_bytes?: number; replay?: boolean };
  resolve_user?: { sub?: string };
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
    "resolve_user",
  ],
  cookie: ["same_site", "secure"],
  csrf: ["enabled"],
  backchannel_logout: ["max_body_bytes", "replay"],
  resolve_user: ["sub"],
};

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

export interface Configuration {
  cookie?: { secret: string; keyContext: string; clock: ManualClock };
  options: Omit<
    BffOptions<never>,
    "authRequestStorage" | "resolveOrigin" | "onCallbackError"
  > & { clock: ManualClock };
}
function configure(
  body: BffConfiguration,
  listening: string,
  clock: ManualClock,
): Configuration {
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
  const resolvedSub = body.resolve_user?.sub;
  if (
    body.resolve_user !== undefined &&
    (typeof resolvedSub !== "string" || resolvedSub === "")
  ) {
    throw new TypeError("resolve_user.sub must be a non-empty string");
  }
  const client = new DirectClient({
    issuer: body.issuer,
    clientId: body.client_id,
    ...(body.client_secret ? { clientSecret: body.client_secret } : {}),
    redirectUri: `${origin}/auth/callback`,
    allowInsecureEndpoints: true,
    clock,
  });
  const cookie =
    sessionStore === "cookie"
      ? { secret: COOKIE_SECRET, keyContext: origin, clock }
      : undefined;
  return {
    cookie,
    options: {
      sessionStore: cookie
        ? new EncryptedCookieSessionStore(cookie)
        : new MemorySessionStore({ clock }),
      client,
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
      ...(resolvedSub !== undefined
        ? { resolveUser: () => ({ sub: resolvedSub }) }
        : {}),
      ...(body.backchannel_logout
        ? {
            backchannelLogout: {
              ...(body.backchannel_logout.max_body_bytes !== undefined
                ? { maxBodyBytes: body.backchannel_logout.max_body_bytes }
                : {}),
              ...(body.backchannel_logout.replay === true
                ? { replayStore: new MemoryDpopReplayStore({ clock }) }
                : {}),
            },
          }
        : {}),
    },
  };
}

/** Shared control plane. Application traffic goes directly to the selected adapter. */
export function createControl(
  origin: () => string,
  install: (config: Configuration, body: BffConfiguration) => void,
  reset: () => void,
): (request: Request) => Promise<Response> {
  let clock = new ManualClock(DEFAULT_CLOCK_SECONDS * 1000);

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
          reset();
          return new Response(null, { status: 204 });
        case "/__conformance/bff/configure":
          try {
            const config = (body ?? {}) as BffConfiguration;
            install(configure(config, origin(), clock), config);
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
    return new Response(null, { status: 404 });
  };
}
