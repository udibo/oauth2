import { createServer, type IncomingMessage, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { collectParams, type Params } from "./params.ts";

/** A response the fake authorization server sends for a scripted route. */
export interface ScriptedResponse {
  status?: number;
  headers?: Record<string, string>;
  json?: unknown;
  text?: string;
  /** Milliseconds to wait before answering, for timeout scenarios. */
  delay_ms?: number;
  /** Holds the answer until a `release` step names this hold. */
  hold?: string;
  /** Drops the connection without answering. */
  drop?: boolean;
}

/** A request the fake server received, as scenarios read it. */
export interface ReceivedRequest {
  method: string;
  path: string;
  query: Params;
  headers: Record<string, string>;
  form: Params;
  body: string;
  /** Arrival order across every fake server in the process. */
  seq: number;
}

let arrivals = 0;

async function readBody(request: IncomingMessage): Promise<string> {
  let body = "";
  for await (const chunk of request) body += String(chunk);
  return body;
}

/** The metadata the fake server publishes for itself at both discovery paths. */
export function fakeMetadata(issuer: string): Record<string, unknown> {
  return {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    revocation_endpoint: `${issuer}/revoke`,
    introspection_endpoint: `${issuer}/introspect`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    device_authorization_endpoint: `${issuer}/device_authorization`,
    response_types_supported: ["code"],
    grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
    code_challenge_methods_supported: ["S256"],
    token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
    authorization_response_iss_parameter_supported: true,
    dpop_signing_alg_values_supported: ["ES256"],
  };
}

/**
 * A scriptable authorization server for client scenarios. It records every
 * request and answers each route (`"POST /token"`) from its script, one
 * response per request with the last one repeating. Discovery answers with
 * {@link fakeMetadata} unless scripted; anything else unscripted is a 404.
 */
export class FakeServer {
  readonly #server: Server;
  #script = new Map<string, ScriptedResponse[]>();
  #received: (ReceivedRequest & { route: string })[] = [];
  #holds = new Map<string, (() => void)[]>();
  #released = new Set<string>();
  #arrivals: (() => void)[] = [];
  #jwks: unknown;
  #metadata: Record<string, unknown> = {};
  url = "";

  constructor() {
    this.#server = createServer((request, response) => {
      void this.#handle(request).then(async ({ status, headers, body, delay, hold, drop }) => {
        if (hold !== undefined) await this.#wait(hold);
        const send = (): void => {
          if (response.destroyed) return;
          if (drop) {
            response.socket?.destroy();
            return;
          }
          response.writeHead(status, headers).end(body);
        };
        if (delay > 0) setTimeout(send, delay).unref();
        else send();
      });
    });
  }

  async #handle(request: IncomingMessage): Promise<{
    status: number;
    headers: Record<string, string>;
    body: string;
    delay: number;
    hold?: string;
    drop?: boolean;
  }> {
    const url = new URL(request.url ?? "/", this.url);
    const body = await readBody(request);
    const headers: Record<string, string> = {};
    for (const [key, value] of Object.entries(request.headers)) {
      if (typeof value === "string") headers[key] = value;
    }
    const isForm = (headers["content-type"] ?? "").startsWith("application/x-www-form-urlencoded");
    const route = `${request.method} ${url.pathname}`;
    this.#received.push({
      route,
      method: request.method ?? "GET",
      path: url.pathname,
      query: collectParams(url.searchParams),
      headers,
      form: isForm ? collectParams(new URLSearchParams(body)) : {},
      body,
      seq: ++arrivals,
    });
    for (const notify of this.#arrivals.splice(0)) notify();
    const queue = this.#script.get(route);
    const scripted = queue && queue.length > 1 ? queue.shift() : queue?.[0];
    if (scripted) {
      const json = scripted.json === undefined ? undefined : JSON.stringify(scripted.json);
      return {
        status: scripted.status ?? 200,
        headers: {
          ...(json === undefined ? {} : { "content-type": "application/json" }),
          ...scripted.headers,
        },
        body: json ?? scripted.text ?? "",
        delay: scripted.delay_ms ?? 0,
        ...(scripted.hold === undefined ? {} : { hold: scripted.hold }),
        ...(scripted.drop ? { drop: true } : {}),
      };
    }
    if (request.method === "GET" && url.pathname === "/jwks" && this.#jwks !== undefined) {
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify(this.#jwks),
        delay: 0,
      };
    }
    if (
      request.method === "GET" &&
      (url.pathname === "/.well-known/oauth-authorization-server" ||
        url.pathname === "/.well-known/openid-configuration")
    ) {
      return {
        status: 200,
        headers: { "content-type": "application/json" },
        body: JSON.stringify(
          Object.fromEntries(
            Object.entries({ ...fakeMetadata(this.url), ...this.#metadata }).filter(([, value]) => value !== null),
          ),
        ),
        delay: 0,
      };
    }
    return { status: 404, headers: {}, body: "", delay: 0 };
  }

  /** Listens on `127.0.0.1` at a free port and sets {@link url}. */
  async start(): Promise<void> {
    await new Promise<void>((resolve) => this.#server.listen(0, "127.0.0.1", resolve));
    this.url = `http://127.0.0.1:${(this.#server.address() as AddressInfo).port}`;
  }

  /** Replaces the responses for each route named in `routes`. */
  script(routes: Record<string, ScriptedResponse | ScriptedResponse[]>): void {
    for (const [route, responses] of Object.entries(routes)) {
      this.#script.set(route, Array.isArray(responses) ? [...responses] : [responses]);
    }
  }

  /** The requests received on `route`, oldest first. */
  received(route: string): ReceivedRequest[] {
    return this.#received
      .filter((entry) => entry.route === route)
      .map(({ route: _route, ...request }) => request);
  }

  /** Every request received, oldest first. */
  all(): ReceivedRequest[] {
    return this.#received.map(({ route: _route, ...request }) => request);
  }

  /** Merges `patch` into the discovery document until {@link reset}; a `null` member removes it. */
  patchMetadata(patch: Record<string, unknown>): void {
    this.#metadata = { ...this.#metadata, ...patch };
  }

  /** Serves `jwks` at `GET /jwks` unless a script answers that route. */
  serveJwks(jwks: unknown): void {
    this.#jwks = jwks;
  }

  #wait(hold: string): Promise<void> {
    if (this.#released.has(hold)) return Promise.resolve();
    return new Promise((resolve) => {
      const waiting = this.#holds.get(hold) ?? [];
      waiting.push(resolve);
      this.#holds.set(hold, waiting);
    });
  }

  /** Lets every response held under `hold` go, and any that arrive later. */
  release(hold: string): void {
    this.#released.add(hold);
    for (const resume of this.#holds.get(hold) ?? []) resume();
    this.#holds.delete(hold);
  }

  /** Resolves once `route` has received at least `count` requests; rejects after `timeoutMs`. */
  async waitForRequests(route: string, count: number, timeoutMs = 5000): Promise<void> {
    const deadline = Date.now() + timeoutMs;
    while (this.received(route).length < count) {
      const remaining = deadline - Date.now();
      if (remaining <= 0) {
        throw new Error(`${route} received ${this.received(route).length} requests, expected ${count}`);
      }
      await new Promise<void>((resolve) => {
        const timer = setTimeout(resolve, remaining);
        this.#arrivals.push(() => {
          clearTimeout(timer);
          resolve();
        });
      });
    }
  }

  /** Forgets the script and the recorded requests, and lets held responses go. */
  reset(): void {
    this.#script.clear();
    this.#received = [];
    for (const hold of [...this.#holds.keys()]) this.release(hold);
    this.#released.clear();
    this.#metadata = {};
  }

  /** Stops listening and drops open connections. */
  async close(): Promise<void> {
    await new Promise<void>((resolve) => {
      this.#server.close(() => resolve());
      this.#server.closeAllConnections();
    });
  }
}
