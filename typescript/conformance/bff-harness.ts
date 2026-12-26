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

import { HonoBff } from "../src/adapters/hono/bff/bff.ts";
import {
  EncryptedCookieAuthRequestStorage,
  MemoryAuthRequestStorageFactory,
} from "../src/adapters/hono/bff/auth-request-store.ts";
import {
  createControl,
  type Configuration,
  type BffConfiguration,
} from "./bff-control.ts";
export type { BffConfiguration } from "./bff-control.ts";

function build(
  { options, cookie }: Configuration,
  body: BffConfiguration,
): (request: Request) => Response | Promise<Response> {
  const bff = new HonoBff({
    ...options,
    authRequestStorage: cookie
      ? new EncryptedCookieAuthRequestStorage(cookie)
      : new MemoryAuthRequestStorageFactory({ clock: options.clock }),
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
  let handle: ReturnType<typeof build> | undefined;
  const control = createControl(
    origin,
    (config, body) => {
      handle = build(config, body);
    },
    () => {
      handle = undefined;
    },
  );
  return async (request) => {
    if (new URL(request.url).pathname.startsWith("/__conformance/"))
      return control(request);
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
