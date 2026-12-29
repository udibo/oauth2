/**
 * The TypeScript BFF harness for the language-neutral conformance suite:
 * `HonoBff` over a `DirectClient`, behind the BFF control API
 * `conformance/HARNESS.md` defines. Run it with
 * `node conformance/bff-harness.ts`; it prints `Listening on <url>`.
 *
 * @module
 */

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
import { type RunningHarness, runHarness, serveHarness } from "./serve.ts";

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
export function startBffHarness(port = 0): Promise<RunningHarness> {
  return serveHarness(createBffHarness, port);
}

if (import.meta.main) await runHarness(startBffHarness);
