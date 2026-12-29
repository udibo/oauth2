/**
 * How the Hono-served conformance harnesses start, stop and run from the
 * command line, per `conformance/HARNESS.md`.
 *
 * @module
 */
import type { Server } from "node:http";
import type { AddressInfo } from "node:net";

import { serve } from "@hono/node-server";

/** A harness listening on a loopback port. */
export interface RunningHarness {
  url: string;
  close(): Promise<void>;
}

/** Serves the handler `create` returns; `create` gets the served origin's getter. */
export async function serveHarness(
  create: (origin: () => string) => (request: Request) => Promise<Response>,
  port: number,
): Promise<RunningHarness> {
  let url = "";
  const server = serve({
    fetch: create(() => url),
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

/** Runs a harness as a program: `--port <port>` and `--exit-with-stdin`. */
export async function runHarness(
  start: (port: number) => Promise<RunningHarness>,
): Promise<void> {
  const index = process.argv.indexOf("--port");
  const harness = await start(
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
