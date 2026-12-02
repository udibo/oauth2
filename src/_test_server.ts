import { request as httpRequest, type Server } from "node:http";
import { type AddressInfo, connect } from "node:net";
import { serve as serveNode } from "@hono/node-server";

/** An HTTP server bound to an ephemeral loopback port for one test. */
export interface TestServer extends AsyncDisposable {
  readonly hostname: string;
  readonly port: number;
  /** `http://<hostname>:<port>`, with no trailing slash. */
  readonly origin: string;
  /** Closes the listener and every open connection. */
  shutdown(): Promise<void>;
}

/**
 * Starts `handler` on an ephemeral port of `hostname` and resolves once it
 * accepts connections. Declare it with `await using`, or call `shutdown()`
 * in a `finally`, so no socket outlives the test.
 */
export async function serve(
  handler: (request: Request) => Response | Promise<Response>,
  hostname = "127.0.0.1",
): Promise<TestServer> {
  const server = serveNode({
    fetch: handler,
    port: 0,
    hostname,
    overrideGlobalObjects: false,
  }) as Server;
  if (!server.listening) {
    await new Promise<void>((resolve, reject) => {
      server.once("listening", resolve);
      server.once("error", reject);
    });
  }
  const { port } = server.address() as AddressInfo;
  let closed: Promise<void> | undefined;
  const shutdown = (): Promise<void> => {
    closed ??= new Promise<void>((resolve, reject) => {
      server.close((error) => (error ? reject(error) : resolve()));
      server.closeAllConnections();
    });
    return closed;
  };
  return {
    hostname,
    port,
    origin: `http://${hostname}:${port}`,
    shutdown,
    [Symbol.asyncDispose]: shutdown,
  };
}

/**
 * Sends `target` verbatim as the request target to the server at `origin`,
 * with `Host` naming `origin`, so a test can send an absolute-form target.
 */
export function requestTarget(
  origin: string,
  target: string,
  init: { method?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const request = httpRequest(
      `${origin}/`,
      { method: init.method ?? "GET", path: target, headers: init.headers },
      (response) => {
        let body = "";
        response.setEncoding("utf8");
        response.on("data", (chunk: string) => (body += chunk));
        response.on("end", () =>
          resolve({ status: response.statusCode ?? 0, body }),
        );
      },
    );
    request.on("error", reject);
    request.end();
  });
}

/**
 * Sends an HTTP/1.0 request whose only headers are `headers`, so a test can
 * send a request target with no `Host` header, which HTTP/1.0 permits. The
 * socket stays open for writing until the server closes it, since a
 * half-closed socket is torn down before an asynchronous handler answers.
 */
export async function requestTargetHttp10(
  origin: string,
  target: string,
  init: { method?: string; headers?: Record<string, string> } = {},
): Promise<{ status: number; body: string }> {
  const { hostname, port } = new URL(origin);
  const socket = connect(Number(port), hostname);
  const headerLines = Object.entries(init.headers ?? {})
    .map(([name, value]) => `${name}: ${value}\r\n`)
    .join("");
  socket.write(
    `${init.method ?? "GET"} ${target} HTTP/1.0\r\n${headerLines}\r\n`,
  );
  let response = "";
  for await (const chunk of socket) response += String(chunk);
  const [head, ...rest] = response.split("\r\n\r\n");
  return {
    status: Number(head.split(" ", 2)[1]),
    body: rest.join("\r\n\r\n"),
  };
}
