import {createServer} from "node:http";
import {createInterface} from "node:readline";
import {once} from "node:events";

/** Serve HTTP through the PHPUnit process: one JSON line per request on stdout, one reply line on stdin. */
export async function startBridge() {
  const replies = createInterface({input: process.stdin})[Symbol.asyncIterator]();
  let pending = Promise.resolve();
  const server = createServer(async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    pending = pending.then(async () => {
      process.stdout.write(JSON.stringify([request.method, request.url, request.headers, Buffer.concat(chunks).toString("base64")]) + "\n");
      const {value, done} = await replies.next();
      if (done) throw Error("PHP handler closed");
      const [status, headers, body] = JSON.parse(value);
      response.writeHead(status, headers);
      response.end(Buffer.from(body, "base64"));
    });
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw Error("No test port");
  return {
    url: "http://127.0.0.1:" + address.port,
    close() {
      server.close();
      process.stdin.destroy();
    },
  };
}
