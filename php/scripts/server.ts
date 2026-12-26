import {createServer} from "node:http";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {spawn} from "node:child_process";

const replies = createInterface({input: process.stdin})[Symbol.asyncIterator]();
const server = createServer(async (request, response) => {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  process.stdout.write(JSON.stringify([request.method, request.url, request.headers, Buffer.concat(chunks).toString()]) + "\n");
  const {value, done} = await replies.next();
  if (done) throw Error("PHP handler closed");
  const [status, headers, body] = JSON.parse(value);
  response.writeHead(status, headers);
  response.end(body);
});
server.listen(0, "127.0.0.1");
await once(server, "listening");
try {
  const address = server.address();
  if (!address || typeof address === "string") throw Error("No test port");
  const url = "http://127.0.0.1:" + address.port;
  // Use the same scenario and stale-ledger checks as the live workers.
  // stdout belongs to the PHPUnit request bridge.
  const runner = spawn(process.execPath, [
    "../conformance/runner/src/cli.ts", "--lang", "php", "--target", url,
  ], {stdio: ["ignore", 2, 2]});
  const [status] = await once(runner, "exit");
  if (status !== 0) throw Error("Server conformance failed");
} finally {
  server.close();
  process.stdin.destroy();
}
