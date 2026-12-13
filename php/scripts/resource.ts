import {createServer} from "node:http";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {loadScenarioFiles} from "../../conformance/runner/src/scenario.ts";
import {runScenario} from "../../conformance/runner/src/execute.ts";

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
  const file = loadScenarioFiles().find(file => file.area === "resource");
  if (!file) throw Error("Missing resource suite");
  for (const id of ["resource.bearer.missing-token-challenge", "resource.bearer.invalid-token-challenge"]) {
    const scenario = file.scenarios.find(row => row.id === id);
    if (!scenario) throw Error("Missing " + id);
    await runScenario(url, file, scenario);
  }
} finally {
  server.close();
  process.stdin.destroy();
}
