import {createServer} from "node:http";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {loadIdentityScenarioFiles, loadOps, runIdentityScenario} from "../../conformance/runner/src/identity.ts";

// PHPUnit drives the real PSR-7 handler in its coverage process. With a URL
// argument run the same scenarios against a live worker or SQLite harness.
const target = process.argv[2];
const server = createServer();
let url = target;
if (!target) {
  const replies = createInterface({input: process.stdin})[Symbol.asyncIterator]();
  server.on("request", async (request, response) => {
    const chunks = [];
    for await (const chunk of request) chunks.push(chunk);
    process.stdout.write(JSON.stringify([request.method, request.url, Buffer.concat(chunks).toString()]) + "\n");
    const {value, done} = await replies.next();
    if (done) throw Error("PHP handler closed");
    const [status, body] = JSON.parse(value);
    response.writeHead(status, {"content-type":"application/json"});
    response.end(body);
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const address = server.address();
  if (!address || typeof address === "string") throw Error("No test port");
  url = "http://127.0.0.1:" + address.port;
}
try {
  const ops = loadOps();
  const files = loadIdentityScenarioFiles();
  let count = 0;
  for (const area of ["lockout", "service", "canonical", "floor", "defaults", "rate_limit", "mail", "signin_code", "signin_link", "migration", "mfa", "passkeys", "external_oauth2", "external_github", "external_discord", "external_oidc", "external_google"]) {
    const suite = files.find(file => file.area === "identity." + area);
    if (!suite) throw Error("Missing identity suite " + area);
    for (const scenario of suite.scenarios) {
      try {
        await runIdentityScenario(url, scenario, ops);
        count++;
      } catch (cause) {
        throw Error(scenario.id, {cause});
      }
    }
  }
  if (count < 356) throw Error("Identity scenario coverage decreased");
  console.error(count + " identity scenarios passed");
} finally {
  if (!target) {
    server.close();
    process.stdin.destroy();
  }
}
