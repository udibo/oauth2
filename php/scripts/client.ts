import {createServer} from "node:http";
import {createInterface} from "node:readline";
import {once} from "node:events";
import {loadClientScenarioFiles, runClientScenario} from "../../conformance/runner/src/client.ts";
import {FakeServer} from "../../conformance/runner/src/fake-server.ts";
import {fakeJwks} from "../../conformance/runner/src/sign.ts";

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
const fake = new FakeServer();
try {
  await fake.start();
  fake.serveJwks(await fakeJwks());
  let passed = 0;
  for (const file of loadClientScenarioFiles()) {
    for (const scenario of file.scenarios) {
      try {
        await runClientScenario(url, fake, scenario);
        passed++;
      } catch (error) {
        console.error(scenario.id, String(error).slice(0, 250));
        process.exitCode = 1;
      }
    }
  }
  console.error(passed, "client scenarios passed");
} finally {
  await fake.close();
  if (!target) server.close();
  process.stdin.destroy();
}
