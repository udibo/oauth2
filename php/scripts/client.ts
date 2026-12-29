import {loadClientScenarioFiles, runClientScenario} from "../../conformance/runner/src/client.ts";
import {FakeServer} from "../../conformance/runner/src/fake-server.ts";
import {fakeJwks} from "../../conformance/runner/src/sign.ts";
import {startBridge} from "./_bridge.ts";

const bridge = await startBridge();
const fake = new FakeServer();
try {
  await fake.start();
  fake.serveJwks(await fakeJwks());
  let passed = 0;
  for (const file of loadClientScenarioFiles()) {
    for (const scenario of file.scenarios) {
      try {
        await runClientScenario(bridge.url, fake, scenario);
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
  bridge.close();
}
