import {checkExcludedFailure, loadExclusions, loadIdentityScenarioFiles, loadOps, runIdentityScenario} from "../../conformance/runner/src/identity.ts";
import {startBridge} from "./_bridge.ts";

// PHPUnit drives the real PSR-7 handler in its coverage process. With a URL
// argument run the same scenarios against a live worker or SQLite harness.
const bridge = process.argv[2] ? undefined : await startBridge();
const url = bridge?.url ?? process.argv[2];
try {
  const ops = loadOps();
  const files = loadIdentityScenarioFiles();
  const exclusions = loadExclusions("php");
  let count = 0;
  for (const suite of files) {
    for (const scenario of suite.scenarios) {
      const exclusion = exclusions.get(scenario.id);
      try {
        await runIdentityScenario(url, scenario, ops);
      } catch (cause) {
        if (!exclusion) throw Error(scenario.id, {cause});
        checkExcludedFailure(exclusion, cause);
        exclusions.delete(scenario.id);
        continue;
      }
      if (exclusion) throw Error(scenario.id + " passes, so its exclusion is stale");
      count++;
    }
  }
  if (exclusions.size) throw Error("Unknown identity exclusions: " + [...exclusions.keys()].join(", "));
  if (count < 370) throw Error("Identity scenario coverage decreased");
  console.error(count + " identity scenarios passed");
} finally {
  bridge?.close();
}
