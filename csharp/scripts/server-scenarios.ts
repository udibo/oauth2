import { runScenario } from "../../conformance/runner/src/execute.ts";
import { loadScenarioFiles } from "../../conformance/runner/src/scenario.ts";
const target = process.argv[2];
for (const area of ["client-credentials","dpop"]) {
  let count = 0;
  for (const file of loadScenarioFiles().filter(f => f.area === area)) {
    for (const scenario of file.scenarios) {
      // Introspection and refresh will register their cases with the endpoints.
      if (["dpop.token.bound-access-token", "dpop.refresh.bound-to-key"].includes(scenario.id)) continue;
      console.log(scenario.id);
      await runScenario(target, file, scenario);
      count++;
    }
  }
  if (!count) throw new Error("No shared scenarios found for " + area);
}
