import { runScenario } from "../../conformance/runner/src/execute.ts";
import { loadScenarioFiles } from "../../conformance/runner/src/scenario.ts";
const target = process.argv[2];
for (const area of ["client-credentials","dpop","introspection","revocation","fixed-answers","authorization-code","resource","oidc","refresh"]) {
  let count = 0;
  for (const file of loadScenarioFiles().filter(f => f.area === area)) {
    for (const scenario of file.scenarios) {
      if (area === "oidc" && !/^oidc\.(prompt|login|max-age|authorize|request-object|request-uri)\./.test(scenario.id)) continue;
      console.log(scenario.id);
      await runScenario(target, file, scenario);
      count++;
    }
  }
  if (!count) throw new Error("No shared scenarios found for " + area);
}
