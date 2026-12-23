// Execute the shared steps unmodified except for the destination of resource requests.
// The public URL in the proof stays on the issuer origin, as behind a reverse proxy.
import { runScenario } from "../../conformance/runner/src/execute.ts";
import { loadScenarioFiles } from "../../conformance/runner/src/scenario.ts";

const [, , issuer, resource] = process.argv;
for (const mode of ["core", "aspnet"]) {
  for (const area of ["resource", "jwt-access-token", "dpop"]) {
    let count = 0;
    for (const file of loadScenarioFiles().filter(f => f.area === area)) {
      for (const scenario of file.scenarios) {
        const copy = structuredClone(scenario);
        let routed = false;
        for (const step of copy.steps) {
          if ("request" in step && step.request.path.startsWith("/__resource")) {
            const url = new URL(step.request.path, resource);
            if (mode === "core") url.searchParams.set("core", "1");
            step.request.path = url.href;
            routed = true;
          }
        }
        if (!routed) continue;
        console.log(mode, scenario.id);
        await runScenario(issuer, file, copy);
        count++;
      }
    }
    if (!count) throw new Error("Missing resource requests for " + area);
  }
}
