import { loadIdentityScenarioFiles, loadOps, runIdentityScenario, scenarioOps } from "../../conformance/runner/src/identity.ts";
const target = process.argv[2];
const ops = loadOps();
const info = await (await fetch(new URL("/__conformance/info", target))).json();
const supported = new Set(info.ops);
let count = 0;
for (const file of loadIdentityScenarioFiles()) {
  for (const scenario of file.scenarios) {
    if (![...scenarioOps(scenario)].every(op => supported.has(op))) continue;
    if (!scenario.id.startsWith("identity.lockout.") && !scenario.id.startsWith("identity.rate_limit.")) continue;
    console.log(scenario.id);
    await runIdentityScenario(target,scenario,ops);
    count++;
  }
}
if (count < 39) throw Error("Missing lockout or rate coverage: " + count);
