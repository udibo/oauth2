import { loadIdentityScenarioFiles, loadOps, runIdentityScenario, scenarioOps } from "../../conformance/runner/src/identity.ts";
const target = process.argv[2];
const ops = loadOps();
const info = await (await fetch(new URL("/__conformance/info", target))).json();
const supported = new Set(info.ops);
let count = 0;
for (const file of loadIdentityScenarioFiles()) {
  for (const scenario of file.scenarios) {
    if (![...scenarioOps(scenario)].every(op => supported.has(op))) continue;
    if (!/^identity\.(external_apple|external_google|external_oidc|external_github|external_discord|external_oauth2|mfa|lockout|rate_limit|canonical|floor|service|migration|defaults|mail|signin_link|signin_code)\./.test(scenario.id)) continue;
    console.log(scenario.id);
    await runIdentityScenario(target,scenario,ops);
    count++;
  }
}
if (count < 340) throw Error("Missing identity coverage: " + count);
