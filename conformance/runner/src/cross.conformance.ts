import { loadClientScenarioFiles, runCrossScenario } from "./client.ts";
import { crossEntries, loadLedger } from "./ledger.ts";
import { registerScenarios } from "./register.ts";

const serverTarget = process.env.CONFORMANCE_TARGET;
const clientTarget = process.env.CONFORMANCE_CLIENT_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!serverTarget || !clientTarget || !language) {
  throw new Error("Run through `pnpm conformance --target <url> --client-target <url> --lang <name>`.");
}

const files = loadClientScenarioFiles(undefined, "cross");
const ledger = crossEntries(loadLedger(language));

registerScenarios(files, ledger, language, "cross ", (_file, scenario) =>
  runCrossScenario(clientTarget, serverTarget, scenario),
);
