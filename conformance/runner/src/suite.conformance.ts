import { runScenario } from "./execute.ts";
import { loadLedger, serverEntries } from "./ledger.ts";
import { registerScenarios } from "./register.ts";
import { loadScenarioFiles } from "./scenario.ts";

const target = process.env.CONFORMANCE_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --target <url> --lang <name>`.");
}

const files = loadScenarioFiles();
const ledger = serverEntries(loadLedger(language));

registerScenarios(files, ledger, language, "", (file, scenario) => runScenario(target, file, scenario));
