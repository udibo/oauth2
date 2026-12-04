import { describe, expect, it } from "vitest";

import { loadClientScenarioFiles, runCrossScenario } from "./client.ts";
import { crossEntries, loadLedger, staleEntries } from "./ledger.ts";

const serverTarget = process.env.CONFORMANCE_TARGET;
const clientTarget = process.env.CONFORMANCE_CLIENT_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!serverTarget || !clientTarget || !language) {
  throw new Error("Run through `pnpm conformance --target <url> --client-target <url> --lang <name>`.");
}

const files = loadClientScenarioFiles(undefined, "cross");
const ledger = crossEntries(loadLedger(language));
const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));

describe("the expected-failures ledger", () => {
  it(`lists only cross scenarios that exist (${language})`, () => {
    expect(staleEntries(ledger, ids)).toEqual([]);
  });
});

for (const file of files) {
  describe(file.area, () => {
    for (const scenario of file.scenarios) {
      const entry = ledger.get(scenario.id);
      const name = `${scenario.id}: ${scenario.title}`;
      if (entry) {
        it.fails(`${name} [expected failure: ${entry.issue}]`, async () => {
          await runCrossScenario(clientTarget, serverTarget, scenario);
        });
      } else {
        it(name, async () => {
          await runCrossScenario(clientTarget, serverTarget, scenario);
        });
      }
    }
  });
}
