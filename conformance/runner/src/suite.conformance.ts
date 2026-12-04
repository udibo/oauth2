import { describe, expect, it } from "vitest";

import { runScenario } from "./execute.ts";
import { loadLedger, serverEntries, staleEntries } from "./ledger.ts";
import { loadScenarioFiles } from "./scenario.ts";

const target = process.env.CONFORMANCE_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --target <url> --lang <name>`.");
}

const files = loadScenarioFiles();
const ledger = serverEntries(loadLedger(language));
const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));

describe("the expected-failures ledger", () => {
  it(`lists only scenarios that exist (${language})`, () => {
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
          await runScenario(target, file, scenario);
        });
      } else {
        it(name, async () => {
          await runScenario(target, file, scenario);
        });
      }
    }
  });
}
