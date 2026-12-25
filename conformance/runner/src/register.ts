import { describe, expect, it } from "vitest";

import { type LedgerEntry, staleEntries } from "./ledger.ts";

interface RegisteredFile {
  area: string;
  scenarios: { id: string; title: string }[];
}

export function registerScenarios<File extends RegisteredFile>(
  files: File[],
  ledger: Map<string, LedgerEntry>,
  language: string,
  kind: string,
  run: (file: File, scenario: File["scenarios"][number]) => Promise<void>,
): void {
  const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));

  describe("the expected-failures ledger", () => {
    it(`lists only ${kind}scenarios that exist (${language})`, () => {
      expect(staleEntries(ledger, ids)).toEqual([]);
    });
  });

  for (const file of files) {
    describe(file.area, () => {
      for (const scenario of file.scenarios) {
        const entry = ledger.get(scenario.id);
        const name = `${scenario.id}: ${scenario.title}`;
        if (entry) {
          it.fails(`${name} [expected failure: ${entry.issue}]`, () => run(file, scenario));
        } else {
          it(name, () => run(file, scenario));
        }
      }
    });
  }
}
