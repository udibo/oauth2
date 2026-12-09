import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { loadClientScenarioFiles, runClientScenario } from "./client.ts";
import { FakeServer } from "./fake-server.ts";
import { clientEntries, loadLedger, staleEntries } from "./ledger.ts";
import { fakeJwks } from "./sign.ts";

const target = process.env.CONFORMANCE_CLIENT_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --client-target <url> --lang <name>`.");
}

const files = loadClientScenarioFiles();
const ledger = clientEntries(loadLedger(language));
const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));
const fake = new FakeServer();

beforeAll(async () => {
  await fake.start();
  fake.serveJwks(await fakeJwks());
});

afterAll(async () => {
  await fake.close();
});

describe("the expected-failures ledger", () => {
  it(`lists only client scenarios that exist (${language})`, () => {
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
          await runClientScenario(target, fake, scenario);
        });
      } else {
        it(name, async () => {
          await runClientScenario(target, fake, scenario);
        });
      }
    }
  });
}
