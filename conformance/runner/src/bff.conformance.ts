import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { loadBffScenarioFiles, runBffScenario } from "./bff.ts";
import { FakeServer } from "./fake-server.ts";
import { bffEntries, loadLedger, staleEntries } from "./ledger.ts";
import { fakeJwks } from "./sign.ts";

const target = process.env.CONFORMANCE_BFF_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --bff-target <url> --lang <name>`.");
}

const files = loadBffScenarioFiles();
const ledger = bffEntries(loadLedger(language));
const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));
const fakes = { issuer: new FakeServer(), upstream: new FakeServer() };

beforeAll(async () => {
  await fakes.issuer.start();
  await fakes.upstream.start();
  fakes.issuer.serveJwks(await fakeJwks());
});

afterAll(async () => {
  await fakes.issuer.close();
  await fakes.upstream.close();
});

describe("the expected-failures ledger", () => {
  it(`lists only BFF scenarios that exist (${language})`, () => {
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
          await runBffScenario(target, fakes, scenario);
        });
      } else {
        it(name, async () => {
          await runBffScenario(target, fakes, scenario);
        });
      }
    }
  });
}
