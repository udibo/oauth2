import { afterAll, beforeAll } from "vitest";

import { loadClientScenarioFiles, runClientScenario } from "./client.ts";
import { FakeServer } from "./fake-server.ts";
import { clientEntries, loadLedger } from "./ledger.ts";
import { registerScenarios } from "./register.ts";
import { fakeJwks } from "./sign.ts";

const target = process.env.CONFORMANCE_CLIENT_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --client-target <url> --lang <name>`.");
}

const files = loadClientScenarioFiles();
const ledger = clientEntries(loadLedger(language));
const fake = new FakeServer();

beforeAll(async () => {
  await fake.start();
  fake.serveJwks(await fakeJwks());
});

afterAll(async () => {
  await fake.close();
});

registerScenarios(files, ledger, language, "client ", (_file, scenario) => runClientScenario(target, fake, scenario));
