import { afterAll, beforeAll } from "vitest";

import { loadBffScenarioFiles, runBffScenario } from "./bff.ts";
import { FakeServer } from "./fake-server.ts";
import { bffEntries, loadLedger } from "./ledger.ts";
import { registerScenarios } from "./register.ts";
import { fakeJwks } from "./sign.ts";

const target = process.env.CONFORMANCE_BFF_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --bff-target <url> --lang <name>`.");
}

const files = loadBffScenarioFiles();
const ledger = bffEntries(loadLedger(language));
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

registerScenarios(files, ledger, language, "BFF ", (_file, scenario) => runBffScenario(target, fakes, scenario));
