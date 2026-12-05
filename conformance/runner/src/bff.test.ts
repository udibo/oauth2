import { describe, expect, it } from "vitest";

import { parseBffScenarioFile } from "./bff.ts";
import { loadClientScenarioFiles } from "./client.ts";

function file(steps: string): string {
  return `area: bff.flow\nscenarios:\n  - id: bff.flow.a\n    title: A\n    steps: ${steps}\n`;
}

describe("parseBffScenarioFile", () => {
  it("reads browser, follow, fake, wait, release and parallel steps", () => {
    const parsed = parseBffScenarioFile(
      "f.yaml",
      file(
        '[{ fake: { "POST /token": { hold: t } } }, { browser: "GET /auth/login", initiator: cross-site, expect: { status: 302 } }, { follow: true }, { parallel: [{ browser: "GET /api/a", kind: fetch }, { browser: "GET /api/b", kind: fetch }] }, { wait: { route: "POST /token", count: 1 } }, { release: t }]',
      ),
    );
    expect(parsed.scenarios[0]!.steps).toHaveLength(6);
  });

  it("refuses an area outside bff., a bare path, an unknown initiator and request keys on a fake step", () => {
    expect(() =>
      parseBffScenarioFile("f.yaml", "area: client.x\nscenarios: [{ id: client.x.a, title: A, steps: [{ follow: true }] }]\n"),
    ).toThrow("starting with bff.");
    expect(() => parseBffScenarioFile("f.yaml", file('[{ browser: "/auth/login" }]'))).toThrow("a method and a path");
    expect(() => parseBffScenarioFile("f.yaml", file('[{ browser: "GET /", initiator: iframe }]'))).toThrow("initiator");
    expect(() => parseBffScenarioFile("f.yaml", file('[{ fake: {}, headers: { a: b } }]'))).toThrow("belong to a browser step");
  });

  it("refuses nested parallel groups", () => {
    expect(() =>
      parseBffScenarioFile(
        "f.yaml",
        file('[{ parallel: [{ parallel: [{ follow: true }, { follow: true }] }, { follow: true }] }]'),
      ),
    ).toThrow("do not nest");
  });
});

describe("the client scenario files", () => {
  it("still validate without the BFF step kinds", () => {
    expect(loadClientScenarioFiles().length).toBeGreaterThan(0);
    expect(() =>
      parseBffScenarioFile("f.yaml", file('[{ client: configure }]')),
    ).toThrow("exactly one of");
  });
});
