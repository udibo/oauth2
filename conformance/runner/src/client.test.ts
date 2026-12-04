import { describe, expect, it } from "vitest";

import { parseClientScenarioFile } from "./client.ts";

function file(steps: string): string {
  return `area: client.flow\nscenarios:\n  - id: client.flow.a\n    title: A\n    steps: ${steps}\n`;
}

describe("parseClientScenarioFile", () => {
  it("reads the four step kinds", () => {
    const parsed = parseClientScenarioFile(
      "f.yaml",
      file(
        '[{ fake: { "POST /token": { json: {} } } }, { client: configure, with: { issuer: x } }, { received: "POST /token", expect: { count: 1 } }, { clock: { advance: 1 } }]',
      ),
    );
    expect(parsed.scenarios[0]!.steps).toHaveLength(4);
  });

  it("refuses an area outside client.", () => {
    expect(() =>
      parseClientScenarioFile("f.yaml", "area: token\nscenarios: [{ id: token.a, title: A, steps: [{ client: reset }] }]\n"),
    ).toThrow("starting with client.");
  });

  it("refuses an unknown command, a bare route and expectations on a fake step", () => {
    expect(() => parseClientScenarioFile("f.yaml", file("[{ client: launch }]"))).toThrow("unknown client command launch");
    expect(() => parseClientScenarioFile("f.yaml", file("[{ received: /token }]"))).toThrow('such as "POST /token"');
    expect(() =>
      parseClientScenarioFile("f.yaml", file('[{ fake: { "POST /token": {} }, expect: { count: 1 } }]')),
    ).toThrow("belong to a client or received step");
  });
});
