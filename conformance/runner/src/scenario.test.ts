import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { loadScenarioFiles, mergeSeed, parseScenarioFile } from "./scenario.ts";

const seed = { clients: [] };

function file(body: string): string {
  return `area: token\nseed: { clients: [] }\n${body}`;
}

describe("parseScenarioFile", () => {
  it("reads a valid file", () => {
    const parsed = parseScenarioFile(
      "token.yaml",
      file("scenarios:\n  - id: token.a\n    title: A\n    steps:\n      - request: { path: /token }\n        expect: { status: 400 }\n"),
    );
    expect(parsed.area).toBe("token");
    expect(parsed.seed).toEqual(seed);
    expect(parsed.scenarios[0]!.steps[0]!.expect).toEqual({ status: 400 });
  });

  it("refuses an id outside the file's area", () => {
    expect(() =>
      parseScenarioFile("t.yaml", file("scenarios:\n  - id: other.a\n    title: A\n    steps: [{ clock: { advance: 1 } }]\n")),
    ).toThrow('must start with the area "token."');
  });

  it("refuses a step with two kinds or an unknown key", () => {
    expect(() =>
      parseScenarioFile("t.yaml", file("scenarios:\n  - id: token.a\n    title: A\n    steps: [{ clock: { advance: 1 }, login: { user: null } }]\n")),
    ).toThrow("exactly one of");
    expect(() =>
      parseScenarioFile("t.yaml", file("scenarios:\n  - id: token.a\n    title: A\n    steps: [{ request: { path: / }, skip: true }]\n")),
    ).toThrow('unknown step key "skip"');
  });

  it("refuses expectations on a step that sends no request", () => {
    expect(() =>
      parseScenarioFile("t.yaml", file("scenarios:\n  - id: token.a\n    title: A\n    steps: [{ clock: { advance: 1 }, expect: { status: 200 } }]\n")),
    ).toThrow("belong to a request step");
  });
});

describe("loadScenarioFiles", () => {
  const root = mkdtempSync(join(tmpdir(), "scenarios-"));
  afterAll(() => rmSync(root, { recursive: true, force: true }));

  it("refuses an id used by two files", () => {
    mkdirSync(join(root, "scenarios"), { recursive: true });
    const body = file("scenarios:\n  - id: token.a\n    title: A\n    steps: [{ clock: { advance: 1 } }]\n");
    writeFileSync(join(root, "scenarios", "a.yaml"), body);
    writeFileSync(join(root, "scenarios", "b.yaml"), body);
    expect(() => loadScenarioFiles(root)).toThrow("id token.a is also used in scenarios/a.yaml");
  });
});

describe("mergeSeed", () => {
  it("merges mappings and replaces lists", () => {
    expect(
      mergeSeed({ options: { a: 1, b: 2 }, scopes: ["x"] }, { options: { b: 3 }, scopes: ["y"] }),
    ).toEqual({ options: { a: 1, b: 3 }, scopes: ["y"] });
  });
});
