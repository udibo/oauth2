import { readFileSync } from "node:fs";
import { join } from "node:path";

import { describe, expect, it } from "vitest";

import { flattenSteps, lintScenario, loadIdentityScenarioFiles, loadOps, resolve, shapeProblems } from "./identity.ts";
import { SUITE_ROOT } from "./scenario.ts";
import { base32Decode, totpCode } from "./totp.ts";

const REPO = join(SUITE_ROOT, "..");
const HARNESS_SOURCES: Record<string, string[]> = {
  typescript: ["typescript/conformance/identity-harness.ts"],
  rust: ["rust/crates/udibo-oauth2-conformance/src/identity.rs"],
  go: ["go/internal/identityharness/harness.go", "go/internal/identityharness/ops.go", "go/internal/identityharness/stores.go"],
};

describe("the runner's TOTP", () => {
  const vectors = JSON.parse(readFileSync(join(SUITE_ROOT, "vectors/totp.json"), "utf8")) as {
    cases: { name: string; secret_hex?: string; secret_base32?: string; algorithm: "SHA-1" | "SHA-256" | "SHA-512"; digits: number; period_seconds: number; time: number; code?: string }[];
  };
  for (const vector of vectors.cases.filter((item) => item.code && (item.secret_hex || item.secret_base32))) {
    it(`matches ${vector.name}`, () => {
      const key = vector.secret_hex ? Buffer.from(vector.secret_hex, "hex") : base32Decode(vector.secret_base32!);
      expect(
        totpCode(key, vector.time * 1000, {
          algorithm: vector.algorithm,
          digits: vector.digits,
          period_ms: vector.period_seconds * 1000,
        }),
      ).toBe(vector.code);
    });
  }
});

describe("the identity scenarios", () => {
  const ops = loadOps();
  const files = loadIdentityScenarioFiles();

  it("have unique ids inside their area", () => {
    const ids = files.flatMap((file) => file.scenarios.map((scenario) => scenario.id));
    expect(ids.length).toBe(new Set(ids).size);
    for (const file of files) {
      for (const scenario of file.scenarios) expect(scenario.id.startsWith(`${file.area}.`)).toBe(true);
    }
  });

  for (const file of files) {
    it(`${file.path} uses only known ops, arguments and step kinds`, () => {
      expect(file.scenarios.flatMap((scenario) => lintScenario(scenario, ops))).toEqual([]);
    });
  }

  it("every op is exercised by some scenario", () => {
    const used = new Set(
      files.flatMap((file) =>
        file.scenarios.flatMap((scenario) => [
          ...flattenSteps(scenario.steps).flatMap((step) => [step.call, step.parallel?.call]),
          ...Object.values((scenario.configure?.faults ?? {}) as Record<string, { before?: { call?: string }[] }>).flatMap(
            (fault) => (fault.before ?? []).map((step) => step.call),
          ),
        ]),
      ),
    );
    expect(Object.keys(ops.ops).filter((op) => !used.has(op))).toEqual([]);
  });
});

describe("each harness names the exports identity-ops.yaml lists", () => {
  const ops = loadOps();
  for (const [language, paths] of Object.entries(HARNESS_SOURCES)) {
    it(language, () => {
      const source = paths.map((path) => readFileSync(join(REPO, path), "utf8")).join("\n");
      const missing = Object.entries(ops.ops).flatMap(([op, spec]) =>
        (spec.exports[language] ?? [`(no ${language} export)`])
          .map((name) => name.split(/[.:]+/).at(-1)!)
          .filter((member) => !source.includes(member))
          .map((member) => `${op}: ${member}`),
      );
      expect(missing).toEqual([]);
    });
  }
});

describe("resolve", () => {
  it("computes clock offsets as numbers", () => {
    expect(resolve({ a: "${start+60000}", b: "u${i}", c: "${now}" }, { start: 10, now: 20, i: 3 })).toEqual({ a: 60010, b: "u3", c: 20 });
  });
});

describe("shapeProblems", () => {
  const ops = loadOps();
  it("flags a result field the spec does not list", () => {
    expect(shapeProblems("rate.reset", { ok: { leaked: 1 } }, ops)).toHaveLength(1);
  });
  it("flags an event missing a field or carrying an extra one", () => {
    expect(shapeProblems("mfa.disable", { ok: {}, events: [{ type: "mfa.disabled", secret: "x" }] }, ops)).toHaveLength(2);
  });
});
