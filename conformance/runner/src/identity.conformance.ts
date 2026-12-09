import { describe, expect, it } from "vitest";

import { loadExclusions, loadIdentityScenarioFiles, loadOps, runIdentityScenario } from "./identity.ts";

const target = process.env.CONFORMANCE_IDENTITY_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --identity-target <url> --lang <name>`.");
}

const ops = loadOps();
const files = loadIdentityScenarioFiles();
const exclusions = loadExclusions(language);
const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));

describe("the identity harness", () => {
  it(`serves exactly the ops in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { ops: string[] };
    expect([...info.ops].sort()).toEqual(Object.keys(ops.ops).sort());
  });

  it(`wraps exactly the fault points in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { fault_points?: string[] };
    expect([...(info.fault_points ?? [])].sort()).toEqual([...ops.fault_points].sort());
  });

  it(`excludes only scenarios that exist (${language}, ${exclusions.size} excluded)`, () => {
    expect([...exclusions.keys()].filter((id) => !ids.has(id))).toEqual([]);
  });
});

for (const file of files) {
  describe(file.area, () => {
    for (const scenario of file.scenarios) {
      const excluded = exclusions.get(scenario.id);
      const name = `${scenario.id}: ${scenario.title}`;
      if (excluded) {
        it.fails(`${name} [excluded: ${excluded.reason}; passing means the exclusion is stale]`, async () => {
          await runIdentityScenario(target, scenario, ops);
        });
      } else {
        it(name, async () => {
          await runIdentityScenario(target, scenario, ops);
        });
      }
    }
  });
}
