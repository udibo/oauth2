import { appendFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

import {
  checkExcludedFailure,
  loadExclusions,
  loadIdentityScenarioFiles,
  loadOps,
  pendingOps,
  runIdentityScenario,
  scenarioOps,
} from "./identity.ts";

const target = process.env.CONFORMANCE_IDENTITY_TARGET;
const language = process.env.CONFORMANCE_LANG;
if (!target || !language) {
  throw new Error("Run through `pnpm conformance --identity-target <url> --lang <name>`.");
}

const ops = loadOps();
const files = loadIdentityScenarioFiles();
const exclusions = loadExclusions(language);
const pending = pendingOps(ops, language);
const pendingReason = (scenario: (typeof files)[number]["scenarios"][number]): string | undefined => {
  const op = [...scenarioOps(scenario)].find((name) => pending.has(name));
  return op === undefined ? undefined : `${op}: ${pending.get(op)}`;
};
const skipped = files.flatMap((file) => file.scenarios).filter((scenario) => pendingReason(scenario) !== undefined).length;
if (process.env.GITHUB_STEP_SUMMARY) {
  appendFileSync(
    process.env.GITHUB_STEP_SUMMARY,
    `Identity scenarios excluded for ${language}: ${exclusions.size}; skipped for ops not built yet: ${skipped}\n`,
  );
}
const builtOps = Object.entries(ops.ops).filter(([op]) => !pending.has(op));
const ids = new Set(files.flatMap((file) => file.scenarios.map(({ id }) => id)));

describe("the identity harness", () => {
  it(`serves exactly the ops in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { ops: string[] };
    expect([...info.ops].sort()).toEqual(builtOps.map(([op]) => op).sort());
  });

  it(`wraps exactly the fault points in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { fault_points?: string[] };
    expect([...(info.fault_points ?? [])].sort()).toEqual([...ops.fault_points].sort());
  });

  it(`takes exactly the arguments in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { op_args?: Record<string, string[]> };
    const want = Object.fromEntries(builtOps.map(([op, spec]) => [op, [...spec.args].sort()]));
    const got = Object.fromEntries(Object.entries(info.op_args ?? {}).map(([op, args]) => [op, [...args].sort()]));
    expect(got).toEqual(want);
  });

  it(`answers exactly the error codes in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { error_codes?: string[] };
    expect([...(info.error_codes ?? [])].sort()).toEqual([...ops.error_codes].sort());
  });

  it(`answers 400, never an answer, to scenario mistakes (${language})`, async () => {
    const post = async (path: string, body: unknown): Promise<number> =>
      (
        await fetch(new URL(path, target), {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: body === undefined ? undefined : JSON.stringify(body),
        })
      ).status;
    expect(await post("/__conformance/identity/reset", undefined)).toBe(204);
    expect(await post("/__conformance/identity/configure", { password: { iterations: 10 }, mfa: {} })).toBe(204);
    const call = (op: string, args: unknown): Promise<number> => post("/__conformance/identity/call", { op, args });
    expect(await call("rate.reset", {})).toBe(400);
    expect(await call("rate.reset", { key: 1 })).toBe(400);
    expect(await call("rate.reset", { key: "k", extra: 1 })).toBe(400);
    expect(await call("lockout_store.get", { user: "u", at_ms: "soon" })).toBe(400);
    expect(await call("mfa.verify", { user: "u", code: "000000", method: "sms" })).toBe(400);
    expect(await call("users.seed", { login: "seeded", email: "seeded@example.com" })).toBe(200);
    expect(await call("users.seed", { login: "other", email: "seeded@example.com" })).toBe(400);
    expect(await post("/__conformance/identity/configure", { resolver: { returns: "create" } })).toBe(400);
    expect(await post("/__conformance/identity/configure", { resolver: { returns: "existing", password: "p" } })).toBe(400);
    expect(await post("/__conformance/identity/faults", { "rate_store.reset": { error: "no_such_code" } })).toBe(400);
    expect(
      await post("/__conformance/identity/faults", { "rate_store.reset": { plain: true, before: [{ call: "rate.reset", args: {} }] } }),
    ).toBe(400);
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
      const notBuilt = pendingReason(scenario);
      if (notBuilt !== undefined) {
        if (excluded) throw new Error(`${scenario.id} is excluded but calls an op ${language} has not built (${notBuilt})`);
        it.skip(`${name} [not built yet: ${notBuilt}]`, () => {});
      } else if (excluded) {
        it(`${name} [expected failure: ${excluded.reason}]`, async () => {
          let failure: unknown;
          try {
            await runIdentityScenario(target, scenario, ops);
          } catch (error) {
            failure = error;
          }
          if (failure === undefined) throw new Error(`${scenario.id} passes, so its exclusion is stale`);
          checkExcludedFailure(excluded, failure);
        });
      } else {
        it(name, async () => {
          await runIdentityScenario(target, scenario, ops);
        });
      }
    }
  });
}
