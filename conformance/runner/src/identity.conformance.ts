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

  it(`takes exactly the arguments in identity-ops.yaml (${language})`, async () => {
    const info = (await (await fetch(new URL("/__conformance/info", target))).json()) as { op_args?: Record<string, string[]> };
    const want = Object.fromEntries(Object.entries(ops.ops).map(([op, spec]) => [op, [...spec.args].sort()]));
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
