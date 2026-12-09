import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { Unsupported, checkExcludedFailure, expectAnswer, flattenSteps, lintScenario, loadExclusions, loadIdentityDefaults, loadIdentityScenarioFiles, loadOps, resolve, shapeProblems, withDefaults } from "./identity.ts";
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

// Exports read as properties rather than called; a getter cannot be told from a Map's own field by text.
const GETTERS = new Set(["size"]);

describe("each harness calls the exports identity-ops.yaml lists", () => {
  const ops = loadOps();
  for (const [language, paths] of Object.entries(HARNESS_SOURCES)) {
    it(language, () => {
      const source = paths.map((path) => readFileSync(join(REPO, path), "utf8")).join("\n");
      const missing = Object.entries(ops.ops).flatMap(([op, spec]) =>
        (spec.exports[language] ?? [`(no ${language} export)`])
          .map((name) => name.split(/[.:]+/).at(-1)!)
          .filter((member) => !new RegExp(`(?:\\.|::)${member}(?:\\(|${GETTERS.has(member) ? "\\b" : "$^"})`).test(source))
          .map((member) => `${op}: ${member}`),
      );
      expect(missing).toEqual([]);
    });
  }
});

describe("resolve", () => {
  it("computes clock offsets as numbers", () => {
    expect(resolve({ a: "${start+60000}", b: "u${i}", c: "${now}" }, { start: 10, now: 20, i: 3 })).toEqual({ a: 60010, b: "u3", c: 20 });
    expect(resolve({ a: "${start+100-1}", b: "at ${now-5+2}" }, { start: 10, now: 20 })).toEqual({ a: 109, b: "at 17" });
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

describe("shapeProblems on errors and before answers", () => {
  const ops = loadOps();
  it("accepts an identity error and a bare unexpected one", () => {
    expect(shapeProblems("sign_in", { error: { code: "rate_limited", status: 429, retry_after_ms: 1000 } }, ops)).toEqual([]);
    expect(shapeProblems("sign_in", { error: { code: "unexpected" } }, ops)).toEqual([]);
  });
  it("flags an error carrying a message, an unexpected one carrying a status, or a missing status", () => {
    expect(shapeProblems("sign_in", { error: { code: "rate_limited", status: 429, message: "x" } as never }, ops)).toHaveLength(1);
    expect(shapeProblems("sign_in", { error: { code: "unexpected", status: 500 } }, ops)).toHaveLength(1);
    expect(shapeProblems("sign_in", { error: { code: "rate_limited" } }, ops)).toHaveLength(1);
  });
  it("flags an answer with both or neither of ok and error", () => {
    expect(shapeProblems("rate.reset", {}, ops)).toHaveLength(1);
    expect(shapeProblems("rate.reset", { ok: {}, error: { code: "unexpected" } }, ops)).toHaveLength(1);
  });
  it("checks a before answer against its own op, and needs the op named", () => {
    expect(shapeProblems("lockout.reserve", { ok: OK_RESERVE, before_answers: [{ op: "lockout.reset", ok: { extra: 1 } }] }, ops)).toHaveLength(1);
    expect(shapeProblems("lockout.reserve", { ok: OK_RESERVE, before_answers: [{ ok: {} }] }, ops)).toHaveLength(1);
    expect(shapeProblems("lockout.reserve", { ok: OK_RESERVE, before_answers: [{ op: "lockout.reset", ok: {} }] }, ops)).toEqual([]);
  });
});

const OK_RESERVE = { failures: 1, locked: false, just_locked: false, locked_until_ms: null };

describe("lintScenario on fault points", () => {
  const ops = loadOps();
  it("refuses a fault point identity-ops.yaml does not list", () => {
    const problems = lintScenario(
      { id: "x", title: "x", configure: { faults: { "otp_store.save": { plain: true } } }, steps: [{ call: "rate.reset", args: { key: "k" } }] } as never,
      ops,
    );
    expect(problems).toEqual(["x: unknown fault point otp_store.save"]);
  });
});

describe("lintScenario on semantic MFA points", () => {
  it("refuses after or times on an mfa_store point", () => {
    const problems = lintScenario(
      { id: "x", title: "x", steps: [{ faults: { "mfa_store.confirm": { plain: true, times: 1 } } }] } as never,
      loadOps(),
    );
    expect(problems).toEqual(["x: mfa_store.confirm is a semantic point and takes no after or times"]);
  });
});

describe("lintScenario on service-level events", () => {
  const ops = loadOps();
  const signIn = { call: "sign_in", args: { identifier: "a@b.co", password: "p" } };
  const lint = (step: object): string[] => lintScenario({ id: "x", title: "x", steps: [step] } as never, ops);

  it("refuses a sign-in step that does not list its events", () => {
    expect(lint(signIn)).toEqual(["x step 1: sign_in steps must list their events as an array"]);
    expect(lint({ ...signIn, expect: { ok: { user_id: null } } })).toHaveLength(1);
  });

  it("refuses a matcher in place of the event list", () => {
    expect(lint({ ...signIn, expect: { events: { $includes: { type: "sign_in.failed" } } } })).toHaveLength(1);
  });

  it("accepts an exact list, including an empty one", () => {
    expect(lint({ ...signIn, expect: { events: [] } })).toEqual([]);
  });

  it("leaves batched steps and ops without exact events alone", () => {
    expect(lint({ ...signIn, repeat: 3 })).toEqual([]);
    expect(lint({ call: "rate.reset", args: { key: "k" } })).toEqual([]);
  });
});

describe("lintScenario on keys", () => {
  const ops = loadOps();
  const reset = { call: "rate.reset", args: { key: "k" } };
  const lint = (scenario: object): string[] => lintScenario({ id: "x", title: "x", steps: [reset], ...scenario } as never, ops);

  it("refuses an unknown scenario, step, expect, fault or before key", () => {
    expect(lint({ note: "n" })).toEqual(["x: unknown key note"]);
    expect(lint({ steps: [{ ...reset, expcet: {} }] })).toEqual(["x step 1: unknown key expcet"]);
    expect(lint({ steps: [{ ...reset, expect: { evnts: [] } }] })).toEqual(["x step 1 expect: unknown key evnts"]);
    expect(lint({ configure: { faults: { "rate_store.reset": { plain: true, tmes: 1 } } } })).toEqual([
      "x fault rate_store.reset: unknown key tmes",
    ]);
    expect(
      lint({ configure: { faults: { "rate_store.reset": { plain: true, before: [{ clock: { advance_ms: 1 }, wait: 1 }] } } } }),
    ).toEqual(["x fault rate_store.reset before 1: unknown key wait"]);
  });

  it("refuses a missing argument", () => {
    expect(lint({ steps: [{ call: "rate.reset", args: {} }] })).toEqual(["x step 1: rate.reset needs argument key"]);
  });

  it("refuses a parallel step without an expect", () => {
    expect(lint({ steps: [{ parallel: { call: "rate.check", args: { key: "k" }, count: 2 } }] })).toEqual([
      "x step 1: parallel steps need an expect",
    ]);
  });

  it("refuses an error fault whose code is not in error_codes", () => {
    expect(lint({ configure: { faults: { "rate_store.reset": { error: "nope" } } } })).toEqual([
      "x fault rate_store.reset: nope is not in error_codes",
    ]);
  });

  it("refuses a before fault armed across a parallel step", () => {
    const problems = lint({
      configure: { faults: { "rate_store.increment": { plain: true, before: [{ clock: { advance_ms: 1 } }] } } },
      steps: [{ parallel: { call: "rate.check", args: { key: "k" }, count: 2 }, expect: { sorted: { field: "count", equals: [1, 2] } } }],
    });
    expect(problems).toEqual(["x step 1: a fault with before steps is armed across a parallel step"]);
  });
});

describe("expectAnswer on before calls", () => {
  const failed = { ok: {}, events: [], before_answers: [{ op: "rate.reset", error: { code: "unexpected" } }] };

  it("fails a step whose before call errored when before_answers is not asserted", () => {
    expect(() => expectAnswer(failed, { ok: {} }, "w", {})).toThrow(/before call failed/);
    expect(() => expectAnswer(failed, undefined, "w", {})).toThrow(/before call failed/);
  });

  it("passes when before_answers names the error", () => {
    expect(() => expectAnswer(failed, { ok: {}, before_answers: [{ error: { code: "unexpected" } }] }, "w", {})).not.toThrow();
  });
});

describe("fault point coverage", () => {
  const LATER: Record<string, string> = Object.fromEntries(
    [
      "find_by_email",
      "email_of",
      "set_credential",
      "replace_credential",
      "reset_credential",
      "mark_email_verified",
      "get_legacy_credential",
      "clear_legacy_credential",
    ].map((method) => [`users.${method}`, "phase 2: service, mail, sign-in codes and migration"]),
  );

  it("uses every fault point in some scenario, or names the phase that will", () => {
    const used = new Set<string>();
    for (const file of loadIdentityScenarioFiles()) {
      for (const scenario of file.scenarios) {
        for (const point of Object.keys(scenario.configure?.faults ?? {})) used.add(point);
        for (const step of flattenSteps(scenario.steps)) for (const point of Object.keys(step.faults ?? {})) used.add(point);
      }
    }
    expect(loadOps().fault_points.filter((point) => !used.has(point) && !LATER[point])).toEqual([]);
    expect(Object.keys(LATER).filter((point) => used.has(point))).toEqual([]);
  });
});

describe("withDefaults", () => {
  it("replaces a spec default and refuses an unknown one", () => {
    const defaults = new Map([["lockout_duration_ms", 900000]]);
    expect(withDefaults({ at: "${start+${default.lockout_duration_ms}}", n: ["${default.lockout_duration_ms}"] }, defaults, "f")).toEqual({
      at: "${start+900000}",
      n: [900000],
    });
    expect(() => withDefaults("${default.nope}", defaults, "f")).toThrow(/unknown default nope/);
  });

  it("knows the PBKDF2 iteration default from spec/defaults.yaml", () => {
    expect(loadIdentityDefaults().get("pbkdf2_iterations")).toBe(600000);
  });
});

describe("spec/identity.yaml", () => {
  const spec = parse(readFileSync(new URL("../../../spec/identity.yaml", import.meta.url), "utf8")) as {
    errors: { code: string }[];
    rules: { id: string; scenarios: string[] }[];
  };

  it("lists the same error codes as identity-ops.yaml", () => {
    expect(spec.errors.map(({ code }) => code).sort()).toEqual([...loadOps().error_codes].sort());
  });

  it("names only scenarios that exist", () => {
    const ids = new Set(loadIdentityScenarioFiles().flatMap((file) => file.scenarios.map(({ id }) => id)));
    expect(spec.rules.flatMap((rule) => rule.scenarios).filter((id) => !ids.has(id))).toEqual([]);
  });
});

describe("checkExcludedFailure", () => {
  const exclusion = { id: "a", reason: "r", fails_with: "waited_ms" };
  it("accepts the expected failure and refuses any other", () => {
    expect(() => checkExcludedFailure(exclusion, new Error("step 2: waited_ms: expected 4000"))).not.toThrow();
    expect(() => checkExcludedFailure(exclusion, new Error("fetch failed"))).toThrow(/excluded as failing/);
    expect(() => checkExcludedFailure({ ...exclusion, fails_with: "unsupported" }, new Unsupported("no op"))).not.toThrow();
    expect(() => checkExcludedFailure({ ...exclusion, fails_with: "unsupported" }, new Error("boom"))).toThrow();
  });
});

describe("loadExclusions", () => {
  const withFile = (text: string): string => {
    const root = mkdtempSync(join(tmpdir(), "exclusions-"));
    mkdirSync(join(root, "identity-exclusions"));
    writeFileSync(join(root, "identity-exclusions", "x.yaml"), text);
    return root;
  };
  it("refuses an entry without a reason and a duplicate id", () => {
    expect(() => loadExclusions("x", withFile("- id: a\n"))).toThrow(/reason/);
    expect(() => loadExclusions("x", withFile("- { id: a, reason: r }\n"))).toThrow(/fails_with/);
    expect(() =>
      loadExclusions("x", withFile("- { id: a, reason: r, fails_with: s }\n- { id: a, reason: r, fails_with: s }\n")),
    ).toThrow(/twice/);
  });
  it("reads a well-formed file", () => {
    expect([...loadExclusions("x", withFile("- { id: a, reason: why, fails_with: unsupported }\n")).keys()]).toEqual(["a"]);
  });
});

describe("lintScenario on numbered user ids", () => {
  const step = { call: "lockout.reserve", args: { user: "user-1" } };
  it("refuses a numbered id unless numbered_ids says why", () => {
    expect(lintScenario({ id: "x", title: "x", steps: [step] } as never, loadOps())).toEqual([
      "x: names a numbered user id; capture it, or say in numbered_ids why it cannot be captured",
    ]);
    expect(lintScenario({ id: "x", title: "x", numbered_ids: "set before the create", steps: [step] } as never, loadOps())).toEqual([]);
  });
});
