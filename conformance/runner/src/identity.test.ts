import { appendFileSync, mkdirSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { Unsupported, checkExcludedFailure, expectAnswer, flattenSteps, lintScenario, loadExclusions, loadIdentityDefaults, loadIdentityScenarioFiles, loadOps, logProblems, pendingOps, resolve, scenarioOps, sameAnswerProblems, secretProblems, shapeProblems, withDefaults, type IdentityScenario, type OpsFile, type SameAnswer } from "./identity.ts";
import { SUITE_ROOT } from "./scenario.ts";
import { base32Decode, totpCode } from "./totp.ts";

const REPO = join(SUITE_ROOT, "..");
const HARNESS_SOURCES: Record<string, string[]> = {
  typescript: ["typescript/conformance/identity-harness.ts"],
  rust: ["rust/crates/udibo-oauth2-conformance/src/identity.rs", "rust/crates/udibo-oauth2-conformance/src/identity/external.rs", "rust/crates/udibo-oauth2-conformance/src/identity/passkeys.rs"],
  go: ["go/internal/identityharness/harness.go", "go/internal/identityharness/ops.go", "go/internal/identityharness/stores.go", "go/internal/identityharness/external.go", "go/internal/identityharness/passkeys.go"],
  python: ["python/conformance/identity_harness.py"],
  csharp: [
    "csharp/conformance/IdentityControl.Codes.cs",
    "csharp/conformance/IdentityControl.Contracts.cs",
    "csharp/conformance/IdentityControl.External.cs",
    "csharp/conformance/IdentityControl.Mail.cs",
    "csharp/conformance/IdentityControl.Mfa.cs",
    "csharp/conformance/IdentityControl.Passkeys.cs",
    "csharp/conformance/IdentityControl.Users.cs",
    "csharp/conformance/IdentityControl.cs",
  ],
  ruby: ["ruby/conformance/identity.rb"],
  php: ["php/conformance/IdentityHarness.php", "php/conformance/ExternalFixture.php"],
  java: ["java/conformance/src/main/java/com/udibo/oauth2/conformance/IdentityHarness.java", "java/conformance/src/main/java/com/udibo/oauth2/conformance/IdentityHarnessOps.java", "java/conformance/src/main/java/com/udibo/oauth2/conformance/IdentityHarnessExternal.java", "java/conformance/src/main/java/com/udibo/oauth2/conformance/IdentityHarnessPasskeys.java"],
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

  it("include every scenario identity-migration.md names for a deleted test", () => {
    const ids = new Set(files.flatMap((file) => file.scenarios.map((scenario) => scenario.id)));
    const named = [...readFileSync(join(SUITE_ROOT, "identity-migration.md"), "utf8").matchAll(/`(identity\.[a-z0-9.-]+)`/g)].map((match) => match[1]!);
    expect(named.length).toBeGreaterThan(0);
    expect(named.filter((id) => !ids.has(id))).toEqual([]);
  });
});

// Exports read as properties rather than called; a getter cannot be told from a Map's own field by text.
const GETTERS = new Set(["size", "Count"]);

describe("each harness calls the exports identity-ops.yaml lists", () => {
  const ops = loadOps();
  for (const [language, paths] of Object.entries(HARNESS_SOURCES)) {
    it(language, () => {
      const source = paths.map((path) => readFileSync(join(REPO, path), "utf8")).join("\n");
      const access = language === "php" ? "(?:->|::)" : "(?:\\.|::)";
      const missing = Object.entries(ops.ops)
        .filter(([, spec]) => spec.pending?.[language] === undefined)
        .flatMap(([op, spec]) =>
        (spec.exports[language] ?? [`(no ${language} export)`])
          .map((name) => name.split(/[.:]+/).at(-1)!)
          .filter((member) => !new RegExp(`${access}${member}(?:\\(|${GETTERS.has(member) ? "\\b" : "$^"})`).test(source))
          .map((member) => `${op}: ${member}`),
      );
      expect(missing).toEqual([]);
    });
  }
});

describe("ops pending in a language", () => {
  const ops = loadOps();
  it("name a harness language, give a reason and list no export there", () => {
    const problems = Object.entries(ops.ops).flatMap(([op, spec]) =>
      Object.entries(spec.pending ?? {}).flatMap(([language, reason]) => [
        ...(language in HARNESS_SOURCES ? [] : [`${op}: unknown language ${language}`]),
        ...(typeof reason === "string" && reason.trim() !== "" ? [] : [`${op}: ${language} needs a reason`]),
        ...(spec.exports[language] === undefined ? [] : [`${op}: ${language} is pending but lists exports`]),
      ]),
    );
    expect(problems).toEqual([]);
  });
  it("are never in a complete language", () => {
    const complete = new Set(ops.complete_languages ?? []);
    expect([...complete].sort()).toEqual(["csharp", "go", "java", "php", "python", "ruby", "rust", "typescript"]);
    const problems = Object.entries(ops.ops).flatMap(([op, spec]) =>
      Object.keys(spec.pending ?? {})
        .filter((language) => complete.has(language))
        .map((language) => `${op}: ${language} is complete`),
    );
    expect(problems).toEqual([]);
  });
  it("match pending_ceiling exactly, ops and skipped scenarios", () => {
    const scenarios = loadIdentityScenarioFiles().flatMap((file) => file.scenarios);
    const counts = Object.fromEntries(
      Object.keys(HARNESS_SOURCES)
        .map((language) => {
          const pending = pendingOps(ops, language);
          const skipped = scenarios.filter((scenario) => [...scenarioOps(scenario)].some((op) => pending.has(op)));
          return [language, { ops: pending.size, scenarios: skipped.length }] as const;
        })
        .filter(([, count]) => count.ops > 0),
    );
    expect(counts).toEqual(ops.pending_ceiling ?? {});
  });
  it("are not claimed as available in the language's export map", () => {
    const problems = Object.entries(ops.ops).flatMap(([op, spec]) =>
      Object.keys(spec.pending ?? {}).flatMap((language) => {
        const map = readFileSync(join(REPO, language, "EXPORTS.md"), "utf8");
        return (spec.exports.typescript ?? [])
          .map((name) => name.split(".")[0]!)
          .filter((name) => new RegExp(`^\\| \`${name}\` \\|.*\\| Available \\|$`, "m").test(map))
          .map((name) => `${op}: ${language}/EXPORTS.md marks ${name} Available`);
      }),
    );
    expect(problems).toEqual([]);
  });
  it("are found in nested and before steps", () => {
    const scenario = {
      id: "x",
      title: "x",
      steps: [{ call: "a" }, [{ call: "b", faults: { p: { before: [{ call: "c" }] } } }], { parallel: [{ call: "d" }] }],
    } as unknown as IdentityScenario;
    expect([...scenarioOps(scenario)].sort()).toEqual(["a", "b", "c", "d"]);
    expect(pendingOps({ ...ops, ops: { a: { ...ops.ops["rate.reset"]!, pending: { python: "later" } } } }, "python")).toEqual(
      new Map([["a", "later"]]),
    );
  });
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
  it("needs an external error's code and message, and holds the message to rule external-error-message", () => {
    const error = (message: unknown) => ({ error: { code: "provider_error", message } as never });
    expect(shapeProblems("external.finish", error("[oidc] Issuer said: denied"), ops)).toEqual([]);
    expect(shapeProblems("external.finish", error(`quoted ${"A".repeat(200)}`), ops)).toEqual([]);
    expect(shapeProblems("external.finish", { error: { code: "provider_error" } }, ops)).toHaveLength(1);
    expect(shapeProblems("external.finish", error(7), ops)).toHaveLength(1);
    expect(shapeProblems("external.finish", error("line\nbreak"), ops)).toHaveLength(1);
    expect(shapeProblems("external.finish", error("bell\u0007"), ops)).toHaveLength(1);
    expect(shapeProblems("external.finish", error("A".repeat(201)), ops)).toHaveLength(1);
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
  const LATER: Record<string, string> = {
    "users.set_credential": "never: the identity service does not call it; the user-store contract covers it",
  };

  it("uses every fault point in some scenario, or names the phase that will", () => {
    const used = new Set<string>();
    for (const file of loadIdentityScenarioFiles()) {
      for (const scenario of file.scenarios) {
        for (const point of Object.keys(scenario.configure?.faults ?? {})) used.add(point);
        const steps = flattenSteps(scenario.steps);
        const inCases = steps.flatMap((step) => (step.same_answer?.cases ?? []).flatMap((item) => flattenSteps(item.steps)));
        for (const step of [...steps, ...inCases]) for (const point of Object.keys(step.faults ?? {})) used.add(point);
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

function mailOps(): OpsFile {
  const ops = loadOps();
  return {
    ...ops,
    ops: {
      ...ops.ops,
      request_password_reset: { summary: "", args: ["email"], result: [], exact_outbox: true, exports: {} },
      verify_email: {
        summary: "",
        args: ["token", "session_user"],
        result: [],
        outcomes: { success: ["user_id", "email"], expired: [], invalid: [] },
        exports: {},
      },
    },
    outbox: { password_reset: { fields: ["to", "user_id", "token"] } },
  };
}

describe("shapeProblems on result unions and the outbox", () => {
  const ops = mailOps();

  it("accepts each status with exactly its fields and refuses an unlisted status or field", () => {
    expect(shapeProblems("verify_email", { ok: { status: "success", user_id: "u", email: "a@b.co" } }, ops)).toEqual([]);
    expect(shapeProblems("verify_email", { ok: { status: "expired" } }, ops)).toEqual([]);
    expect(shapeProblems("verify_email", { ok: { status: "consumed" } }, ops)).toHaveLength(1);
    expect(shapeProblems("verify_email", { ok: { status: "expired", user_id: "u" } }, ops)).toHaveLength(1);
  });

  it("refuses an outbox entry of an unknown kind or with a missing or extra field", () => {
    const entry = { kind: "password_reset", to: "a@b.co", user_id: "u", token: "t" };
    expect(shapeProblems("request_password_reset", { ok: {}, outbox: [entry] }, ops)).toEqual([]);
    expect(shapeProblems("request_password_reset", { ok: {}, outbox: [{ ...entry, kind: "postcard" }] }, ops)).toHaveLength(1);
    expect(shapeProblems("request_password_reset", { ok: {}, outbox: [{ ...entry, url: "x" }] }, ops)).toHaveLength(1);
    const { token: _token, ...missing } = entry;
    expect(shapeProblems("request_password_reset", { ok: {}, outbox: [missing] }, ops)).toHaveLength(1);
  });
});

describe("secretProblems", () => {
  const token = "tok_0123456789abcdef";

  it("refuses a delivered token anywhere outside the outbox, whole or inside a string", () => {
    const outbox = [{ kind: "password_reset", to: "a@b.co", user_id: "u", token }];
    expect(secretProblems({ ok: {}, outbox }, new Set(), new Set())).toEqual([]);
    expect(secretProblems({ ok: { token }, outbox }, new Set(), new Set())).toEqual(["ok.token carries a secret"]);
    expect(secretProblems({ ok: {}, events: [{ type: "x", link: `https://a/?t=${token}` }] }, new Set([token]), new Set())).toEqual([
      "events.0.link carries a secret",
    ]);
  });

  it("refuses a password in any answer or outbox, and matches a short one only whole", () => {
    expect(secretProblems({ error: { code: "x", status: 400 }, events: [{ type: "y", why: "correct horse" }] }, new Set(), new Set(["correct horse"]))).toHaveLength(1);
    expect(secretProblems({ ok: {}, outbox: [{ kind: "password_reset", note: "correct horse battery" }] }, new Set(), new Set(["correct horse"]))).toHaveLength(1);
    expect(secretProblems({ error: { code: "too_short", status: 422 } }, new Set(), new Set(["short"]))).toEqual([]);
    expect(secretProblems({ ok: { echo: "short" } }, new Set(), new Set(["short"]))).toHaveLength(1);
  });
});

describe("logProblems", () => {
  it("refuses a secret in the harness's log, once, including one written after its scenario ended", () => {
    const path = join(mkdtempSync(join(tmpdir(), "harness-log-")), "harness.log");
    writeFileSync(path, "Listening on http://127.0.0.1:1\n");
    expect(logProblems(["upstream-refresh-token-1", "short"], path)).toEqual([]);
    appendFileSync(path, "a short line\ntoken answer: upstream-refresh-token-1\n");
    expect(logProblems([], path)).toEqual(["line 3 of the harness log carries a secret"]);
    expect(logProblems(["upstream-refresh-token-1"], path)).toEqual([]);
  });
});

describe("same_answer", () => {
  const ops = mailOps();
  const reset = { email: "a@b.co" };
  const good = (): SameAnswer => ({
    call: "request_password_reset",
    expect: { ok: {}, waited_ms: { $at_least: 0 } },
    ignore: ["events"],
    cases: [
      { name: "unknown", steps: [], args: { email: "nobody@b.co" }, outbox: [] },
      { name: "known", steps: [], args: reset, outbox: [{ kind: "password_reset", to: "a@b.co", user_id: "u", token: { $type: "string" } }] },
    ],
  });
  const lint = (same: SameAnswer, extra: object[] = []): string[] =>
    lintScenario({ id: "x", title: "x", steps: [...extra, { same_answer: same }] } as never, ops);

  it("lints a well-formed step clean", () => {
    expect(lint(good())).toEqual([]);
  });

  it("refuses ignoring anything but events, a missing expect or waited_ms, a shared outbox", () => {
    expect(lint({ ...good(), ignore: ["ok"] })).toEqual(["x step 1: same_answer may ignore only events, not ok"]);
    expect(lint({ ...good(), expect: undefined as never })).toEqual(["x step 1: same_answer needs the shared expect"]);
    expect(lint({ ...good(), expect: { ok: {} } })).toEqual(["x step 1: same_answer expect must state waited_ms"]);
    expect(lint({ ...good(), expect: { ok: {}, waited_ms: 0, outbox: [] } })).toEqual(["x step 1: same_answer lists each case's outbox, not a shared one"]);
  });

  it("refuses a single case, no unknown case, a missing case outbox, or mail to the unknown address", () => {
    expect(lint({ ...good(), cases: [good().cases[0]!] })).toEqual(["x step 1: same_answer needs at least two cases"]);
    expect(lint({ ...good(), cases: good().cases.map((item) => ({ ...item, name: `${item.name}!` })) })).toEqual([
      "x step 1: same_answer needs a case named unknown",
    ]);
    const [unknown, known] = good().cases;
    expect(lint({ ...good(), cases: [unknown!, { ...known!, outbox: undefined as never }] })).toEqual(["x step 1 case known: needs its outbox as an array"]);
    expect(lint({ ...good(), cases: [{ ...unknown!, outbox: known!.outbox }, known!] })).toEqual(["x step 1 case unknown: an unknown case delivers nothing"]);
  });

  it("must be the last step", () => {
    const problems = lintScenario({ id: "x", title: "x", steps: [{ same_answer: good() }, { clock: { advance_ms: 1 } }] } as never, ops);
    expect(problems).toEqual(["x step 1: a same_answer step must be the last step"]);
  });

  const outbox = [{ kind: "password_reset", to: "a@b.co", user_id: "u", token: "t" }];
  const vars = [{}, {}];

  it("passes equal answers that meet the expect with each case's own outbox", () => {
    expect(sameAnswerProblems(good(), [{ ok: {}, waited_ms: 5 }, { ok: {}, waited_ms: 7, outbox, events: [{ type: "x" }] }], vars)).toEqual([]);
  });

  it("fails unequal answers, a wrong outbox, and identical answers that miss the expect", () => {
    expect(sameAnswerProblems(good(), [{ ok: {}, waited_ms: 5 }, { error: { code: "rate_limited", status: 429 }, waited_ms: 5, outbox }], vars).length).toBeGreaterThan(0);
    expect(sameAnswerProblems(good(), [{ ok: {}, waited_ms: 5 }, { ok: {}, waited_ms: 5 }], vars)).toHaveLength(1);
    expect(sameAnswerProblems(good(), [{ ok: {}, waited_ms: 5, outbox }, { ok: {}, waited_ms: 5, outbox }], vars)).toHaveLength(1);
    const vacuous = { error: { code: "unexpected" } };
    expect(sameAnswerProblems(good(), [vacuous, { ...vacuous, outbox }], vars)).toHaveLength(2);
  });

  it("compares events when they are not ignored", () => {
    const strict = { ...good(), ignore: [] };
    expect(sameAnswerProblems(strict, [{ ok: {}, waited_ms: 1 }, { ok: {}, waited_ms: 1, outbox, events: [{ type: "x" }] }], vars)).toHaveLength(1);
  });
});
