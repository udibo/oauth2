import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

import { parse } from "yaml";

import { interpolate, match, type Vars } from "./match.ts";
import { SUITE_ROOT } from "./scenario.ts";
import { base32Decode, totpCode, type TotpSpec } from "./totp.ts";

/** The clock every identity harness reads right after a reset, in epoch milliseconds. */
export const START_MS = 1_000_000_000_000;

/** One op's entry in `identity-ops.yaml`. */
export interface OpSpec {
  summary: string;
  args: string[];
  result: string[];
  nullable?: boolean;
  /** Every single-call step of this op must list its events as an array. */
  exact_events?: boolean;
  exports: Record<string, string[]>;
}

/** One event type's entry in `identity-ops.yaml`. */
export interface EventSpec {
  fields: string[];
  optional?: string[];
}

/** The parsed `identity-ops.yaml`. */
export interface OpsFile {
  version: number;
  ops: Record<string, OpSpec>;
  fault_points: string[];
  /** Every identity error code a library may answer; `error:` faults must use one. */
  error_codes: string[];
  events: Record<string, EventSpec>;
}

/** What a harness answers for one call. */
export interface CallAnswer {
  ok?: unknown;
  error?: { code: string; status?: number; retry_after_ms?: number };
  events?: Record<string, unknown>[];
  waited_ms?: number;
  before_answers?: (CallAnswer & { op?: string })[];
}

/** What an identity step's answer must look like. */
export interface IdentityExpect {
  ok?: unknown;
  error?: unknown;
  events?: unknown;
  waited_ms?: unknown;
  before_answers?: unknown;
}

/** Whole-set checks on the answers of a `parallel` step. */
export interface ParallelExpect {
  sorted?: { field: string; equals: unknown[] };
  count_where?: { where: Record<string, unknown>; equals: number }[];
}

/** One step of an identity scenario. */
export interface IdentityStep {
  call?: string;
  args?: Record<string, unknown>;
  repeat?: number;
  each?: Record<string, { from: number; to: number }>;
  clock?: { set_ms: number | string } | { advance_ms: number | string };
  parallel?: { call: string; args?: Record<string, unknown>; count: number };
  /** Replaces the armed faults, in the same shape as `configure.faults`. */
  faults?: Record<string, unknown>;
  expect?: IdentityExpect | ParallelExpect;
  capture?: Record<string, string>;
}

/** One identity scenario. */
export interface IdentityScenario {
  id: string;
  title: string;
  /** Why the scenario names a harness user id (`user-1`) instead of capturing it. */
  numbered_ids?: string;
  configure?: Record<string, unknown>;
  steps: (IdentityStep | IdentityStep[])[];
}

/** An identity scenario file: one area of identity behaviour. */
export interface IdentityScenarioFile {
  path: string;
  area: string;
  scenarios: IdentityScenario[];
}

/**
 * A scenario a language may skip, from `identity-exclusions/<language>.yaml`:
 * why, and the failure it is expected to fail with (`unsupported`, or a
 * substring of the failure message), so a different failure still fails.
 */
export interface Exclusion {
  id: string;
  reason: string;
  fails_with: string;
}

/** Throws unless `error` is the failure the exclusion expects. */
export function checkExcludedFailure(exclusion: Exclusion, error: unknown): void {
  const expected =
    exclusion.fails_with === "unsupported"
      ? error instanceof Unsupported
      : error instanceof Error && error.message.includes(exclusion.fails_with);
  if (!expected) {
    throw new Error(`${exclusion.id} is excluded as failing with "${exclusion.fails_with}", but failed with: ${String(error)}`);
  }
}

const STEP_KINDS = ["call", "clock", "parallel", "faults"] as const;
const FILE_KEYS = ["area", "fragments", "scenarios"];
const SCENARIO_KEYS = ["id", "title", "numbered_ids", "configure", "steps"];
const STEP_KEYS = ["call", "args", "repeat", "each", "clock", "parallel", "faults", "expect", "capture"];
const EXPECT_KEYS = ["ok", "error", "events", "waited_ms", "before_answers"];
const FAULT_KEYS = ["plain", "error", "refuse", "after", "times", "before", "optional"];
const BEFORE_KEYS = ["call", "args", "clock"];

function unknownKeys(value: unknown, allowed: string[], where: string): string[] {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return [];
  return Object.keys(value)
    .filter((key) => !allowed.includes(key))
    .map((key) => `${where}: unknown key ${key}`);
}

/** Loads `identity-ops.yaml`. */
export function loadOps(root = SUITE_ROOT): OpsFile {
  return parse(readFileSync(join(root, "identity-ops.yaml"), "utf8")) as OpsFile;
}

/** The identity defaults by name: `spec/identity.yaml`, plus `pbkdf2_iterations` from `spec/defaults.yaml`. */
export function loadIdentityDefaults(root = SUITE_ROOT): Map<string, number> {
  const spec = join(root, "..", "spec");
  const identity = parse(readFileSync(join(spec, "identity.yaml"), "utf8")) as { defaults: { name: string; value: number }[] };
  const shared = parse(readFileSync(join(spec, "defaults.yaml"), "utf8")) as { defaults: { name: string; value: unknown }[] };
  const map = new Map(identity.defaults.map(({ name, value }) => [name, value]));
  const iterations = shared.defaults.find(({ name }) => name === "pbkdf2_iterations");
  if (typeof iterations?.value === "number") map.set("pbkdf2_iterations", iterations.value);
  return map;
}

const DEFAULT_REF = /\$\{default\.([a-z0-9_]+)\}/g;
const WHOLE_DEFAULT_REF = /^\$\{default\.([a-z0-9_]+)\}$/;

/**
 * Replaces `${default.<name>}` with the spec's value: a string that is only
 * the reference becomes the number, and one inside a longer string becomes
 * its digits. An unknown name throws.
 */
export function withDefaults(value: unknown, defaults: Map<string, number>, where: string): unknown {
  const lookup = (name: string): number => {
    const found = defaults.get(name);
    if (found === undefined) throw new Error(`${where}: unknown default ${name}`);
    return found;
  };
  if (typeof value === "string") {
    const whole = WHOLE_DEFAULT_REF.exec(value);
    if (whole) return lookup(whole[1]!);
    return value.replace(DEFAULT_REF, (_, name: string) => String(lookup(name)));
  }
  if (Array.isArray(value)) return value.map((item) => withDefaults(item, defaults, where));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(Object.entries(value).map(([key, item]) => [key, withDefaults(item, defaults, where)]));
  }
  return value;
}

/** Loads every file under `identity-scenarios/`, with spec defaults substituted and YAML merge keys on. */
export function loadIdentityScenarioFiles(root = SUITE_ROOT): IdentityScenarioFile[] {
  const dir = join(root, "identity-scenarios");
  const defaults = loadIdentityDefaults(root);
  return readdirSync(dir)
    .filter((name) => name.endsWith(".yaml"))
    .sort()
    .map((name) => {
      const path = join(dir, name);
      const raw = withDefaults(parse(readFileSync(path, "utf8"), { merge: true, maxAliasCount: -1 }), defaults, name) as {
        area: string;
        scenarios: IdentityScenario[];
      };
      const extra = Object.keys(raw).filter((key) => !FILE_KEYS.includes(key));
      if (extra.length) throw new Error(`${name}: unknown top-level key ${extra.join(", ")}; reusable steps go under fragments`);
      return { path: relative(root, path), area: raw.area, scenarios: raw.scenarios };
    });
}

/** Loads a language's exclusions; a missing file means none. */
export function loadExclusions(language: string, root = SUITE_ROOT): Map<string, Exclusion> {
  let text: string;
  try {
    text = readFileSync(join(root, "identity-exclusions", `${language}.yaml`), "utf8");
  } catch {
    return new Map();
  }
  const list = (parse(text) as Exclusion[] | null) ?? [];
  const map = new Map<string, Exclusion>();
  for (const entry of list) {
    if (
      typeof entry?.id !== "string" ||
      typeof entry.reason !== "string" ||
      entry.reason.trim() === "" ||
      typeof entry.fails_with !== "string" ||
      entry.fails_with.trim() === ""
    ) {
      throw new Error(`identity-exclusions/${language}.yaml: every entry needs an id, a reason and fails_with: ${JSON.stringify(entry)}`);
    }
    if (map.has(entry.id)) throw new Error(`identity-exclusions/${language}.yaml: ${entry.id} is listed twice`);
    map.set(entry.id, entry);
  }
  return map;
}

/** Flattens nested step lists from YAML aliases. */
export function flattenSteps(steps: IdentityScenario["steps"]): IdentityStep[] {
  return steps.flatMap((step) => (Array.isArray(step) ? flattenSteps(step) : [step]));
}

/**
 * Checks a scenario's shape against the op spec: one kind per step, known ops
 * with known arguments, and only whole-set expectations on `parallel` steps.
 * Returns every problem found.
 */
export function lintScenario(scenario: IdentityScenario, ops: OpsFile): string[] {
  const problems: string[] = unknownKeys(scenario, SCENARIO_KEYS, scenario.id);
  if (!scenario.numbered_ids && /"user-\d+"/.test(JSON.stringify(scenario.steps)))
    problems.push(`${scenario.id}: names a numbered user id; capture it, or say in numbered_ids why it cannot be captured`);
  const checkCall = (where: string, op: string, args: Record<string, unknown> | undefined): void => {
    const spec = ops.ops[op];
    if (!spec) {
      problems.push(`${where}: unknown op ${op}`);
      return;
    }
    for (const key of Object.keys(args ?? {})) {
      if (!spec.args.includes(key)) problems.push(`${where}: ${op} has no argument ${key}`);
    }
    for (const key of spec.args) {
      if (!Object.hasOwn(args ?? {}, key)) problems.push(`${where}: ${op} needs argument ${key}`);
    }
  };
  flattenSteps(scenario.steps).forEach((step, index) => {
    const where = `${scenario.id} step ${index + 1}`;
    problems.push(...unknownKeys(step, STEP_KEYS, where));
    if (step.call) problems.push(...unknownKeys(step.expect, EXPECT_KEYS, `${where} expect`));
    if (step.parallel && !step.expect) problems.push(`${where}: parallel steps need an expect`);
    const kinds = STEP_KINDS.filter((kind) => step[kind] !== undefined);
    if (kinds.length !== 1) problems.push(`${where}: needs exactly one of ${STEP_KINDS.join(", ")}`);
    if (step.call) checkCall(where, step.call, step.args);
    const single = step.call && (step.repeat ?? 1) <= 1 && !step.each;
    if (single && ops.ops[step.call!]?.exact_events) {
      const events = (step.expect as IdentityExpect | undefined)?.events;
      if (!Array.isArray(events)) problems.push(`${where}: ${step.call} steps must list their events as an array`);
    }
    if (step.parallel) {
      checkCall(where, step.parallel.call, step.parallel.args);
      const keys = Object.keys(step.expect ?? {});
      const allowed = ["sorted", "count_where"];
      for (const key of keys) {
        if (!allowed.includes(key)) problems.push(`${where}: parallel steps allow only ${allowed.join(", ")}`);
      }
    }
  });
  type FaultSpec = { after?: number; times?: number; error?: string; before?: IdentityStep[] };
  const checkFaults = (set: Record<string, FaultSpec>): void => {
    for (const [point, fault] of Object.entries(set)) {
      const at = `${scenario.id} fault ${point}`;
      if (!ops.fault_points.includes(point)) problems.push(`${scenario.id}: unknown fault point ${point}`);
      problems.push(...unknownKeys(fault, FAULT_KEYS, at));
      // Semantic MFA points map onto different store writes per language, so hit counts differ.
      if (point.startsWith("mfa_store.") && (fault.after !== undefined || fault.times !== undefined)) {
        problems.push(`${scenario.id}: ${point} is a semantic point and takes no after or times`);
      }
      if (fault.error !== undefined && !ops.error_codes.includes(fault.error)) {
        problems.push(`${at}: ${fault.error} is not in error_codes`);
      }
      for (const [index, step] of (fault.before ?? []).entries()) {
        problems.push(...unknownKeys(step, BEFORE_KEYS, `${at} before ${index + 1}`));
        if (step.call) checkCall(`${at} before ${index + 1}`, step.call, step.args);
      }
    }
  };
  let armed = (scenario.configure?.faults ?? {}) as Record<string, FaultSpec>;
  checkFaults(armed);
  flattenSteps(scenario.steps).forEach((step, index) => {
    if (step.faults) {
      armed = step.faults as Record<string, FaultSpec>;
      checkFaults(armed);
    }
    if (step.parallel && Object.values(armed).some((fault) => fault.before)) {
      problems.push(`${scenario.id} step ${index + 1}: a fault with before steps is armed across a parallel step`);
    }
  });
  return problems;
}

const CLOCK_REF = /\$\{(start|now)((?:[+-]\d+)*)\}/g;
const WHOLE_CLOCK_REF = /^\$\{(start|now)((?:[+-]\d+)*)\}$/;

/** Resolves `${start}`, `${now}` and offsets such as `${start+N}`, `${now-N}` or `${start+N-M}` to milliseconds, then captures. */
export function resolve(value: unknown, vars: Vars): unknown {
  const clockOf = (name: string, delta: string | undefined): number =>
    (delta?.match(/[+-]\d+/g) ?? []).reduce((sum, term) => sum + Number(term), Number(vars[name]));
  const walk = (item: unknown): unknown => {
    if (typeof item === "string") {
      const whole = WHOLE_CLOCK_REF.exec(item);
      if (whole) return clockOf(whole[1]!, whole[2]);
      return item.replace(CLOCK_REF, (_, name: string, delta?: string) => String(clockOf(name, delta)));
    }
    if (Array.isArray(item)) return item.map(walk);
    if (typeof item === "object" && item !== null) {
      return Object.fromEntries(Object.entries(item).map(([key, inner]) => [key, walk(inner)]));
    }
    return item;
  };
  return interpolate(walk(value), vars);
}

/** Evaluates `$totp` and `$lower_without_separators` inside call arguments. */
export function evaluateArgs(value: unknown, nowMs: number): unknown {
  if (Array.isArray(value)) return value.map((item) => evaluateArgs(item, nowMs));
  if (typeof value !== "object" || value === null) return value;
  const record = value as Record<string, unknown>;
  if ("$totp" in record) {
    const spec = record.$totp as TotpSpec;
    return totpCode(base32Decode(spec.secret), nowMs, spec);
  }
  if ("$lower_without_separators" in record) {
    return String(record.$lower_without_separators).toLowerCase().replace(/[^a-z0-9]/g, "");
  }
  return Object.fromEntries(Object.entries(record).map(([key, inner]) => [key, evaluateArgs(inner, nowMs)]));
}

/**
 * Checks that an `ok` result and every event carry exactly the fields the op
 * spec lists, so a port that adds or leaks a field fails even when the
 * scenario does not mention it.
 */
export function shapeProblems(op: string, answer: CallAnswer, ops: OpsFile): string[] {
  const problems: string[] = [];
  const spec = ops.ops[op];
  if (!spec) problems.push(`${op}: not in identity-ops.yaml`);
  if ((answer.ok === undefined) === (answer.error === undefined)) {
    problems.push(`${op}: an answer carries exactly one of ok or error`);
  }
  if (answer.error !== undefined) problems.push(...errorShapeProblems(op, answer.error));
  if (spec && answer.ok !== undefined) {
    if (answer.ok === null) {
      if (!spec.nullable) problems.push(`${op}: answered null but the op is not nullable`);
    } else if (typeof answer.ok !== "object" || Array.isArray(answer.ok)) {
      problems.push(`${op}: ok must be an object, got ${JSON.stringify(answer.ok)}`);
    } else {
      const got = Object.keys(answer.ok as object).sort();
      const want = [...spec.result].sort();
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        problems.push(`${op}: result fields ${JSON.stringify(got)}, spec says ${JSON.stringify(want)}`);
      }
    }
  }
  for (const event of answer.events ?? []) {
    const type = String(event.type);
    const eventSpec = ops.events[type];
    if (!eventSpec) {
      problems.push(`${op}: event ${type} is not in identity-ops.yaml`);
      continue;
    }
    const fields = Object.keys(event).filter((key) => key !== "type");
    const allowed = new Set([...eventSpec.fields, ...(eventSpec.optional ?? [])]);
    for (const field of eventSpec.fields) {
      if (!fields.includes(field)) problems.push(`${op}: event ${type} lacks ${field}`);
    }
    for (const field of fields) {
      if (!allowed.has(field)) problems.push(`${op}: event ${type} has unexpected field ${field}`);
    }
  }
  for (const inner of answer.before_answers ?? []) {
    if (typeof inner.op !== "string") problems.push(`${op}: a before answer must name its op`);
    else problems.push(...shapeProblems(inner.op, inner, ops).map((problem) => `before ${problem}`));
  }
  return problems;
}

/**
 * An error answer is `{ code, status, retry_after_ms? }` with a numeric status
 * and a positive retry, or `{ code: "unexpected" }` alone.
 */
export function errorShapeProblems(op: string, error: unknown): string[] {
  if (typeof error !== "object" || error === null || Array.isArray(error)) {
    return [`${op}: error must be an object, got ${JSON.stringify(error)}`];
  }
  const record = error as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  if (typeof record.code !== "string" || record.code === "") return [`${op}: error needs a code`];
  if (record.code === "unexpected") {
    return keys.length === 1 ? [] : [`${op}: an unexpected error carries only its code, got ${JSON.stringify(keys)}`];
  }
  const problems: string[] = [];
  const extra = keys.filter((key) => !["code", "status", "retry_after_ms"].includes(key));
  if (extra.length > 0) problems.push(`${op}: error has unexpected fields ${JSON.stringify(extra)}`);
  if (!Number.isInteger(record.status)) problems.push(`${op}: error ${record.code} needs an integer status`);
  if (
    record.retry_after_ms !== undefined &&
    !(Number.isInteger(record.retry_after_ms) && (record.retry_after_ms as number) > 0)
  ) {
    problems.push(`${op}: retry_after_ms must be a positive integer when present`);
  }
  return problems;
}

/** Reads a dotted path such as `ok.recovery_codes.0` from an answer. */
export function pick(value: unknown, path: string): unknown {
  return path.split(".").reduce<unknown>((current, key) => {
    if (current === null || current === undefined) return undefined;
    return (current as Record<string, unknown>)[key];
  }, value);
}

async function post(target: string, path: string, body: unknown): Promise<{ status: number; json: unknown }> {
  const response = await fetch(new URL(path, target), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await response.text();
  return { status: response.status, json: text ? JSON.parse(text) : undefined };
}

/** The harness refused a configure body or does not serve an op. */
export class Unsupported extends Error {}

/** Throws when a call's answer does not meet the step's `expect`, or a `before` call failed unasserted. */
export function expectAnswer(answer: CallAnswer, expected: IdentityExpect | undefined, where: string, vars: Vars): void {
  const failedBefore = (answer.before_answers ?? []).filter((before) => before.error);
  if (failedBefore.length && !(expected && "before_answers" in expected)) {
    throw new Error(`${where}: a before call failed and before_answers does not expect it: ${JSON.stringify(failedBefore)}`);
  }
  if (!expected) {
    if (answer.error) throw new Error(`${where}: unexpected error ${JSON.stringify(answer.error)}`);
    return;
  }
  const want = resolve(expected, vars) as IdentityExpect;
  const problems: string[] = [];
  if ("ok" in want) {
    if (answer.ok === undefined) problems.push(`ok expected, got error ${JSON.stringify(answer.error)}`);
    else problems.push(...match(answer.ok, want.ok, "ok"));
  }
  if ("error" in want) {
    if (!answer.error) problems.push(`error expected, got ok ${JSON.stringify(answer.ok)}`);
    else problems.push(...match(answer.error, want.error, "error"));
  }
  if (!("ok" in want) && !("error" in want) && answer.error) {
    problems.push(`unexpected error ${JSON.stringify(answer.error)}`);
  }
  if ("events" in want) problems.push(...match(answer.events ?? [], want.events, "events"));
  if ("waited_ms" in want) problems.push(...match(answer.waited_ms, want.waited_ms, "waited_ms"));
  if ("before_answers" in want) problems.push(...match(answer.before_answers ?? [], want.before_answers, "before_answers"));
  if (problems.length) throw new Error(`${where}:\n  ${problems.join("\n  ")}\n  answer: ${JSON.stringify(answer)}`);
}

function expectParallel(answers: CallAnswer[], expected: ParallelExpect | undefined, where: string): void {
  const problems: string[] = [];
  const results = answers.map((answer) => answer.ok as Record<string, unknown> | undefined);
  answers.forEach((answer, index) => {
    if (answer.error) problems.push(`call ${index}: error ${JSON.stringify(answer.error)}`);
  });
  if (expected?.sorted) {
    const values = results.map((result) => result?.[expected.sorted!.field]);
    const sorted = [...values].sort((a, b) => Number(a) - Number(b));
    problems.push(...match(sorted, expected.sorted.equals, `sorted ${expected.sorted.field}`));
  }
  for (const rule of expected?.count_where ?? []) {
    const count = results.filter((result) => match(result, rule.where).length === 0).length;
    if (count !== rule.equals) {
      problems.push(`count where ${JSON.stringify(rule.where)}: expected ${rule.equals}, got ${count}`);
    }
  }
  if (problems.length) throw new Error(`${where}:\n  ${problems.join("\n  ")}`);
}

/**
 * Configures a fresh identity harness for the scenario and runs its steps.
 * Throws `Unsupported` when the harness refuses the configuration or an op,
 * which the suite fails unless the language's exclusion file names the
 * scenario.
 */
export async function runIdentityScenario(target: string, scenario: IdentityScenario, ops: OpsFile): Promise<void> {
  const vars: Vars = { start: START_MS, now: START_MS };
  const reset = await post(target, "/__conformance/identity/reset", undefined);
  if (reset.status !== 204) throw new Error(`reset answered ${reset.status}`);
  const configure = { password: { iterations: 10 }, ...(resolve(scenario.configure ?? {}, vars) as object) };
  const configured = await post(target, "/__conformance/identity/configure", configure);
  if (configured.status === 400) throw new Unsupported(`configure refused: ${JSON.stringify(configured.json)}`);
  if (configured.status !== 204) throw new Error(`configure answered ${configured.status}`);

  let armed = (configure as { faults?: Record<string, { optional?: boolean }> }).faults ?? {};
  const checkFired = async (where: string): Promise<void> => {
    if (Object.keys(armed).length === 0) return;
    const response = await fetch(new URL("/__conformance/identity/faults", target));
    if (response.status !== 200) throw new Error(`${where}: fault hits answered ${response.status}`);
    const { fired } = (await response.json()) as { fired: Record<string, number> };
    const idle = Object.entries(armed)
      .filter(([point, fault]) => !fault.optional && !(fired[point]! > 0))
      .map(([point]) => point);
    if (idle.length) throw new Error(`${where}: armed faults never fired: ${idle.join(", ")}`);
  };

  const call = async (op: string, args: unknown, where: string): Promise<CallAnswer> => {
    const response = await post(target, "/__conformance/identity/call", {
      op,
      args: evaluateArgs(args, Number(vars.now)),
    });
    if (response.status === 404) throw new Unsupported(`${where}: harness does not serve ${op}`);
    if (response.status !== 200) throw new Error(`${where}: call answered ${response.status} ${JSON.stringify(response.json)}`);
    const answer = response.json as CallAnswer & { now_ms?: number };
    if (typeof answer.now_ms === "number") vars.now = answer.now_ms;
    const shape = shapeProblems(op, answer, ops);
    if (shape.length) throw new Error(`${where}: ${shape.join("; ")}`);
    return answer;
  };

  const steps = flattenSteps(scenario.steps);
  for (const [index, step] of steps.entries()) {
    const where = `${scenario.id} step ${index + 1}`;
    if (step.clock) {
      const body = resolve(step.clock, vars);
      const response = await post(target, "/__conformance/clock", body);
      if (response.status !== 200) throw new Error(`${where}: clock answered ${response.status}`);
      vars.now = (response.json as { now_ms: number }).now_ms;
      continue;
    }
    if (step.faults) {
      await checkFired(`${where} (before replacing faults)`);
      armed = resolve(step.faults, vars) as Record<string, { optional?: boolean }>;
      const response = await post(target, "/__conformance/identity/faults", armed);
      if (response.status === 400) throw new Unsupported(`${where}: faults refused: ${JSON.stringify(response.json)}`);
      if (response.status !== 204) throw new Error(`${where}: faults answered ${response.status}`);
      continue;
    }
    if (step.parallel) {
      const { call: op, args, count } = step.parallel;
      const resolved = evaluateArgs(resolve(args ?? {}, vars), Number(vars.now));
      const response = await post(target, "/__conformance/identity/parallel", {
        calls: Array.from({ length: count }, () => ({ op, args: resolved })),
      });
      if (response.status === 404) throw new Unsupported(`${where}: harness does not serve ${op}`);
      if (response.status !== 200) throw new Error(`${where}: parallel answered ${response.status}`);
      const answers = (response.json as { answers: CallAnswer[] }).answers;
      for (const answer of answers) {
        const shape = shapeProblems(op, answer, ops);
        if (shape.length) throw new Error(`${where}: ${shape.join("; ")}`);
      }
      expectParallel(answers, step.expect as ParallelExpect | undefined, where);
      continue;
    }
    const op = step.call!;
    const iterations: Vars[] = [];
    if (step.each) {
      const [[name, range]] = Object.entries(step.each) as [[string, { from: number; to: number }]];
      for (let i = range.from; i <= range.to; i++) iterations.push({ [name]: i });
    } else {
      for (let i = 0; i < (step.repeat ?? 1); i++) iterations.push({});
    }
    if (iterations.length > 1) {
      const calls = iterations.map((extra) => ({
        op,
        args: evaluateArgs(resolve(step.args ?? {}, { ...vars, ...extra }), Number(vars.now)),
      }));
      const response = await post(target, "/__conformance/identity/batch", { calls });
      if (response.status === 404) throw new Unsupported(`${where}: harness does not serve ${op}`);
      if (response.status !== 200) throw new Error(`${where}: batch answered ${response.status}`);
      const answers = (response.json as { answers: (CallAnswer & { now_ms?: number })[] }).answers;
      const lastNow = answers.at(-1)?.now_ms;
      if (typeof lastNow === "number") vars.now = lastNow;
      answers.forEach((answer, n) => {
        const shape = shapeProblems(op, answer, ops);
        if (shape.length) throw new Error(`${where} #${n + 1}: ${shape.join("; ")}`);
        expectAnswer(answer, step.expect as IdentityExpect | undefined, `${where} #${n + 1}`, vars);
      });
      const last = answers.at(-1);
      if (last && step.capture) {
        for (const [name, path] of Object.entries(step.capture)) {
          const value = pick(last, path);
          if (value === undefined) throw new Error(`${where}: capture ${name} found nothing at ${path}: ${JSON.stringify(last)}`);
          vars[name] = value;
        }
      }
      continue;
    }
    const answer = await call(op, resolve(step.args ?? {}, vars), where);
    for (const [name, path] of Object.entries(step.capture ?? {})) {
      const value = pick(answer, path);
      if (value === undefined) {
        throw new Error(`${where}: capture ${name} found nothing at ${path}: ${JSON.stringify(answer)}`);
      }
      vars[name] = value;
    }
    expectAnswer(answer, step.expect as IdentityExpect | undefined, where, vars);
  }
  await checkFired(`${scenario.id} end`);
}
