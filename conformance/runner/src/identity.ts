import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

import { parse } from "yaml";

import { createHash } from "node:crypto";

import { FakeServer, fakeMetadata, type ReceivedRequest, type ScriptedResponse } from "./fake-server.ts";
import { interpolate, match, type Vars } from "./match.ts";
import type { Params } from "./params.ts";
import { fakeJwks, signAll } from "./sign.ts";
import { SUITE_ROOT } from "./scenario.ts";
import { base32Decode, totpCode, type TotpSpec } from "./totp.ts";
import { Authenticator, authenticate, credentialIds } from "./webauthn.ts";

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
  /** Every single-call step of this op must list its outbox as an array. */
  exact_outbox?: boolean;
  /** Every single-call step of this op must list the upstream requests it made as an array. */
  exact_upstream?: boolean;
  /**
   * A result union: each `status` the op may answer, with the fields that
   * status carries besides `status`. Replaces `result` for the shape check.
   */
  outcomes?: Record<string, string[]>;
  exports: Record<string, string[]>;
  /**
   * Languages whose library does not have this op yet, each with the reason.
   * Their harness does not serve it, and scenarios that call it are skipped
   * for them, not run.
   */
  pending?: Record<string, string>;
}

/** One event type's entry in `identity-ops.yaml`. */
export interface EventSpec {
  fields: string[];
  optional?: string[];
}

/** The parsed `identity-ops.yaml`. */
export interface OpsFile {
  version: number;
  /** Languages in which no op may be pending. */
  complete_languages?: string[];
  /** The exact count of pending ops and of the scenarios they skip, per language. */
  pending_ceiling?: Record<string, { ops: number; scenarios: number }>;
  ops: Record<string, OpSpec>;
  fault_points: string[];
  /** Every identity error code a library may answer; `error:` faults must use one. */
  error_codes: string[];
  /** The external sign-in error codes, answered as `{ code }` alone because the library gives them no status. */
  external_error_codes?: string[];
  events: Record<string, EventSpec>;
  /** Each outbox entry kind with its exact fields besides `kind`. */
  outbox?: Record<string, { fields: string[] }>;
  /** Objects inside results (a `passkey`, each entry of `passkeys`) with their exact fields. */
  objects?: Record<string, string[]>;
}

/** What a harness answers for one call. */
export interface CallAnswer {
  ok?: unknown;
  error?: { code: string; status?: number; retry_after_ms?: number };
  events?: Record<string, unknown>[];
  /** What the call handed the delivery hooks, in order. */
  outbox?: Record<string, unknown>[];
  waited_ms?: number;
  before_answers?: (CallAnswer & { op?: string })[];
  /** Requests the call's transport refused because their host is not mapped to a fake upstream. */
  unmapped?: string[];
  /** Requests the library sent in a mode that would follow a redirect (TypeScript `fetch` with `redirect` other than "error" or "manual"). */
  redirects_followed?: string[];
  /** Added by the runner: the requests the fake upstreams received during the call, in arrival order. */
  upstream?: UpstreamRequest[];
}

/** A request a fake upstream received, as scenarios read it: its original `https://` URL and what it carried. */
export interface UpstreamRequest {
  method: string;
  url: string;
  query: Params;
  form: Params;
  headers: Record<string, string>;
}

/** What an identity step's answer must look like. */
export interface IdentityExpect {
  ok?: unknown;
  error?: unknown;
  events?: unknown;
  outbox?: unknown;
  waited_ms?: unknown;
  before_answers?: unknown;
  upstream?: unknown;
}

/** Whole-set checks on the answers of a `parallel` step. */
export interface ParallelExpect {
  sorted?: { field: string; equals: unknown[] };
  count_where?: { where: Record<string, unknown>; equals: number }[];
}

/** One case of a `same_answer` step: its own setup, arguments and outbox. */
export interface SameAnswerCase {
  name: string;
  steps: IdentityScenario["steps"];
  args: Record<string, unknown>;
  outbox: unknown[];
  /** This case's own events, required when the step ignores events on an `exact_events` op. */
  events?: unknown[];
}

/**
 * Runs one request op once per case, each from a fresh configuration, and
 * requires every case to give the shared `expect` and the same answer, so a
 * port cannot tell account classes apart through it.
 */
export interface SameAnswer {
  call: string;
  expect: IdentityExpect;
  /** Only `events` may be ignored when comparing answers. */
  ignore?: string[];
  cases: SameAnswerCase[];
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
  same_answer?: SameAnswer;
  /** Scripts fake upstream routes, keyed `"POST https://idp.test/token"`; `$signed` values are signed on the harness clock. */
  upstream?: Record<string, ScriptedResponse | ScriptedResponse[]>;
  /** Patches a fake upstream's discovery document, keyed by host; a `null` member removes it. */
  upstream_metadata?: Record<string, Record<string, unknown>>;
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

const STEP_KINDS = ["call", "clock", "parallel", "faults", "same_answer", "upstream", "upstream_metadata"] as const;
const FILE_KEYS = ["area", "fragments", "scenarios"];
const SCENARIO_KEYS = ["id", "title", "numbered_ids", "configure", "steps"];
const STEP_KEYS = [
  "call",
  "args",
  "repeat",
  "each",
  "clock",
  "parallel",
  "faults",
  "same_answer",
  "upstream",
  "upstream_metadata",
  "expect",
  "capture",
];
const EXPECT_KEYS = ["ok", "error", "events", "outbox", "waited_ms", "before_answers", "upstream"];
const UPSTREAM_ROUTE = /^([A-Z]+) https:\/\/([a-z0-9.-]+)(\/[^?#]*)$/;

/**
 * A string the runner forbids in every answer, event and outbox of every
 * scenario. Scenarios put it in upstream error text (callback `error`,
 * `error_description`, token and userinfo error bodies), so a port that relays
 * provider text fails wherever it relays it.
 */
export const CANARY = "conformance-canary-3e9d71";

/** The fake upstream hosts a scenario's `configure.external` names: `upstream_hosts`, or its issuer's host. */
export function upstreamHosts(configure: Record<string, unknown> | undefined): string[] {
  const external = configure?.external as { upstream_hosts?: string[]; issuer?: string } | undefined;
  if (!external) return [];
  if (external.upstream_hosts) return external.upstream_hosts;
  if (typeof external.issuer === "string") {
    try {
      return [new URL(external.issuer).hostname];
    } catch {
      return [];
    }
  }
  return [];
}
const SAME_ANSWER_KEYS = ["call", "expect", "ignore", "cases"];
const CASE_KEYS = ["name", "steps", "args", "outbox", "events"];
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

/** The ops `language` has not built yet, by name, with each reason. */
export function pendingOps(ops: OpsFile, language: string): Map<string, string> {
  return new Map(
    Object.entries(ops.ops).flatMap(([op, spec]) => {
      const reason = spec.pending?.[language];
      return reason === undefined ? [] : [[op, reason] as const];
    }),
  );
}

/** Every op a scenario's steps call, nested and `before` steps included. */
export function scenarioOps(scenario: IdentityScenario): Set<string> {
  const found = new Set<string>();
  const walk = (value: unknown): void => {
    if (Array.isArray(value)) {
      value.forEach(walk);
    } else if (typeof value === "object" && value !== null) {
      const { call } = value as { call?: unknown };
      if (typeof call === "string") found.add(call);
      Object.values(value).forEach(walk);
    }
  };
  walk(scenario.steps);
  return found;
}

/** The identity defaults by name: `spec/identity.yaml`, plus `pbkdf2_iterations` and `max_key_set_bytes` from `spec/defaults.yaml`. */
export function loadIdentityDefaults(root = SUITE_ROOT): Map<string, number> {
  const spec = join(root, "..", "spec");
  const identity = parse(readFileSync(join(spec, "identity.yaml"), "utf8")) as { defaults: { name: string; value: number }[] };
  const shared = parse(readFileSync(join(spec, "defaults.yaml"), "utf8")) as { defaults: { name: string; value: unknown }[] };
  const map = new Map(identity.defaults.map(({ name, value }) => [name, value]));
  for (const name of ["pbkdf2_iterations", "max_key_set_bytes"]) {
    const found = shared.defaults.find((item) => item.name === name);
    if (typeof found?.value === "number") map.set(name, found.value);
  }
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
    if (single && ops.ops[step.call!]?.exact_outbox) {
      const outbox = (step.expect as IdentityExpect | undefined)?.outbox;
      if (!Array.isArray(outbox)) problems.push(`${where}: ${step.call} steps must list their outbox as an array`);
    }
    if (single && ops.ops[step.call!]?.exact_upstream) {
      const upstream = (step.expect as IdentityExpect | undefined)?.upstream;
      if (!Array.isArray(upstream)) problems.push(`${where}: ${step.call} steps must list their upstream requests as an array`);
    }
    if (step.call && !ops.ops[step.call]?.exact_upstream && step.expect && "upstream" in step.expect) {
      problems.push(`${where}: ${step.call} makes no upstream requests to expect`);
    }
    const hosts = upstreamHosts(scenario.configure);
    for (const route of Object.keys(step.upstream ?? {})) {
      const parsed = UPSTREAM_ROUTE.exec(route);
      if (!parsed) problems.push(`${where}: upstream route ${route} is not "METHOD https://host/path"`);
      else if (!hosts.includes(parsed[2]!)) problems.push(`${where}: upstream host ${parsed[2]} is not a configured upstream host`);
    }
    for (const host of Object.keys(step.upstream_metadata ?? {})) {
      if (!hosts.includes(host)) problems.push(`${where}: upstream host ${host} is not a configured upstream host`);
    }
    if (step.same_answer) {
      if (index !== flattenSteps(scenario.steps).length - 1) problems.push(`${where}: a same_answer step must be the last step`);
      problems.push(...lintSameAnswer(step.same_answer, where, ops, checkCall));
      for (const item of step.same_answer.cases ?? []) {
        problems.push(...lintScenario({ id: `${where} case ${item.name}`, title: "", numbered_ids: scenario.numbered_ids, steps: item.steps ?? [] }, ops));
      }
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

function lintSameAnswer(
  step: SameAnswer,
  where: string,
  ops: OpsFile,
  checkCall: (where: string, op: string, args: Record<string, unknown> | undefined) => void,
): string[] {
  const problems = unknownKeys(step, SAME_ANSWER_KEYS, `${where} same_answer`);
  if (!step.expect) problems.push(`${where}: same_answer needs the shared expect`);
  else {
    problems.push(...unknownKeys(step.expect, EXPECT_KEYS, `${where} same_answer expect`));
    if ("outbox" in step.expect) problems.push(`${where}: same_answer lists each case's outbox, not a shared one`);
    if (!("waited_ms" in step.expect)) problems.push(`${where}: same_answer expect must state waited_ms`);
  }
  const ignore = step.ignore ?? [];
  for (const key of ignore) {
    if (key !== "events") problems.push(`${where}: same_answer may ignore only events, not ${key}`);
  }
  const cases = step.cases ?? [];
  if (cases.length < 2) problems.push(`${where}: same_answer needs at least two cases`);
  if (!cases.some((item) => item.name === "unknown")) problems.push(`${where}: same_answer needs a case named unknown`);
  const names = cases.map((item) => item.name);
  if (new Set(names).size !== names.length) problems.push(`${where}: same_answer case names repeat`);
  const exactEvents = ops.ops[step.call]?.exact_events;
  if (exactEvents && !ignore.includes("events") && !Array.isArray(step.expect?.events)) {
    problems.push(`${where}: ${step.call} needs the shared events as an array`);
  }
  for (const item of cases) {
    const at = `${where} case ${item.name}`;
    problems.push(...unknownKeys(item, CASE_KEYS, at));
    if (!Array.isArray(item.steps)) problems.push(`${at}: needs steps, [] for none`);
    if (!Array.isArray(item.outbox)) problems.push(`${at}: needs its outbox as an array`);
    if (item.name === "unknown" && Array.isArray(item.outbox) && item.outbox.length) {
      problems.push(`${at}: an unknown case delivers nothing`);
    }
    if (exactEvents && ignore.includes("events") && !Array.isArray(item.events)) {
      problems.push(`${at}: ${step.call} needs this case's events as an array when events are ignored`);
    }
    if (!ignore.includes("events") && item.events !== undefined) {
      problems.push(`${at}: case events are only for a step that ignores events`);
    }
    checkCall(at, step.call, item.args);
  }
  return problems;
}

const CLOCK_REF = /\$\{(start|now)(_s)?((?:[+-]\d+)*)\}/g;
const WHOLE_CLOCK_REF = /^\$\{(start|now)(_s)?((?:[+-]\d+)*)\}$/;

/**
 * Resolves `${start}`, `${now}` and offsets such as `${start+N}`, `${now-N}` or
 * `${start+N-M}` to milliseconds, and `${now_s}` or `${now_s+N}` to whole
 * seconds with offsets in seconds (for JWT claims), then captures.
 */
export function resolve(value: unknown, vars: Vars): unknown {
  const clockOf = (name: string, seconds: string | undefined, delta: string | undefined): number => {
    const base = seconds ? Math.floor(Number(vars[name]) / 1000) : Number(vars[name]);
    return (delta?.match(/[+-]\d+/g) ?? []).reduce((sum, term) => sum + Number(term), base);
  };
  const walk = (item: unknown): unknown => {
    if (typeof item === "string") {
      const whole = WHOLE_CLOCK_REF.exec(item);
      if (whole) return clockOf(whole[1]!, whole[2], whole[3]);
      return item.replace(CLOCK_REF, (_, name: string, seconds?: string, delta?: string) => String(clockOf(name, seconds, delta)));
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

/** Holds each `passkey` and `passkeys` entry of a result to the fields `objects.passkey` lists. */
function objectProblems(op: string, ok: Record<string, unknown>, ops: OpsFile): string[] {
  const fields = ops.objects?.passkey;
  if (!fields) return [];
  const want = JSON.stringify([...fields].sort());
  const found = [
    ...(ok.passkey === undefined ? [] : [ok.passkey]),
    ...(Array.isArray(ok.passkeys) ? ok.passkeys : []),
  ];
  return found.flatMap((item, index) => {
    if (typeof item !== "object" || item === null || Array.isArray(item)) return [`${op}: passkey ${index} is not an object`];
    const got = JSON.stringify(Object.keys(item).sort());
    return got === want ? [] : [`${op}: passkey fields ${got}, spec says ${want}`];
  });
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
  if (answer.error !== undefined) {
    problems.push(...errorShapeProblems(op, answer.error, ops.external_error_codes, providerTextMaxChars()));
  }
  if (spec && answer.ok !== undefined) {
    if (answer.ok === null) {
      if (!spec.nullable) problems.push(`${op}: answered null but the op is not nullable`);
    } else if (typeof answer.ok !== "object" || Array.isArray(answer.ok)) {
      problems.push(`${op}: ok must be an object, got ${JSON.stringify(answer.ok)}`);
    } else {
      const got = Object.keys(answer.ok as object).sort();
      let want = [...spec.result].sort();
      if (spec.outcomes) {
        const status = (answer.ok as { status?: unknown }).status;
        const fields = typeof status === "string" && Object.hasOwn(spec.outcomes, status) ? spec.outcomes[status] : undefined;
        if (!fields) problems.push(`${op}: status ${JSON.stringify(status)} is not one of ${Object.keys(spec.outcomes).join(", ")}`);
        want = ["status", ...(fields ?? [])].sort();
      }
      if (JSON.stringify(got) !== JSON.stringify(want)) {
        problems.push(`${op}: result fields ${JSON.stringify(got)}, spec says ${JSON.stringify(want)}`);
      }
      problems.push(...objectProblems(op, answer.ok as Record<string, unknown>, ops));
    }
  }
  for (const entry of answer.outbox ?? []) {
    const kind = String(entry.kind);
    const entrySpec = ops.outbox?.[kind];
    if (!entrySpec) {
      problems.push(`${op}: outbox kind ${kind} is not in identity-ops.yaml`);
      continue;
    }
    const got = Object.keys(entry).filter((key) => key !== "kind").sort();
    const want = [...entrySpec.fields].sort();
    if (JSON.stringify(got) !== JSON.stringify(want)) {
      problems.push(`${op}: outbox ${kind} fields ${JSON.stringify(got)}, spec says ${JSON.stringify(want)}`);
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
 * and a positive retry, or `{ code }` alone for `unexpected` and the external
 * sign-in codes.
 */
let providerTextMax: number | undefined;
function providerTextMaxChars(): number {
  providerTextMax ??= loadIdentityDefaults().get("provider_text_max_chars");
  if (providerTextMax === undefined) throw new Error("spec/identity.yaml has no provider_text_max_chars default");
  return providerTextMax;
}

// oxlint-disable-next-line no-control-regex
const CONTROL_CHARACTER = /[\u0000-\u001F\u007F-\u009F]/;

/**
 * What rule external-error-message in `spec/identity.yaml` forbids in an
 * external sign-in error's message: a control character, or more than
 * `maxChars` of one quoted provider value, seen as a run of the `A`s that
 * scenarios' provider text carries.
 */
export function externalMessageProblems(op: string, message: string, maxChars: number): string[] {
  const problems: string[] = [];
  if (CONTROL_CHARACTER.test(message)) problems.push(`${op}: the error message has a control character: ${JSON.stringify(message)}`);
  if (message.includes("A".repeat(maxChars + 1))) {
    problems.push(`${op}: the error message quotes more than ${maxChars} characters of provider text`);
  }
  return problems;
}

export function errorShapeProblems(op: string, error: unknown, externalCodes: string[] = [], providerTextMax = 200): string[] {
  if (typeof error !== "object" || error === null || Array.isArray(error)) {
    return [`${op}: error must be an object, got ${JSON.stringify(error)}`];
  }
  const record = error as Record<string, unknown>;
  const keys = Object.keys(record).sort();
  if (typeof record.code !== "string" || record.code === "") return [`${op}: error needs a code`];
  if (externalCodes.includes(record.code)) {
    if (keys.join() !== "code,message" || typeof record.message !== "string") {
      return [`${op}: a ${record.code} error carries its code and the library's message, got ${JSON.stringify(keys)}`];
    }
    return externalMessageProblems(op, record.message, providerTextMax);
  }
  if (record.code === "unexpected") {
    return keys.length === 1 ? [] : [`${op}: a ${record.code} error carries only its code, got ${JSON.stringify(keys)}`];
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

/** The secrets a call handed the delivery hooks: every outbox `token` and `code`. */
export function outboxSecrets(answer: CallAnswer): string[] {
  return (answer.outbox ?? []).flatMap((entry) =>
    ["token", "code"].map((key) => entry[key]).filter((value): value is string => typeof value === "string" && value !== ""),
  );
}

// A short secret, such as a deliberately weak password, would match ordinary words inside longer strings.
const SUBSTRING_SECRET_LENGTH = 8;

/** Every place a known secret occurs in `value`: as a whole string, or inside one when it is long enough. */
export function leaks(value: unknown, secrets: Iterable<string>, path: string): string[] {
  const found: string[] = [];
  const list = [...secrets];
  const walk = (item: unknown, at: string): void => {
    if (typeof item === "string") {
      for (const secret of list) {
        if (item === secret || (secret.length >= SUBSTRING_SECRET_LENGTH && item.includes(secret))) {
          found.push(`${at} carries a secret`);
          return;
        }
      }
    } else if (Array.isArray(item)) item.forEach((inner, index) => walk(inner, `${at}.${index}`));
    else if (typeof item === "object" && item !== null) {
      for (const [key, inner] of Object.entries(item)) walk(inner, `${at}.${key}`);
    }
  };
  walk(value, path);
  return found;
}

/**
 * Tokens and codes appear only in the outbox, and passwords nowhere in an
 * answer: checks one call's answer against the scenario's secrets so far,
 * plus the secrets this call delivered.
 */
export function secretProblems(answer: CallAnswer, secrets: Set<string>, passwords: Set<string>): string[] {
  const all = new Set([...secrets, ...passwords, ...outboxSecrets(answer)]);
  return [
    ...leaks(answer.ok, all, "ok"),
    ...leaks(answer.error, all, "error"),
    ...leaks(answer.events, all, "events"),
    ...leaks(answer.before_answers, all, "before_answers"),
    ...leaks(answer.outbox, passwords, "outbox"),
  ];
}

const unlogged = new Set<string>();
const reported = new Set<string>();

/**
 * Whether the harness wrote a secret to its log: every secret of eight
 * characters or more seen so far, since a log line can land after its
 * scenario ends. `CONFORMANCE_HARNESS_LOG` names the file that receives the
 * harness's stdout and stderr; without it nothing is checked. A secret is
 * reported once, so one leak does not fail every scenario after it.
 */
export function logProblems(secrets: Iterable<string>, path = process.env.CONFORMANCE_HARNESS_LOG): string[] {
  if (!path) return [];
  for (const secret of secrets) if (secret.length >= SUBSTRING_SECRET_LENGTH && !reported.has(secret)) unlogged.add(secret);
  const log = readFileSync(path, "utf8");
  const found = [...unlogged].filter((secret) => log.includes(secret));
  for (const secret of found) {
    unlogged.delete(secret);
    reported.add(secret);
  }
  return found.map((secret) => `line ${log.slice(0, log.indexOf(secret)).split("\n").length} of the harness log carries a secret`);
}

/** The fields two `same_answer` answers are compared on. */
function comparable(answer: CallAnswer, ignore: string[]): unknown {
  const { now_ms: _now, waited_ms: _waited, outbox: _outbox, ...rest } = answer as CallAnswer & { now_ms?: number };
  if (ignore.includes("events")) delete rest.events;
  return rest;
}

/**
 * Checks a `same_answer` step's answers: each case meets the shared expect
 * and its own outbox (and its own events when events are ignored), and every
 * answer is equal apart from ignored events, timing and the outbox.
 */
export function sameAnswerProblems(step: SameAnswer, answers: CallAnswer[], vars: Vars[]): string[] {
  const problems: string[] = [];
  const ignore = step.ignore ?? [];
  step.cases.forEach((item, index) => {
    const answer = answers[index]!;
    const at = `case ${item.name}`;
    try {
      const { events: _shared, ...rest } = step.expect;
      const want = !ignore.includes("events") ? step.expect : item.events === undefined ? rest : { ...rest, events: item.events };
      expectAnswer(answer, want, at, vars[index]!);
    } catch (error) {
      problems.push((error as Error).message);
    }
    problems.push(...match(answer.outbox ?? [], resolve(item.outbox, vars[index]!), `${at} outbox`));
  });
  const first = JSON.stringify(comparable(answers[0]!, ignore));
  answers.slice(1).forEach((answer, index) => {
    const other = JSON.stringify(comparable(answer, ignore));
    if (other !== first) problems.push(`case ${step.cases[index + 1]!.name} answered ${other}, case ${step.cases[0]!.name} answered ${first}`);
  });
  return problems;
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

// Headers every HTTP client sets on its own; scenarios match the ones the library chose.
const TRANSPORT_HEADERS = new Set(["host", "connection", "content-length", "x-forwarded-host", "user-agent", "accept-encoding", "accept-language", "sec-fetch-mode"]);

function show(value: unknown): string {
  return value === undefined ? "absent" : JSON.stringify(value);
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
  if ("outbox" in want) problems.push(...match(answer.outbox ?? [], want.outbox, "outbox"));
  if ("waited_ms" in want) problems.push(...match(answer.waited_ms, want.waited_ms, "waited_ms"));
  if ("before_answers" in want) problems.push(...match(answer.before_answers ?? [], want.before_answers, "before_answers"));
  if ("upstream" in want) problems.push(...match(answer.upstream ?? [], want.upstream, "upstream"));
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
 * scenario. Every answer is held to the secrets rule: a delivered token or
 * code, or a password sent, never shows up in a later result, error or event,
 * or in the harness's log when `CONFORMANCE_HARNESS_LOG` names it.
 */
export async function runIdentityScenario(target: string, scenario: IdentityScenario, ops: OpsFile): Promise<void> {
  const secrets = new Set<string>([CANARY]);
  const passwords = new Set<string>();
  const runs: Run[] = [];
  const checkLog = (): void => {
    const problems = logProblems([...secrets, ...passwords]);
    if (problems.length) throw new Error(`${scenario.id}, or a scenario before it: ${problems.join("; ")}`);
  };
  const begin = async (): Promise<Run> => {
    const run = await startRun(target, scenario, ops, secrets, passwords);
    runs.push(run);
    return run;
  };
  try {
    const run = await begin();
    const steps = flattenSteps(scenario.steps);
    for (const [index, step] of steps.entries()) {
      const where = `${scenario.id} step ${index + 1}`;
      if (!step.same_answer) {
        await run.step(step, where);
        continue;
      }
      await run.checkFired(`${where} (before the cases)`);
      const { same_answer: same } = step;
      const answers: CallAnswer[] = [];
      const caseVars: Vars[] = [];
      for (const item of same.cases) {
        const at = `${where} case ${item.name}`;
        const fresh = await begin();
        for (const [n, inner] of flattenSteps(item.steps).entries()) await fresh.step(inner, `${at} step ${n + 1}`);
        answers.push(await fresh.call(same.call, resolve(item.args, fresh.vars), at));
        caseVars.push({ ...fresh.vars });
        await fresh.checkFired(at);
      }
      const problems = sameAnswerProblems(same, answers, caseVars);
      if (problems.length) throw new Error(`${where}:\n  ${problems.join("\n  ")}`);
      checkLog();
      return;
    }
    await run.checkFired(`${scenario.id} end`);
    checkLog();
  } finally {
    await Promise.all(runs.map((run) => run.close()));
  }
}

interface Run {
  vars: Vars;
  call(op: string, args: unknown, where: string): Promise<CallAnswer>;
  step(step: IdentityStep, where: string): Promise<void>;
  checkFired(where: string): Promise<void>;
  close(): Promise<void>;
}

/** The S256 challenge of a PKCE verifier. */
function s256(verifier: string): string {
  return createHash("sha256").update(verifier).digest("base64url");
}

/** The token strings a scripted upstream answer hands the library: upstream tokens are secrets too. */
function scriptedTokens(responses: ScriptedResponse | ScriptedResponse[]): string[] {
  return (Array.isArray(responses) ? responses : [responses]).flatMap((response) => {
    const json = response.json as Record<string, unknown> | undefined;
    if (typeof json !== "object" || json === null) return [];
    return ["access_token", "refresh_token", "id_token"]
      .map((key) => json[key])
      .filter((value): value is string => typeof value === "string" && value.length >= SUBSTRING_SECRET_LENGTH);
  });
}

/**
 * Starts one fake upstream per host, each answering OpenID Connect discovery
 * and its JWKS as its public `https://` self. Like most OpenID providers, it
 * answers 404 at the RFC 8414 path until a scenario scripts that route.
 */
async function startUpstreams(hosts: string[]): Promise<Map<string, FakeServer>> {
  const fakes = new Map<string, FakeServer>();
  for (const host of hosts) {
    const fake = new FakeServer();
    await fake.start();
    fake.patchMetadata(fakeMetadata(`https://${host}`));
    fake.serveJwks(await fakeJwks());
    fake.script({ "GET /.well-known/oauth-authorization-server": { status: 404 } });
    fakes.set(host, fake);
  }
  return fakes;
}

async function startRun(target: string, scenario: IdentityScenario, ops: OpsFile, secrets: Set<string>, passwords: Set<string>): Promise<Run> {
  const vars: Vars = { start: START_MS, now: START_MS };
  const reset = await post(target, "/__conformance/identity/reset", undefined);
  if (reset.status !== 204) throw new Error(`reset answered ${reset.status}`);
  const configure = { password: { iterations: 10 }, ...(resolve(scenario.configure ?? {}, vars) as object) } as Record<string, unknown>;
  const fakes = await startUpstreams(upstreamHosts(scenario.configure));
  const challenges = new Set<string>();
  const passkeyOrigins = (configure.passkeys as { origins?: unknown } | undefined)?.origins;
  const authenticator = new Authenticator(Array.isArray(passkeyOrigins) ? String(passkeyOrigins[0]) : undefined);
  const evaluate = (args: unknown): unknown => evaluateArgs(authenticate(args, authenticator), Number(vars.now));
  let seen = 0;
  if (configure.external) {
    const { upstream_hosts: _hosts, ...external } = configure.external as Record<string, unknown>;
    if (typeof external.client_secret === "string" && external.client_secret !== "") secrets.add(external.client_secret);
    if (typeof external.private_key === "string") secrets.add(external.private_key);
    configure.external = { ...external, upstream: Object.fromEntries([...fakes].map(([host, fake]) => [host, fake.url])) };
  }
  const close = async (): Promise<void> => {
    await Promise.all([...fakes.values()].map((fake) => fake.close()));
  };
  const received = (where: string): UpstreamRequest[] => {
    const fresh: (ReceivedRequest & { host: string })[] = [];
    for (const [host, fake] of fakes) for (const request of fake.all()) if (request.seq > seen) fresh.push({ ...request, host });
    fresh.sort((a, b) => a.seq - b.seq);
    seen = Math.max(seen, ...fresh.map((request) => request.seq));
    return fresh.map((request) => {
      const forwarded = request.headers["x-forwarded-host"];
      if (forwarded !== request.host) {
        throw new Error(`${where}: the harness transport sent a request for ${request.host} with x-forwarded-host ${show(forwarded)}`);
      }
      return {
        method: request.method,
        url: `https://${request.host}${request.path}`,
        query: request.query,
        form: request.form,
        headers: Object.fromEntries(Object.entries(request.headers).filter(([key]) => !TRANSPORT_HEADERS.has(key))),
      };
    });
  };
  const unchecked = (where: string): void => {
    if (fakes.size && received(where).length) throw new Error(`${where}: a repeated or parallel step made upstream requests, which only single calls check`);
  };
  const learnVerifiers = (requests: UpstreamRequest[], where: string): void => {
    for (const request of requests) {
      const verifier = request.form.code_verifier;
      if (typeof verifier !== "string") continue;
      if (!challenges.has(s256(verifier))) {
        throw new Error(`${where}: the token request's code_verifier matches no code_challenge an external.start sent`);
      }
      secrets.add(verifier);
    }
  };
  const learnChallenge = (op: string, answer: CallAnswer): void => {
    if (op !== "external.start") return;
    const challenge = pick(answer, "ok.url.query.code_challenge");
    if (typeof challenge === "string") challenges.add(challenge);
  };
  const configured = await post(target, "/__conformance/identity/configure", configure);
  if (configured.status === 400) {
    await close();
    throw new Unsupported(`configure refused: ${JSON.stringify(configured.json)}`);
  }
  if (configured.status !== 204) {
    await close();
    throw new Error(`configure answered ${configured.status}`);
  }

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

  const remember = (args: unknown): void => {
    const password = (args as { password?: unknown } | null)?.password;
    if (typeof password === "string" && password !== "") passwords.add(password);
  };
  const checked = (op: string, answer: CallAnswer, where: string): void => {
    if (answer.unmapped?.length) {
      throw new Error(`${where}: the harness transport was asked for unmapped upstreams: ${answer.unmapped.join(", ")}`);
    }
    if (answer.redirects_followed?.length) {
      throw new Error(`${where}: the library sent requests that would follow a redirect: ${answer.redirects_followed.join(", ")}`);
    }
    learnChallenge(op, answer);
    const shape = shapeProblems(op, answer, ops);
    if (shape.length) throw new Error(`${where}: ${shape.join("; ")}`);
    const leaked = secretProblems(answer, secrets, passwords);
    if (leaked.length) throw new Error(`${where}: ${leaked.join("; ")}`);
    for (const secret of outboxSecrets(answer)) secrets.add(secret);
  };

  const call = async (op: string, args: unknown, where: string): Promise<CallAnswer> => {
    const evaluated = evaluate(args);
    remember(evaluated);
    const response = await post(target, "/__conformance/identity/call", { op, args: evaluated });
    if (response.status === 404) throw new Unsupported(`${where}: harness does not serve ${op}`);
    if (response.status !== 200) throw new Error(`${where}: call answered ${response.status} ${JSON.stringify(response.json)}`);
    const answer = response.json as CallAnswer & { now_ms?: number };
    if (typeof answer.now_ms === "number") vars.now = answer.now_ms;
    if (fakes.size) {
      answer.upstream = received(where);
      learnVerifiers(answer.upstream, where);
    }
    checked(op, answer, where);
    return answer;
  };

  const step = async (step: IdentityStep, where: string): Promise<void> => {
    if (step.clock) {
      const body = resolve(step.clock, vars);
      const response = await post(target, "/__conformance/clock", body);
      if (response.status !== 200) throw new Error(`${where}: clock answered ${response.status}`);
      vars.now = (response.json as { now_ms: number }).now_ms;
      return;
    }
    if (step.faults) {
      await checkFired(`${where} (before replacing faults)`);
      armed = resolve(step.faults, vars) as Record<string, { optional?: boolean }>;
      const response = await post(target, "/__conformance/identity/faults", armed);
      if (response.status === 400) throw new Unsupported(`${where}: faults refused: ${JSON.stringify(response.json)}`);
      if (response.status !== 204) throw new Error(`${where}: faults answered ${response.status}`);
      return;
    }
    if (step.upstream) {
      for (const [route, responses] of Object.entries(step.upstream)) {
        const [, method, host, path] = UPSTREAM_ROUTE.exec(route)!;
        const scripted = (await signAll(resolve(responses, vars))) as ScriptedResponse | ScriptedResponse[];
        for (const token of scriptedTokens(scripted)) secrets.add(token);
        fakes.get(host!)!.script({ [`${method} ${path}`]: scripted });
      }
      return;
    }
    if (step.upstream_metadata) {
      for (const [host, patch] of Object.entries(step.upstream_metadata)) {
        fakes.get(host)!.patchMetadata(resolve(patch, vars) as Record<string, unknown>);
      }
      return;
    }
    if (step.same_answer) throw new Error(`${where}: a same_answer step cannot run inside a case`);
    if (step.parallel) {
      const { call: op, args, count } = step.parallel;
      const resolved = evaluate(resolve(args ?? {}, vars));
      remember(resolved);
      const response = await post(target, "/__conformance/identity/parallel", {
        calls: Array.from({ length: count }, () => ({ op, args: resolved })),
      });
      if (response.status === 404) throw new Unsupported(`${where}: harness does not serve ${op}`);
      if (response.status !== 200) throw new Error(`${where}: parallel answered ${response.status}`);
      const answers = (response.json as { answers: CallAnswer[] }).answers;
      unchecked(where);
      for (const answer of answers) checked(op, answer, where);
      expectParallel(answers, step.expect as ParallelExpect | undefined, where);
      return;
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
        args: evaluate(resolve(step.args ?? {}, { ...vars, ...extra })),
      }));
      for (const item of calls) remember(item.args);
      const response = await post(target, "/__conformance/identity/batch", { calls });
      if (response.status === 404) throw new Unsupported(`${where}: harness does not serve ${op}`);
      if (response.status !== 200) throw new Error(`${where}: batch answered ${response.status}`);
      const answers = (response.json as { answers: (CallAnswer & { now_ms?: number })[] }).answers;
      unchecked(where);
      const lastNow = answers.at(-1)?.now_ms;
      if (typeof lastNow === "number") vars.now = lastNow;
      answers.forEach((answer, n) => {
        checked(op, answer, `${where} #${n + 1}`);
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
      return;
    }
    const answer = await call(op, resolve(step.args ?? {}, vars), where);
    for (const [name, path] of Object.entries(step.capture ?? {})) {
      const value = pick(answer, path);
      if (value === undefined) {
        throw new Error(`${where}: capture ${name} found nothing at ${path}: ${JSON.stringify(answer)}`);
      }
      vars[name] = value;
    }
    expectAnswer(answer, credentialIds(step.expect, authenticator) as IdentityExpect | undefined, where, vars);
  };

  return { vars, call, step, checkFired, close };
}
