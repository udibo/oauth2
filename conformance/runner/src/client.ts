import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

import { parse } from "yaml";

import type { FakeServer, ReceivedRequest, ScriptedResponse } from "./fake-server.ts";
import { interpolate, match, type Vars } from "./match.ts";
import { collectParams, type Params } from "./params.ts";
import { loadSeed, mergeSeed, SUITE_ROOT } from "./scenario.ts";
import { signAll } from "./sign.ts";

/** The time a client harness clock starts at after `reset`, in seconds. */
export const CLIENT_CLOCK_SECONDS = 1767225600;

/** What a client harness command's result or a received request must look like. */
export interface ClientExpect {
  status?: unknown;
  json?: unknown;
  authorize_url?: { url?: unknown; query?: Record<string, unknown> };
  count?: unknown;
  request?: unknown;
  location?: unknown;
}

/**
 * One step of a client scenario. A client scenario sets exactly one of
 * `fake`, `client`, `received` or `clock`; a cross scenario one of `client`,
 * `visit` or `clock`.
 */
export interface ClientStep {
  fake?: Record<string, ScriptedResponse | ScriptedResponse[]>;
  visit?: string;
  client?: string;
  with?: Record<string, unknown>;
  received?: string;
  index?: number;
  clock?: { set: number } | { advance: number };
  expect?: ClientExpect;
  capture?: Record<string, string>;
}

/** One client scenario. */
export interface ClientScenario {
  id: string;
  title: string;
  /** For a cross scenario, a patch onto the `default` seed the server harness resets to. */
  seed?: Record<string, unknown>;
  steps: ClientStep[];
}

/** Which suite a scenario file belongs to: the client suite against the fake server, or the cross run against a real server harness. */
export type ClientSuite = "client" | "cross";

/** A client scenario file: one area of client behavior. */
export interface ClientScenarioFile {
  path: string;
  area: string;
  scenarios: ClientScenario[];
}

const KINDS = {
  client: ["fake", "client", "received", "clock"],
  cross: ["client", "visit", "clock"],
} as const;
const DIRS = { client: "client-scenarios", cross: "cross-scenarios" } as const;

function idPattern(suite: ClientSuite): RegExp {
  return new RegExp(`^${suite}(?:[.-][a-z0-9]+)+$`);
}
const COMMANDS = new Set([
  "configure",
  "authorize",
  "callback",
  "refresh",
  "logout",
  "revoke",
  "request",
  "device_authorize",
  "device_poll",
  "reset",
]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(path: string, message: string): never {
  throw new Error(`${path}: ${message}`);
}

function validateStep(path: string, step: unknown, suite: ClientSuite): ClientStep {
  if (!isRecord(step)) fail(path, "a step must be a mapping");
  const kinds: readonly string[] = KINDS[suite];
  if (kinds.filter((kind) => kind in step).length !== 1) {
    fail(path, `a step needs exactly one of ${kinds.join(", ")}`);
  }
  const allowed = new Set<string>([...kinds, "with", "index", "expect", "capture"]);
  for (const key of Object.keys(step)) {
    if (!allowed.has(key)) fail(path, `unknown step key "${key}"`);
  }
  if (step.client !== undefined && !COMMANDS.has(String(step.client))) {
    fail(path, `unknown client command ${String(step.client)}`);
  }
  if (step.fake !== undefined && !isRecord(step.fake)) fail(path, "fake must map routes to responses");
  if (step.received !== undefined && !/^[A-Z]+ \//.test(String(step.received))) {
    fail(path, 'received must name a route such as "POST /token"');
  }
  if (step.visit !== undefined && typeof step.visit !== "string") fail(path, "visit must be a URL");
  if (
    (step.expect !== undefined || step.capture !== undefined) &&
    !step.client &&
    !step.received &&
    step.visit === undefined
  ) {
    fail(path, "expect and capture belong to a client, received or visit step");
  }
  return step as ClientStep;
}

/** Parses and validates one client (or, with `suite` `"cross"`, cross) scenario file. */
export function parseClientScenarioFile(
  path: string,
  source: string,
  suite: ClientSuite = "client",
): ClientScenarioFile {
  const ID = idPattern(suite);
  const data: unknown = parse(source);
  if (!isRecord(data)) fail(path, "a scenario file must be a mapping");
  if (typeof data.area !== "string" || !ID.test(data.area)) {
    fail(path, `area must be a lowercase dotted name starting with ${suite}.`);
  }
  if (!Array.isArray(data.scenarios) || data.scenarios.length === 0) {
    fail(path, "scenarios must be a non-empty list");
  }
  const area = data.area;
  const scenarios = data.scenarios.map((entry: unknown, index): ClientScenario => {
    const where = `${path} scenarios[${index}]`;
    if (!isRecord(entry)) fail(where, "a scenario must be a mapping");
    if (typeof entry.id !== "string" || !entry.id.startsWith(`${area}.`) || !ID.test(entry.id)) {
      fail(where, `id must be a lowercase dotted name starting with "${area}."`);
    }
    if (typeof entry.title !== "string" || !entry.title) fail(where, "title must be a non-empty string");
    if (!Array.isArray(entry.steps) || entry.steps.length === 0) fail(where, "steps must be a non-empty list");
    if (entry.seed !== undefined && (suite !== "cross" || !isRecord(entry.seed))) {
      fail(where, "seed is a mapping, and only cross scenarios take one");
    }
    return {
      id: entry.id,
      title: entry.title,
      ...(entry.seed ? { seed: entry.seed as Record<string, unknown> } : {}),
      steps: entry.steps.map((step: unknown, n) => validateStep(`${where} steps[${n}]`, step, suite)),
    };
  });
  return { path, area, scenarios };
}

/** Loads every file under `client-scenarios/` (or `cross-scenarios/`) and checks ids are unique. */
export function loadClientScenarioFiles(
  root: string = SUITE_ROOT,
  suite: ClientSuite = "client",
): ClientScenarioFile[] {
  const dir = join(root, DIRS[suite]);
  const files = readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile() && /\.ya?ml$/.test(entry.name))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort()
    .map((file) =>
      parseClientScenarioFile(relative(root, file).replaceAll("\\", "/"), readFileSync(file, "utf8"), suite),
    );
  const seen = new Map<string, string>();
  for (const file of files) {
    for (const { id } of file.scenarios) {
      const other = seen.get(id);
      if (other) throw new Error(`${file.path}: id ${id} is also used in ${other}`);
      seen.set(id, file.path);
    }
  }
  return files;
}

interface CommandResult {
  status: number;
  json: unknown;
}

async function command(target: string, path: string, body: unknown): Promise<CommandResult> {
  const response = await fetch(new URL(`/__conformance/${path}`, target), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body ?? {}),
  });
  const text = await response.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = text;
  }
  return { status: response.status, json };
}

function readPath(value: unknown, path: string[]): unknown {
  let current = value;
  for (const key of path) {
    if (typeof current !== "object" || current === null) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

function authorizeUrl(json: unknown): { url: string | undefined; query: Params } {
  const raw = readPath(json, ["url"]);
  if (typeof raw !== "string" || !URL.canParse(raw)) return { url: undefined, query: {} };
  const url = new URL(raw);
  return { url: `${url.origin}${url.pathname}`, query: collectParams(url.searchParams) };
}

/** Reads `status`, `json.<path>`, `authorize_url.query.<name>` or, for a received request, `<field>.<path>`. */
function captureFrom(subject: unknown, source: string): unknown {
  const [head, ...rest] = source.split(".");
  if (head === "authorize_url") {
    const parts = authorizeUrl(readPath(subject, ["json"]));
    if (rest.length === 0) return readPath(subject, ["json", "url"]);
    if (rest[0] === "query") return parts.query[rest.slice(1).join(".")];
  }
  return readPath(subject, [head!, ...rest]);
}

function checkResult(result: CommandResult, expected: ClientExpect): string[] {
  const problems: string[] = [];
  if (expected.status !== undefined) problems.push(...match(result.status, expected.status, "status"));
  if (expected.json !== undefined) problems.push(...match(result.json, expected.json, "json"));
  if (expected.authorize_url) {
    const parts = authorizeUrl(result.json);
    if (expected.authorize_url.url !== undefined) {
      problems.push(...match(parts.url, expected.authorize_url.url, "authorize_url"));
    }
    if (expected.authorize_url.query) {
      problems.push(...match(parts.query, expected.authorize_url.query, "authorize_url.query"));
    }
  }
  return problems;
}

function pick(requests: ReceivedRequest[], index: number): ReceivedRequest | undefined {
  return requests.at(index);
}

async function runStep(
  target: string,
  fake: FakeServer,
  step: ClientStep,
  vars: Vars,
  label: string,
): Promise<void> {
  if (step.fake) {
    fake.script((await signAll(interpolate(step.fake, vars))) as Record<string, ScriptedResponse | ScriptedResponse[]>);
    return;
  }
  if (step.clock) {
    const result = await command(target, "clock", step.clock);
    if (result.status >= 400) throw new Error(`${label}: harness refused clock: ${JSON.stringify(result.json)}`);
    const now = readPath(result.json, ["now"]);
    if (typeof now === "number") {
      vars.now = now;
      vars.now_plus_hour = now + 3600;
    }
    return;
  }
  const expected = step.expect ? (interpolate(step.expect, vars) as ClientExpect) : undefined;
  let subject: unknown;
  let problems: string[] = [];
  if (step.client) {
    const result = await command(target, `client/${step.client}`, interpolate(step.with ?? {}, vars));
    subject = result;
    if (expected) problems = checkResult(result, expected);
  } else {
    const requests = fake.received(step.received!);
    const request = pick(requests, step.index ?? -1);
    subject = request;
    if (expected?.count !== undefined) problems.push(...match(requests.length, expected.count, "count"));
    if (expected?.request !== undefined) problems.push(...match(request, expected.request, "request"));
  }
  if (problems.length > 0) {
    throw new Error(
      `${label} ${step.client ?? step.received}:\n- ${problems.join("\n- ")}\ngot:\n${JSON.stringify(subject, null, 2).slice(0, 2000)}`,
    );
  }
  for (const [name, source] of Object.entries(step.capture ?? {})) {
    const value = captureFrom(subject, source);
    if (value === undefined) {
      throw new Error(`${label}: capture ${name} from ${source} found nothing\ngot:\n${JSON.stringify(subject)}`);
    }
    vars[name] = value;
  }
}

interface VisitResult {
  status: number;
  location: string | undefined;
  query: Params;
}

async function visit(url: string): Promise<VisitResult> {
  const response = await fetch(url, { redirect: "manual" });
  await response.body?.cancel();
  const location = response.headers.get("location") ?? undefined;
  const query =
    location !== undefined && URL.canParse(location, url)
      ? collectParams(new URL(location, url).searchParams)
      : {};
  return { status: response.status, location, query };
}

async function resetServer(serverTarget: string, seed: Record<string, unknown>): Promise<void> {
  const reset = await command(serverTarget, "reset", seed);
  if (reset.status >= 400) throw new Error(`server harness refused reset: ${JSON.stringify(reset.json)}`);
}

async function runCrossStep(
  clientTarget: string,
  serverTarget: string,
  step: ClientStep,
  vars: Vars,
  label: string,
): Promise<void> {
  if (step.clock) {
    const result = await command(serverTarget, "clock", step.clock);
    if (result.status >= 400) throw new Error(`${label}: server harness refused clock: ${JSON.stringify(result.json)}`);
    return;
  }
  const expected = step.expect ? (interpolate(step.expect, vars) as ClientExpect) : undefined;
  let subject: unknown;
  const problems: string[] = [];
  if (step.client) {
    const result = await command(clientTarget, `client/${step.client}`, interpolate(step.with ?? {}, vars));
    subject = result;
    if (expected) problems.push(...checkResult(result, expected));
  } else {
    const result = await visit(String(interpolate(step.visit, vars)));
    subject = result;
    if (expected?.status !== undefined) problems.push(...match(result.status, expected.status, "status"));
    if (expected?.location !== undefined) {
      problems.push(...match({ url: result.location, query: result.query }, expected.location, "location"));
    }
  }
  if (problems.length > 0) {
    throw new Error(
      `${label} ${step.client ?? "visit"}:\n- ${problems.join("\n- ")}\ngot:\n${JSON.stringify(subject, null, 2).slice(0, 2000)}`,
    );
  }
  for (const [name, source] of Object.entries(step.capture ?? {})) {
    const value = captureFrom(subject, source);
    if (value === undefined) {
      throw new Error(`${label}: capture ${name} from ${source} found nothing\ngot:\n${JSON.stringify(subject)}`);
    }
    vars[name] = value;
  }
}

/**
 * Resets the server harness to the `default` seed with the scenario's patch
 * and resets the client harness, then runs the steps with `issuer` and
 * `target` (both the server harness) and `client_target` defined. A `visit`
 * step GETs a URL without following redirects; it expects `status` and
 * `location` (`url`, `query`) and captures `location` or `query.<name>`.
 */
export async function runCrossScenario(
  clientTarget: string,
  serverTarget: string,
  scenario: ClientScenario,
): Promise<void> {
  const base = loadSeed("default");
  await resetServer(serverTarget, scenario.seed ? mergeSeed(base, scenario.seed) : base);
  const reset = await command(clientTarget, "client/reset", {});
  if (reset.status >= 400) throw new Error(`client harness refused reset: ${JSON.stringify(reset.json)}`);
  const origin = new URL(serverTarget).origin;
  const vars: Vars = { issuer: origin, target: origin, client_target: new URL(clientTarget).origin };
  for (const [index, step] of scenario.steps.entries()) {
    await runCrossStep(clientTarget, serverTarget, step, vars, `step ${index + 1}`);
  }
}

/**
 * Resets the client harness and the fake server, then runs the scenario's
 * steps in order with `issuer` (the fake server), `target` (the harness),
 * `now` and `now_plus_hour` (the harness clock, in seconds) defined; `$signed`
 * values in `fake` scripts are signed with the key the fake server's JWKS
 * publishes. Throws on the first difference.
 */
export async function runClientScenario(
  target: string,
  fake: FakeServer,
  scenario: ClientScenario,
): Promise<void> {
  fake.reset();
  const reset = await command(target, "client/reset", {});
  if (reset.status >= 400) throw new Error(`client harness refused reset: ${JSON.stringify(reset.json)}`);
  const vars: Vars = {
    issuer: fake.url,
    target: new URL(target).origin,
    now: CLIENT_CLOCK_SECONDS,
    now_plus_hour: CLIENT_CLOCK_SECONDS + 3600,
  };
  for (const [index, step] of scenario.steps.entries()) {
    await runStep(target, fake, step, vars, `step ${index + 1}`);
  }
}
