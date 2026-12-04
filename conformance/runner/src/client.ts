import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

import { parse } from "yaml";

import type { FakeServer, ReceivedRequest, ScriptedResponse } from "./fake-server.ts";
import { interpolate, match, type Vars } from "./match.ts";
import { SUITE_ROOT } from "./scenario.ts";

/** What a client harness command's result or a received request must look like. */
export interface ClientExpect {
  status?: unknown;
  json?: unknown;
  authorize_url?: { url?: unknown; query?: Record<string, unknown> };
  count?: unknown;
  request?: unknown;
}

/** One step of a client scenario. Exactly one of `fake`, `client`, `received` or `clock` is set. */
export interface ClientStep {
  fake?: Record<string, ScriptedResponse | ScriptedResponse[]>;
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
  steps: ClientStep[];
}

/** A client scenario file: one area of client behavior. */
export interface ClientScenarioFile {
  path: string;
  area: string;
  scenarios: ClientScenario[];
}

const ID = /^client(?:[.-][a-z0-9]+)+$/;
const KINDS = ["fake", "client", "received", "clock"] as const;
const COMMANDS = new Set(["configure", "authorize", "callback", "refresh", "revoke", "request", "reset"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(path: string, message: string): never {
  throw new Error(`${path}: ${message}`);
}

function validateStep(path: string, step: unknown): ClientStep {
  if (!isRecord(step)) fail(path, "a step must be a mapping");
  const kinds = KINDS.filter((kind) => kind in step);
  if (kinds.length !== 1) fail(path, `a step needs exactly one of ${KINDS.join(", ")}`);
  const allowed = new Set<string>([...KINDS, "with", "index", "expect", "capture"]);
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
  if ((step.expect !== undefined || step.capture !== undefined) && !step.client && !step.received) {
    fail(path, "expect and capture belong to a client or received step");
  }
  return step as ClientStep;
}

/** Parses and validates one client scenario file. */
export function parseClientScenarioFile(path: string, source: string): ClientScenarioFile {
  const data: unknown = parse(source);
  if (!isRecord(data)) fail(path, "a scenario file must be a mapping");
  if (typeof data.area !== "string" || !ID.test(data.area)) {
    fail(path, "area must be a lowercase dotted name starting with client.");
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
    return {
      id: entry.id,
      title: entry.title,
      steps: entry.steps.map((step: unknown, n) => validateStep(`${where} steps[${n}]`, step)),
    };
  });
  return { path, area, scenarios };
}

/** Loads every file under `client-scenarios/` and checks ids are unique. */
export function loadClientScenarioFiles(root: string = SUITE_ROOT): ClientScenarioFile[] {
  const dir = join(root, "client-scenarios");
  const files = readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile() && /\.ya?ml$/.test(entry.name))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort()
    .map((file) =>
      parseClientScenarioFile(relative(root, file).replaceAll("\\", "/"), readFileSync(file, "utf8")),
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

function authorizeUrl(json: unknown): { url: string | undefined; query: Record<string, string> } {
  const raw = readPath(json, ["url"]);
  if (typeof raw !== "string" || !URL.canParse(raw)) return { url: undefined, query: {} };
  const url = new URL(raw);
  return { url: `${url.origin}${url.pathname}`, query: Object.fromEntries(url.searchParams) };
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
    fake.script(interpolate(step.fake, vars) as Record<string, ScriptedResponse | ScriptedResponse[]>);
    return;
  }
  if (step.clock) {
    const result = await command(target, "clock", step.clock);
    if (result.status >= 400) throw new Error(`${label}: harness refused clock: ${JSON.stringify(result.json)}`);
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

/**
 * Resets the client harness and the fake server, then runs the scenario's
 * steps in order with `issuer` (the fake server) and `target` (the harness)
 * defined; throws on the first difference.
 */
export async function runClientScenario(
  target: string,
  fake: FakeServer,
  scenario: ClientScenario,
): Promise<void> {
  fake.reset();
  const reset = await command(target, "client/reset", {});
  if (reset.status >= 400) throw new Error(`client harness refused reset: ${JSON.stringify(reset.json)}`);
  const vars: Vars = { issuer: fake.url, target: new URL(target).origin };
  for (const [index, step] of scenario.steps.entries()) {
    await runStep(target, fake, step, vars, `step ${index + 1}`);
  }
}
