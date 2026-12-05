import { interpolate, match, type Vars } from "./match.ts";
import { collectParams, type Params } from "./params.ts";
import type { ExpectSpec, RequestSpec, Scenario, ScenarioFile, Step } from "./scenario.ts";
import { mergeSeed } from "./scenario.ts";
import { STEPS } from "./steps.ts";

/** What the runner keeps of a response. A header sent once is a string; one sent more than once, such as `Set-Cookie`, is its values in order. */
export interface Snapshot {
  status: number;
  headers: Record<string, string | string[]>;
  text: string;
  json: unknown;
}

function toQuery(values: Record<string, string | string[]>): URLSearchParams {
  const params = new URLSearchParams();
  for (const [key, value] of Object.entries(values)) {
    for (const item of Array.isArray(value) ? value : [value]) params.append(key, String(item));
  }
  return params;
}

function formComponent(value: string): string {
  return new URLSearchParams([["", value]]).toString().slice(1);
}

/**
 * The RFC 6749 section 2.3.1 Basic header: each part form-url-encoded
 * (`application/x-www-form-urlencoded`), joined by a colon, base64-encoded.
 * `vectors/basic-auth.json` pins the exact bytes.
 */
export function basicAuthorization(clientId: string, clientSecret: string): string {
  return `Basic ${Buffer.from(`${formComponent(clientId)}:${formComponent(clientSecret)}`).toString("base64")}`;
}

/** Builds the `fetch` arguments for a request step after interpolation. */
export function buildRequest(target: string, spec: RequestSpec): Request {
  const url = new URL(spec.path, target);
  if (spec.query) {
    for (const [key, value] of toQuery(spec.query)) url.searchParams.append(key, value);
  }
  const headers = new Headers(spec.headers);
  let body: string | undefined;
  if (spec.form) {
    body = toQuery(spec.form).toString();
    if (!headers.has("content-type")) {
      headers.set("content-type", "application/x-www-form-urlencoded");
    }
  } else if (spec.json !== undefined) {
    body = JSON.stringify(spec.json);
    if (!headers.has("content-type")) headers.set("content-type", "application/json");
  }
  if (spec.basic) headers.set("authorization", basicAuthorization(spec.basic.username, spec.basic.password));
  if (spec.bearer !== undefined) headers.set("authorization", `Bearer ${spec.bearer}`);
  const method = spec.method ?? (body === undefined ? "GET" : "POST");
  return new Request(url, { method, headers, ...(body === undefined ? {} : { body }) });
}

async function snapshot(response: Response): Promise<Snapshot> {
  const text = await response.text();
  let json: unknown;
  try {
    json = text ? JSON.parse(text) : undefined;
  } catch {
    json = undefined;
  }
  return { status: response.status, headers: headerFields(response.headers), text, json };
}

/** The response's header fields by lowercase name: a string for one occurrence, an ordered list for several. */
export function headerFields(headers: Headers): Record<string, string | string[]> {
  const fields: Record<string, string | string[]> = {};
  headers.forEach((value, key) => {
    const earlier = fields[key];
    if (earlier === undefined) fields[key] = value;
    else fields[key] = [...(Array.isArray(earlier) ? earlier : [earlier]), value];
  });
  return fields;
}

function readPath(value: unknown, path: string[]): unknown {
  let current = value;
  for (const key of path) {
    if (typeof current !== "object" || current === null) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

function singleField(value: string | string[] | undefined): string | undefined {
  return Array.isArray(value) ? value.at(-1) : value;
}

function locationParts(snap: Snapshot, target: string): {
  url: string | undefined;
  query: Params;
  fragment: Params;
} {
  const location = singleField(snap.headers["location"]);
  if (!location) return { url: undefined, query: {}, fragment: {} };
  const url = new URL(location, target);
  const query = collectParams(url.searchParams);
  const fragment = collectParams(new URLSearchParams(url.hash.slice(1)));
  return { url: `${url.origin}${url.pathname}`, query, fragment };
}

/**
 * Reads a capture source from a response: `status`, `json.<path>`,
 * `header.<name>`, `location`, `location.query.<name>` or
 * `location.fragment.<name>`.
 */
export function capture(snap: Snapshot, source: string, target: string): unknown {
  const [head, ...rest] = source.split(".");
  switch (head) {
    case "status":
      return snap.status;
    case "json":
      return readPath(snap.json, rest);
    case "header":
      return snap.headers[rest.join(".").toLowerCase()];
    case "location": {
      const parts = locationParts(snap, target);
      if (rest.length === 0) return snap.headers["location"];
      if (rest[0] === "query") return parts.query[rest.slice(1).join(".")];
      if (rest[0] === "fragment") return parts.fragment[rest.slice(1).join(".")];
      throw new Error(`unknown capture source ${source}`);
    }
    default:
      throw new Error(`unknown capture source ${source}`);
  }
}

/** Every way `snap` differs from `expected`. */
export function check(snap: Snapshot, expected: ExpectSpec, target: string): string[] {
  const problems: string[] = [];
  if (expected.status !== undefined) problems.push(...match(snap.status, expected.status, "status"));
  for (const [name, value] of Object.entries(expected.headers ?? {})) {
    problems.push(...match(snap.headers[name.toLowerCase()], value, `header ${name}`));
  }
  if (expected.json !== undefined) problems.push(...match(snap.json, expected.json, "json"));
  if (expected.location) {
    const parts = locationParts(snap, target);
    if (expected.location.url !== undefined) {
      problems.push(...match(parts.url, expected.location.url, "location"));
    }
    if (expected.location.query) {
      problems.push(...match(parts.query, expected.location.query, "location.query"));
    }
    if (expected.location.fragment) {
      problems.push(...match(parts.fragment, expected.location.fragment, "location.fragment"));
    }
  }
  return problems;
}

async function control(target: string, path: string, body: unknown): Promise<unknown> {
  const response = await fetch(new URL(`/__conformance/${path}`, target), {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    throw new Error(`harness refused ${path} (${response.status}): ${await response.text()}`);
  }
  const text = await response.text();
  return text ? JSON.parse(text) : undefined;
}

function describeSnapshot(snap: Snapshot): string {
  const headers = Object.entries(snap.headers)
    .flatMap(([key, value]) => (Array.isArray(value) ? value : [value]).map((item) => `  ${key}: ${item}`))
    .join("\n");
  return `${snap.status}\n${headers}\n${snap.text.slice(0, 2000)}`;
}

async function runStep(target: string, step: Step, vars: Vars, index: number): Promise<void> {
  const label = `step ${index + 1}`;
  if (step.clock) {
    const moved = (await control(target, "clock", step.clock)) as { now?: unknown } | undefined;
    if (typeof moved?.now !== "number") {
      throw new Error(`${label}: the harness answered the clock step without a numeric now`);
    }
    vars.now = moved.now;
    return;
  }
  if (step.login) {
    await control(target, "login", interpolate(step.login, vars));
    return;
  }
  if (step.device) {
    await control(target, "device", interpolate(step.device, vars));
    return;
  }
  if (step.call) {
    const run = STEPS[step.call];
    if (!run) throw new Error(`${label}: unknown step ${step.call}`);
    const args = (interpolate(step.with ?? {}, vars) ?? {}) as Record<string, unknown>;
    Object.assign(vars, await run({ now: vars.now, ...args }));
    return;
  }
  const spec = interpolate(step.request, vars) as RequestSpec;
  const snap = await snapshot(await fetch(buildRequest(target, spec), { redirect: "manual" }));
  if (step.expect) {
    const problems = check(snap, interpolate(step.expect, vars) as ExpectSpec, target);
    if (problems.length > 0) {
      throw new Error(
        `${label} ${spec.method ?? ""} ${spec.path}:\n- ${problems.join("\n- ")}\nresponse:\n${describeSnapshot(snap)}`,
      );
    }
  }
  for (const [name, source] of Object.entries(step.capture ?? {})) {
    const value = capture(snap, source, target);
    if (value === undefined) {
      throw new Error(`${label}: capture ${name} from ${source} found nothing\nresponse:\n${describeSnapshot(snap)}`);
    }
    vars[name] = value;
  }
}

/** The seed's default `clock` in epoch seconds, per HARNESS.md. */
const DEFAULT_SEED_CLOCK = 1767225600;

/** Resets the harness with the scenario's seed and runs its steps in order; throws on the first difference. */
export async function runScenario(
  target: string,
  file: ScenarioFile,
  scenario: Scenario,
): Promise<void> {
  const seed = scenario.seed ? mergeSeed(file.seed, scenario.seed) : file.seed;
  await control(target, "reset", seed);
  const vars: Vars = {
    target: new URL(target).origin,
    issuer: typeof seed.issuer === "string" ? seed.issuer : new URL(target).origin,
    now: typeof seed.clock === "number" ? seed.clock : DEFAULT_SEED_CLOCK,
  };
  for (const [index, step] of scenario.steps.entries()) {
    await runStep(target, step, vars, index);
  }
}
