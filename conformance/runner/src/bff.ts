import { request as httpRequest } from "node:http";
import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

import { parse } from "yaml";

import type { FakeServer, ScriptedResponse } from "./fake-server.ts";
import { CookieJar, parseSetCookie, type RequestContext } from "./jar.ts";
import { interpolate, match, type Vars } from "./match.ts";
import { collectParams, type Params } from "./params.ts";
import { SUITE_ROOT } from "./scenario.ts";
import { signAll } from "./sign.ts";

/** Who started a browser request, which decides `Sec-Fetch-Site`, `Origin` and the cookies it carries. */
export type Initiator = "none" | "same-origin" | "same-site" | "cross-site";

/** What a browser step's response must look like. */
export interface BffExpect {
  status?: unknown;
  location?: { url?: unknown; query?: Record<string, unknown> } | null;
  headers?: Record<string, unknown>;
  json?: unknown;
  body?: unknown;
  set_cookie?: Record<string, unknown>;
  jar?: Record<string, unknown>;
  /** The cookies the request carried, by name. */
  sent_cookies?: Record<string, unknown>;
  cookie_absent?: string[];
  count?: unknown;
  request?: unknown;
}

/** One step of a BFF scenario. */
export interface BffStep {
  browser?: string;
  follow?: boolean;
  jar?: string;
  initiator?: Initiator;
  kind?: "navigation" | "fetch";
  headers?: Record<string, string | null>;
  form?: Record<string, string>;
  body?: string;
  fake?: Record<string, ScriptedResponse | ScriptedResponse[]>;
  upstream?: Record<string, ScriptedResponse | ScriptedResponse[]>;
  metadata?: Record<string, unknown>;
  received?: string;
  server?: "issuer" | "upstream";
  index?: number;
  wait?: { route: string; count: number; server?: "issuer" | "upstream" };
  release?: string;
  clock?: { set: number } | { advance: number };
  plant?: { name: string; value: string; path?: string; jar?: string };
  /** Steps run concurrently; a list inside runs its steps in order. */
  parallel?: (BffStep | BffStep[])[];
  expect?: BffExpect;
  capture?: Record<string, string>;
}

/**
 * One BFF scenario. A file may define shared step sequences under any
 * top-level key and splice them in with YAML aliases: a list inside `steps`
 * is flattened into it.
 */
export interface BffScenario {
  id: string;
  title: string;
  /** A patch onto the default `configure` body; a `null` member removes the default. */
  configure?: Record<string, unknown>;
  steps: BffStep[];
}

/** A BFF scenario file: one area of BFF behaviour. */
export interface BffScenarioFile {
  path: string;
  area: string;
  scenarios: BffScenario[];
}

const KINDS = [
  "browser",
  "follow",
  "fake",
  "upstream",
  "metadata",
  "received",
  "wait",
  "release",
  "clock",
  "plant",
  "parallel",
] as const;
const MODIFIERS = new Set(["jar", "initiator", "kind", "headers", "form", "body", "server", "index", "expect", "capture"]);
const ID = /^bff(?:[.-][a-z0-9]+)+$/;
const INITIATORS = new Set(["none", "same-origin", "same-site", "cross-site"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function fail(path: string, message: string): never {
  throw new Error(`${path}: ${message}`);
}

function validateStep(path: string, step: unknown, nested = false): BffStep {
  if (!isRecord(step)) fail(path, "a step must be a mapping");
  const kinds = KINDS.filter((kind) => kind in step);
  if (kinds.length !== 1) fail(path, `a step needs exactly one of ${KINDS.join(", ")}`);
  for (const key of Object.keys(step)) {
    if (!(KINDS as readonly string[]).includes(key) && !MODIFIERS.has(key)) fail(path, `unknown step key "${key}"`);
  }
  const kind = kinds[0]!;
  if (kind === "browser" && !/^[A-Z]+ \//.test(String(step.browser))) {
    fail(path, 'browser must be a method and a path, such as "GET /auth/login"');
  }
  if (kind === "follow" && step.follow !== true) fail(path, "follow must be true");
  if (step.initiator !== undefined && !INITIATORS.has(String(step.initiator))) {
    fail(path, `initiator must be one of ${[...INITIATORS].join(", ")}`);
  }
  if (step.kind !== undefined && step.kind !== "navigation" && step.kind !== "fetch") {
    fail(path, "kind must be navigation or fetch");
  }
  if (kind === "received" && !/^[A-Z]+ \//.test(String(step.received))) {
    fail(path, 'received must name a route such as "POST /token"');
  }
  if (kind === "parallel") {
    if (nested) fail(path, "parallel groups do not nest");
    if (!Array.isArray(step.parallel) || step.parallel.length < 2) fail(path, "parallel needs two or more steps");
    step.parallel.forEach((inner: unknown, index) => {
      const sequence = Array.isArray(inner) ? inner : [inner];
      if (sequence.length === 0) fail(`${path} parallel[${index}]`, "a sequence needs a step");
      sequence.forEach((one: unknown, n) => validateStep(`${path} parallel[${index}][${n}]`, one, true));
    });
  }
  if ((step.expect !== undefined || step.capture !== undefined) && !["browser", "follow", "received"].includes(kind)) {
    fail(path, "expect and capture belong to a browser, follow or received step");
  }
  const browserOnly = ["initiator", "kind", "headers", "form", "body"];
  if (kind !== "browser" && kind !== "follow" && browserOnly.some((key) => key in step)) {
    fail(path, `${browserOnly.join(", ")} belong to a browser step`);
  }
  return step as BffStep;
}

/** Parses and validates one BFF scenario file. */
export function parseBffScenarioFile(path: string, source: string): BffScenarioFile {
  const data: unknown = parse(source);
  if (!isRecord(data)) fail(path, "a scenario file must be a mapping");
  if (typeof data.area !== "string" || !ID.test(data.area)) {
    fail(path, "area must be a lowercase dotted name starting with bff.");
  }
  if (!Array.isArray(data.scenarios) || data.scenarios.length === 0) {
    fail(path, "scenarios must be a non-empty list");
  }
  const area = data.area;
  const scenarios = data.scenarios.map((entry: unknown, index): BffScenario => {
    const where = `${path} scenarios[${index}]`;
    if (!isRecord(entry)) fail(where, "a scenario must be a mapping");
    if (typeof entry.id !== "string" || !entry.id.startsWith(`${area}.`) || !ID.test(entry.id)) {
      fail(where, `id must be a lowercase dotted name starting with "${area}."`);
    }
    if (typeof entry.title !== "string" || !entry.title) fail(where, "title must be a non-empty string");
    if (!Array.isArray(entry.steps) || entry.steps.length === 0) fail(where, "steps must be a non-empty list");
    if (entry.configure !== undefined && !isRecord(entry.configure)) fail(where, "configure must be a mapping");
    return {
      id: entry.id,
      title: entry.title,
      ...(entry.configure ? { configure: entry.configure as Record<string, unknown> } : {}),
      steps: (entry.steps as unknown[]).flat().map((step: unknown, n) => validateStep(`${where} steps[${n}]`, step)),
    };
  });
  return { path, area, scenarios };
}

/** Loads every file under `bff-scenarios/` and checks ids are unique. */
export function loadBffScenarioFiles(root: string = SUITE_ROOT): BffScenarioFile[] {
  const dir = join(root, "bff-scenarios");
  const files = readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile() && /\.ya?ml$/.test(entry.name))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort()
    .map((file) => parseBffScenarioFile(relative(root, file).replaceAll("\\", "/"), readFileSync(file, "utf8")));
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

/** The fakes a BFF scenario talks to: the authorization server and the upstream API, on separate origins. */
export interface BffFakes {
  issuer: FakeServer;
  upstream: FakeServer;
}

interface BrowserResponse {
  status: number;
  headers: Record<string, string>;
  setCookies: string[];
  body: string;
  url: URL;
  location: string | undefined;
  crossSite: boolean;
  kind: "navigation" | "fetch";
  sent: Record<string, string>;
}

interface ScenarioState {
  target: URL;
  origin: URL;
  fakes: BffFakes;
  vars: Vars;
  now: number;
  jars: Map<string, CookieJar>;
  last: Map<string, BrowserResponse>;
}

const DEFAULT_CLOCK_SECONDS = 1767225600;
const CROSS_SITE_ORIGIN = "https://attacker.example";

async function control(target: URL, path: string, body: unknown): Promise<{ status: number; json: unknown }> {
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

function jarFor(state: ScenarioState, name = "main"): CookieJar {
  let jar = state.jars.get(name);
  if (!jar) {
    jar = new CookieJar();
    state.jars.set(name, jar);
  }
  return jar;
}

function send(
  target: URL,
  url: URL,
  method: string,
  headers: Record<string, string>,
  body: string | undefined,
): Promise<{ status: number; headers: Record<string, string>; setCookies: string[]; body: string }> {
  return new Promise((resolve, reject) => {
    const request = httpRequest(
      {
        host: target.hostname,
        port: target.port,
        method,
        path: `${url.pathname}${url.search}`,
        headers: { host: url.host, ...headers, ...(body === undefined ? {} : { "content-length": String(Buffer.byteLength(body)) }) },
      },
      (response) => {
        let text = "";
        response.setEncoding("utf8");
        response.on("data", (chunk: string) => (text += chunk));
        response.on("end", () => {
          const flat: Record<string, string> = {};
          for (const [key, value] of Object.entries(response.headers)) {
            if (key === "set-cookie") continue;
            if (value !== undefined) flat[key] = Array.isArray(value) ? value.join(", ") : value;
          }
          resolve({ status: response.statusCode ?? 0, headers: flat, setCookies: response.headers["set-cookie"] ?? [], body: text });
        });
        response.on("error", reject);
      },
    );
    request.on("error", reject);
    request.end(body);
  });
}

function automaticHeaders(
  initiator: Initiator,
  kind: "navigation" | "fetch",
  method: string,
  origin: URL,
): Record<string, string> {
  const headers: Record<string, string> = {
    "sec-fetch-site": initiator,
    "sec-fetch-mode": kind === "navigation" ? "navigate" : "cors",
    "sec-fetch-dest": kind === "navigation" ? "document" : "empty",
  };
  const unsafe = !["GET", "HEAD"].includes(method);
  const from =
    initiator === "same-origin"
      ? origin.origin
      : initiator === "same-site"
        ? `${origin.protocol}//${origin.hostname}:1`
        : initiator === "cross-site"
          ? CROSS_SITE_ORIGIN
          : undefined;
  if (from !== undefined && (unsafe || (kind === "fetch" && initiator !== "same-origin"))) headers.origin = from;
  return headers;
}

async function browse(
  state: ScenarioState,
  step: BffStep,
  method: string,
  url: URL,
  crossSiteChain: boolean,
): Promise<BrowserResponse> {
  const kind = step.kind ?? "navigation";
  const initiator: Initiator = step.initiator ?? (crossSiteChain ? "cross-site" : kind === "navigation" ? "none" : "same-origin");
  const crossSite = crossSiteChain || initiator === "cross-site";
  const context: RequestContext = { crossSite, navigation: kind === "navigation", method };
  const jar = jarFor(state, step.jar);
  const headers = automaticHeaders(crossSite ? "cross-site" : initiator, kind, method, state.origin);
  const sent = Object.fromEntries(jar.cookiesFor(url, state.now, context).map(({ name, value }) => [name, value]));
  const cookie = jar.header(url, state.now, context);
  if (cookie !== undefined) headers.cookie = cookie;
  let body = step.body;
  if (step.form) {
    body = new URLSearchParams(step.form).toString();
    headers["content-type"] = "application/x-www-form-urlencoded";
  }
  for (const [name, value] of Object.entries(step.headers ?? {})) {
    if (value === null) delete headers[name.toLowerCase()];
    else headers[name.toLowerCase()] = value;
  }
  const response = await send(state.target, url, method, headers, body);
  jar.store(response.setCookies, url, state.now, context);
  return {
    ...response,
    url,
    location: response.headers.location,
    crossSite,
    kind,
    sent,
  };
}

function locationParts(response: BrowserResponse): { url: string | undefined; query: Params } {
  if (response.location === undefined || !URL.canParse(response.location, response.url)) {
    return { url: response.location, query: {} };
  }
  const resolved = new URL(response.location, response.url);
  return { url: `${resolved.origin}${resolved.pathname}`, query: collectParams(resolved.searchParams) };
}

function parseJson(text: string): unknown {
  try {
    return text ? JSON.parse(text) : undefined;
  } catch {
    return undefined;
  }
}

function setCookieView(response: BrowserResponse): Record<string, unknown> {
  const view: Record<string, unknown> = {};
  for (const header of response.setCookies) {
    const { name, value, attributes } = parseSetCookie(header);
    view[name] = { value, attributes };
  }
  return view;
}

function jarView(state: ScenarioState, name: string | undefined): Record<string, string> {
  return Object.fromEntries(jarFor(state, name).live(state.now).map((cookie) => [cookie.name, cookie.value]));
}

function subjectOf(state: ScenarioState, response: BrowserResponse, jar: string | undefined): Record<string, unknown> {
  return {
    status: response.status,
    headers: response.headers,
    location: { ...locationParts(response), raw: response.location },
    json: parseJson(response.body),
    body: response.body,
    set_cookie: setCookieView(response),
    jar: jarView(state, jar),
    sent_cookies: response.sent,
  };
}

function checkBrowser(subject: Record<string, unknown>, expected: BffExpect): string[] {
  const problems: string[] = [];
  if (expected.status !== undefined) problems.push(...match(subject.status, expected.status, "status"));
  if (expected.location === null) {
    problems.push(...match((subject.location as { raw?: unknown }).raw, { $absent: true }, "location"));
  } else if (expected.location !== undefined) {
    const location = subject.location as { url: unknown; query: unknown };
    if (expected.location.url !== undefined) problems.push(...match(location.url, expected.location.url, "location"));
    if (expected.location.query !== undefined) {
      problems.push(...match(location.query, expected.location.query, "location.query"));
    }
  }
  for (const key of ["headers", "json", "body", "set_cookie", "jar", "sent_cookies"] as const) {
    if (expected[key] !== undefined) problems.push(...match(subject[key], expected[key], key));
  }
  for (const name of expected.cookie_absent ?? []) {
    const jar = subject.jar as Record<string, string>;
    if (name in jar) problems.push(`cookie_absent: the jar still holds ${name}=${jar[name]}`);
  }
  return problems;
}

function readPath(value: unknown, path: string[]): unknown {
  let current = value;
  for (const key of path) {
    if (typeof current !== "object" || current === null) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

function capture(state: ScenarioState, subject: unknown, captures: Record<string, string> | undefined, label: string): void {
  for (const [name, source] of Object.entries(captures ?? {})) {
    const path = source.split(".");
    const value =
      path[0] === "location" && path.length === 1
        ? readPath(subject, ["location", "raw"])
        : readPath(subject, path);
    if (value === undefined) {
      throw new Error(`${label}: capture ${name} from ${source} found nothing\ngot:\n${JSON.stringify(subject, null, 2).slice(0, 2000)}`);
    }
    state.vars[name] = value;
  }
}

function report(label: string, problems: string[], subject: unknown, rejections: unknown[] = []): void {
  if (problems.length === 0) return;
  const rejected = rejections.length > 0 ? `\njar refused: ${JSON.stringify(rejections)}` : "";
  throw new Error(`${label}:\n- ${problems.join("\n- ")}${rejected}\ngot:\n${JSON.stringify(subject, null, 2).slice(0, 3000)}`);
}

async function runStep(state: ScenarioState, raw: BffStep, label: string): Promise<void> {
  const step: BffStep = {
    ...raw,
    ...(raw.headers ? { headers: interpolate(raw.headers, state.vars) as Record<string, string | null> } : {}),
    ...(raw.form ? { form: (await signAll(interpolate(raw.form, state.vars))) as Record<string, string> } : {}),
    ...(raw.body !== undefined ? { body: String(interpolate(raw.body, state.vars)) } : {}),
  };
  if (step.parallel) {
    await Promise.all(
      step.parallel.map(async (inner, index) => {
        for (const one of Array.isArray(inner) ? inner : [inner]) {
          await runStep(state, one, `${label} parallel[${index}]`);
        }
      }),
    );
    return;
  }
  if (step.fake || step.upstream) {
    const fake = step.fake ? state.fakes.issuer : state.fakes.upstream;
    const script = await signAll(interpolate(step.fake ?? step.upstream, state.vars));
    fake.script(script as Record<string, ScriptedResponse | ScriptedResponse[]>);
    return;
  }
  if (step.metadata) {
    state.fakes.issuer.patchMetadata(interpolate(step.metadata, state.vars) as Record<string, unknown>);
    return;
  }
  if (step.release !== undefined) {
    state.fakes.issuer.release(step.release);
    state.fakes.upstream.release(step.release);
    return;
  }
  if (step.wait) {
    const fake = step.wait.server === "upstream" ? state.fakes.upstream : state.fakes.issuer;
    await fake.waitForRequests(step.wait.route, step.wait.count);
    return;
  }
  if (step.clock) {
    const result = await control(state.target, "clock", step.clock);
    const now = readPath(result.json, ["now"]);
    if (result.status >= 400 || typeof now !== "number") {
      throw new Error(`${label}: harness refused clock: ${JSON.stringify(result.json)}`);
    }
    state.now = now;
    state.vars.now = now;
    state.vars.now_plus_hour = now + 3600;
    return;
  }
  if (step.plant) {
    const plant = interpolate(step.plant, state.vars) as NonNullable<BffStep["plant"]>;
    jarFor(state, plant.jar).plant(state.origin, plant.name, plant.value, plant.path);
    return;
  }
  const expected = step.expect ? ((await signAll(interpolate(step.expect, state.vars))) as BffExpect) : undefined;
  if (step.received) {
    const fake = step.server === "upstream" ? state.fakes.upstream : state.fakes.issuer;
    const requests = fake.received(step.received);
    const request = requests.at(step.index ?? -1);
    const problems: string[] = [];
    if (expected?.count !== undefined) problems.push(...match(requests.length, expected.count, "count"));
    if (expected?.request !== undefined) problems.push(...match(request, expected.request, "request"));
    report(`${label} received ${step.received}`, problems, request);
    capture(state, request, step.capture, label);
    return;
  }
  let response: BrowserResponse;
  const jarName = step.jar ?? "main";
  if (step.follow) {
    const previous = state.last.get(jarName);
    if (!previous?.location) throw new Error(`${label}: follow needs an earlier response with a Location`);
    const url = new URL(previous.location, previous.url);
    if (url.origin !== state.origin.origin) {
      throw new Error(`${label}: follow leaves the BFF for ${url.origin}; only same-origin redirects are followed`);
    }
    const method = previous.status === 307 || previous.status === 308 ? "POST" : "GET";
    response = await browse(state, { ...step, kind: "navigation" }, method, url, previous.crossSite);
  } else {
    const [method = "GET", ...rest] = String(interpolate(step.browser, state.vars)).split(" ");
    const url = new URL(rest.join(" "), state.origin);
    response = await browse(state, step, method, url, false);
  }
  state.last.set(jarName, response);
  const subject = subjectOf(state, response, step.jar);
  if (expected) report(`${label} ${step.browser ?? "follow"}`, checkBrowser(subject, expected), subject, jarFor(state, step.jar).rejections);
  capture(state, subject, step.capture, label);
}

/** The `configure` body every scenario starts from, before its own patch. */
export function defaultConfiguration(vars: Vars): Record<string, unknown> {
  return {
    issuer: vars.issuer,
    client_id: "bff",
    client_secret: "bff-secret",
    scope: "openid profile",
    api_upstream: `${String(vars.upstream)}/v1`,
    refresh_skew_seconds: 60,
  };
}

/**
 * Resets the BFF harness and both fakes, configures the harness with the
 * default body and the scenario's patch, then runs the steps with `issuer`,
 * `upstream`, `target`, `origin` and `now` defined. Each named jar is one
 * browser; a `browser` step's request carries what that jar would send from
 * its initiator, and `follow` requests the jar's last `Location` in the same
 * redirect chain.
 */
export async function runBffScenario(target: string, fakes: BffFakes, scenario: BffScenario): Promise<void> {
  fakes.issuer.reset();
  fakes.upstream.reset();
  const targetUrl = new URL(target);
  const reset = await control(targetUrl, "bff/reset", {});
  if (reset.status >= 400) throw new Error(`BFF harness refused reset: ${JSON.stringify(reset.json)}`);
  const vars: Vars = {
    issuer: fakes.issuer.url,
    upstream: fakes.upstream.url,
    target: targetUrl.origin,
    target_port: targetUrl.port,
    now: DEFAULT_CLOCK_SECONDS,
    now_plus_hour: DEFAULT_CLOCK_SECONDS + 3600,
  };
  const patch = (scenario.configure ? interpolate(scenario.configure, vars) : {}) as Record<string, unknown>;
  const body = Object.fromEntries(
    Object.entries({ ...defaultConfiguration(vars), ...patch }).filter(([, value]) => value !== null),
  );
  const origin = new URL(typeof body.origin === "string" ? body.origin : targetUrl.origin);
  vars.origin = origin.origin;
  const configured = await control(targetUrl, "bff/configure", body);
  if (configured.status >= 400) throw new Error(`BFF harness refused configure: ${JSON.stringify(configured.json)}`);
  const state: ScenarioState = {
    target: targetUrl,
    origin,
    fakes,
    vars,
    now: DEFAULT_CLOCK_SECONDS,
    jars: new Map(),
    last: new Map(),
  };
  for (const [index, step] of scenario.steps.entries()) {
    await runStep(state, step, `step ${index + 1}`);
  }
}
