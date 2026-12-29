import { readFileSync, readdirSync } from "node:fs";
import { join, relative } from "node:path";

import { parse } from "yaml";

import { isRecord } from "./match.ts";

/** Root of the conformance suite (`conformance/`). */
export const SUITE_ROOT: string = join(import.meta.dirname, "..", "..");

/** An HTTP request a step sends to the harness. */
export interface RequestSpec {
  method?: string;
  path: string;
  query?: Record<string, string | string[]>;
  headers?: Record<string, string>;
  form?: Record<string, string | string[]>;
  json?: unknown;
  basic?: { username: string; password: string };
  bearer?: string;
}

/** What a response must look like. */
export interface ExpectSpec {
  status?: unknown;
  headers?: Record<string, unknown>;
  json?: unknown;
  location?: {
    url?: unknown;
    query?: Record<string, unknown>;
    fragment?: Record<string, unknown>;
  };
}

/** One step of a scenario. Exactly one of `request`, `clock`, `login`, `device` or `call` is set. */
export interface Step {
  request?: RequestSpec;
  expect?: ExpectSpec;
  capture?: Record<string, string>;
  clock?: { set: number } | { advance: number };
  login?: Record<string, unknown>;
  device?: Record<string, unknown>;
  call?: string;
  with?: Record<string, unknown>;
}

/** One scenario: a stable id, a seed and its steps. */
export interface Scenario {
  id: string;
  title: string;
  seed?: Record<string, unknown>;
  steps: Step[];
}

/** A scenario file: one protocol area. */
export interface ScenarioFile {
  path: string;
  area: string;
  seed: Record<string, unknown>;
  scenarios: Scenario[];
}

const ID = /^[a-z0-9]+(?:[.-][a-z0-9]+)*$/;
const STEP_KINDS = ["request", "clock", "login", "device", "call"] as const;

export function fail(path: string, message: string): never {
  throw new Error(`${path}: ${message}`);
}

/** Reads a seed fixture from `fixtures/seeds/<name>.json`. */
export function loadSeed(name: string, root: string = SUITE_ROOT): Record<string, unknown> {
  const seed: unknown = JSON.parse(
    readFileSync(join(root, "fixtures", "seeds", `${name}.json`), "utf8"),
  );
  if (!isRecord(seed)) throw new Error(`seed ${name} is not an object`);
  return seed;
}

/** Deep-merges `patch` onto `base`: objects merge, everything else (arrays included) replaces. */
export function mergeSeed(
  base: Record<string, unknown>,
  patch: Record<string, unknown>,
): Record<string, unknown> {
  const merged: Record<string, unknown> = { ...base };
  for (const [key, value] of Object.entries(patch)) {
    const current = merged[key];
    merged[key] =
      isRecord(current) && isRecord(value) ? mergeSeed(current, value) : value;
  }
  return merged;
}

function extendSeed(
  path: string,
  seed: Record<string, unknown>,
  root: string,
): Record<string, unknown> {
  const { extends: base, ...patch } = seed;
  if (base === undefined) return seed;
  if (typeof base !== "string") fail(path, "seed.extends must name a fixture");
  return mergeSeed(loadSeed(base, root), patch);
}

function validateStep(path: string, step: unknown): Step {
  if (!isRecord(step)) fail(path, "a step must be a mapping");
  const kinds = STEP_KINDS.filter((kind) => kind in step);
  if (kinds.length !== 1) {
    fail(path, `a step needs exactly one of ${STEP_KINDS.join(", ")}`);
  }
  const allowed = new Set<string>([...STEP_KINDS, "expect", "capture", "with"]);
  for (const key of Object.keys(step)) {
    if (!allowed.has(key)) fail(path, `unknown step key "${key}"`);
  }
  if (step.request !== undefined) {
    if (!isRecord(step.request) || typeof step.request.path !== "string") {
      fail(path, "request.path must be a string");
    }
  } else if (step.expect !== undefined || step.capture !== undefined) {
    fail(path, "expect and capture belong to a request step");
  }
  if (step.call !== undefined && typeof step.call !== "string") {
    fail(path, "call must name a step");
  }
  return step as Step;
}

/** Parses and validates one scenario file. Throws with the file path on any shape error. */
export function parseScenarioFile(
  path: string,
  source: string,
  root: string = SUITE_ROOT,
): ScenarioFile {
  const data: unknown = parse(source);
  if (!isRecord(data)) fail(path, "a scenario file must be a mapping");
  if (typeof data.area !== "string" || !ID.test(data.area)) {
    fail(path, "area must be a lowercase dotted name");
  }
  const seed =
    typeof data.seed === "string"
      ? loadSeed(data.seed, root)
      : isRecord(data.seed)
        ? extendSeed(path, data.seed, root)
        : fail(path, "seed must name a fixture or be a mapping");
  if (!Array.isArray(data.scenarios) || data.scenarios.length === 0) {
    fail(path, "scenarios must be a non-empty list");
  }
  const scenarios = data.scenarios.map((entry: unknown, index): Scenario => {
    const where = `${path} scenarios[${index}]`;
    if (!isRecord(entry)) fail(where, "a scenario must be a mapping");
    if (typeof entry.id !== "string" || !ID.test(entry.id)) {
      fail(where, "id must be a lowercase dotted name");
    }
    if (!entry.id.startsWith(`${data.area as string}.`)) {
      fail(where, `id ${entry.id} must start with the area "${data.area as string}."`);
    }
    if (typeof entry.title !== "string" || !entry.title) {
      fail(where, "title must be a non-empty string");
    }
    if (entry.seed !== undefined && !isRecord(entry.seed)) {
      fail(where, "seed must be a mapping that patches the file's seed");
    }
    if (!Array.isArray(entry.steps) || entry.steps.length === 0) {
      fail(where, "steps must be a non-empty list");
    }
    return {
      id: entry.id,
      title: entry.title,
      ...(entry.seed ? { seed: entry.seed as Record<string, unknown> } : {}),
      steps: entry.steps.map((step: unknown, n) =>
        validateStep(`${where} steps[${n}]`, step),
      ),
    };
  });
  return { path, area: data.area, seed, scenarios };
}

export function yamlFiles(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true, recursive: true })
    .filter((entry) => entry.isFile() && /\.ya?ml$/.test(entry.name))
    .map((entry) => join(entry.parentPath, entry.name))
    .sort();
}

/** Throws when two scenarios in `files` share an id. */
export function checkUniqueIds(files: { path: string; scenarios: { id: string }[] }[]): void {
  const seen = new Map<string, string>();
  for (const file of files) {
    for (const { id } of file.scenarios) {
      const other = seen.get(id);
      if (other) throw new Error(`${file.path}: id ${id} is also used in ${other}`);
      seen.set(id, file.path);
    }
  }
}

/** Loads every scenario file under `scenarios/` and checks ids are unique across the suite. */
export function loadScenarioFiles(root: string = SUITE_ROOT): ScenarioFile[] {
  const files = yamlFiles(join(root, "scenarios")).map((file) =>
    parseScenarioFile(
      relative(root, file).replaceAll("\\", "/"),
      readFileSync(file, "utf8"),
      root,
    ),
  );
  checkUniqueIds(files);
  return files;
}
