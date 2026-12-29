import { createHash } from "node:crypto";

import { decodeJwt, decodeProtectedHeader } from "jose";

/** Variables a scenario has captured, plus the built-ins `target` and `issuer`. */
export type Vars = Record<string, unknown>;

const WHOLE = /^\$\{([A-Za-z_][A-Za-z0-9_]*)\}$/;
const PART = /\$\{([A-Za-z_][A-Za-z0-9_]*)\}/g;

function lookup(vars: Vars, name: string): unknown {
  if (!(name in vars)) throw new Error(`\${${name}} is not defined`);
  return vars[name];
}

/**
 * Replaces `${name}` in every string inside `value`. A string that is only a
 * reference keeps the variable's type; a reference inside a longer string is
 * stringified. Throws on an undefined variable, so a typo never matches by luck.
 */
export function interpolate(value: unknown, vars: Vars): unknown {
  if (typeof value === "string") {
    const whole = WHOLE.exec(value);
    if (whole) return lookup(vars, whole[1]!);
    return value.replace(PART, (_, name: string) => String(lookup(vars, name)));
  }
  if (Array.isArray(value)) return value.map((item) => interpolate(item, vars));
  if (typeof value === "object" && value !== null) {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, interpolate(item, vars)]),
    );
  }
  return value;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isMatcher(value: unknown): value is Record<string, unknown> {
  return (
    isRecord(value) &&
    Object.keys(value).length > 0 &&
    Object.keys(value).every((key) => key.startsWith("$"))
  );
}

function typeOf(value: unknown): string {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  return typeof value;
}

export function show(value: unknown): string {
  return value === undefined ? "absent" : JSON.stringify(value);
}

function matchOperator(
  operator: string,
  argument: unknown,
  actual: unknown,
  path: string,
): string[] {
  switch (operator) {
    case "$absent":
      return (actual === undefined) === Boolean(argument)
        ? []
        : [`${path}: expected ${argument ? "absent" : "present"}, got ${show(actual)}`];
    case "$present":
      return (actual !== undefined) === Boolean(argument)
        ? []
        : [`${path}: expected ${argument ? "present" : "absent"}, got ${show(actual)}`];
    case "$type":
      return typeOf(actual) === argument
        ? []
        : [`${path}: expected a ${String(argument)}, got ${show(actual)}`];
    case "$regex":
      return typeof actual === "string" && new RegExp(String(argument)).test(actual)
        ? []
        : [`${path}: expected to match /${String(argument)}/, got ${show(actual)}`];
    case "$one_of": {
      const options = argument as unknown[];
      return options.some((option) => match(actual, option, path).length === 0)
        ? []
        : [`${path}: expected one of ${show(options)}, got ${show(actual)}`];
    }
    case "$includes": {
      if (typeof actual === "string" && typeof argument === "string") {
        return actual.includes(argument)
          ? []
          : [`${path}: expected to include ${show(argument)}, got ${show(actual)}`];
      }
      if (Array.isArray(actual)) {
        const wanted = Array.isArray(argument) ? argument : [argument];
        return wanted.flatMap((item) =>
          actual.some((entry) => match(entry, item, path).length === 0)
            ? []
            : [`${path}: expected an entry matching ${show(item)}, got ${show(actual)}`],
        );
      }
      return [`${path}: $includes needs a string or an array, got ${show(actual)}`];
    }
    case "$not":
      return match(actual, argument, path).length === 0
        ? [`${path}: expected not to match ${show(argument)}, got ${show(actual)}`]
        : [];
    case "$jwt": {
      if (typeof actual !== "string") return [`${path}: expected a JWT, got ${show(actual)}`];
      const spec = (argument ?? {}) as { header?: unknown; claims?: unknown };
      let header: unknown;
      let claims: unknown;
      try {
        header = decodeProtectedHeader(actual);
        claims = decodeJwt(actual);
      } catch {
        return [`${path}: expected a JWT, got ${show(actual)}`];
      }
      return [
        ...(spec.header === undefined ? [] : match(header, spec.header, `${path}<header>`)),
        ...(spec.claims === undefined ? [] : match(claims, spec.claims, `${path}<claims>`)),
      ];
    }
    case "$s256": {
      const digest =
        typeof actual === "string" ? createHash("sha256").update(actual).digest("base64url") : undefined;
      return digest === argument
        ? []
        : [`${path}: expected a PKCE verifier whose S256 challenge is ${show(argument)}, got ${show(actual)}`];
    }
    case "$space_set": {
      const want = String(argument).split(" ").filter(Boolean).sort();
      const got = typeof actual === "string" ? actual.split(" ").filter(Boolean).sort() : null;
      return got && JSON.stringify(got) === JSON.stringify(want)
        ? []
        : [`${path}: expected the space-separated set ${show(argument)}, got ${show(actual)}`];
    }
    case "$length":
      return (Array.isArray(actual) || typeof actual === "string") && actual.length === argument
        ? []
        : [`${path}: expected length ${String(argument)}, got ${show(actual)}`];
    case "$at_most":
      return typeof actual === "number" && actual <= Number(argument)
        ? []
        : [`${path}: expected at most ${String(argument)}, got ${show(actual)}`];
    case "$at_least":
      return typeof actual === "number" && actual >= Number(argument)
        ? []
        : [`${path}: expected at least ${String(argument)}, got ${show(actual)}`];
    case "$all":
      return (argument as unknown[]).flatMap((item) => match(actual, item, path));
    case "$each":
      return Array.isArray(actual)
        ? actual.flatMap((item, index) => match(item, argument, `${path}[${index}]`))
        : [`${path}: $each needs an array, got ${show(actual)}`];
    case "$distinct": {
      if (!Array.isArray(actual)) return [`${path}: $distinct needs an array, got ${show(actual)}`];
      const seen = new Set(actual.map((item) => JSON.stringify(item)));
      return (seen.size === actual.length) === Boolean(argument)
        ? []
        : [`${path}: expected ${argument ? "distinct" : "repeated"} entries, got ${show(actual)}`];
    }
    default:
      return [`${path}: unknown matcher ${operator}`];
  }
}

/**
 * Compares `actual` with an expectation and returns every difference, empty
 * when it matches. Scalars compare exactly; a mapping matches the keys it
 * names and ignores others; a list matches element by element with the same
 * length; a mapping whose keys all start with `$` is a matcher
 * (`$type`, `$regex`, `$absent`, `$present`, `$one_of`, `$includes`, `$not`,
 * `$jwt`, `$space_set`, `$s256`: a PKCE verifier whose S256 challenge is the argument,
 * `$length`, `$at_most`, `$at_least`, `$all`: every listed expectation,
 * `$each`: every entry of a list, `$distinct`: no entry repeats).
 */
export function match(actual: unknown, expected: unknown, path = "$"): string[] {
  if (isMatcher(expected)) {
    return Object.entries(expected).flatMap(([operator, argument]) =>
      matchOperator(operator, argument, actual, path),
    );
  }
  if (Array.isArray(expected)) {
    if (!Array.isArray(actual) || actual.length !== expected.length) {
      return [`${path}: expected ${show(expected)}, got ${show(actual)}`];
    }
    return expected.flatMap((item, index) => match(actual[index], item, `${path}[${index}]`));
  }
  if (isRecord(expected)) {
    if (!isRecord(actual)) return [`${path}: expected an object, got ${show(actual)}`];
    return Object.entries(expected).flatMap(([key, item]) =>
      match(Object.hasOwn(actual, key) ? actual[key] : undefined, item, `${path}.${key}`),
    );
  }
  return Object.is(actual, expected)
    ? []
    : [`${path}: expected ${show(expected)}, got ${show(actual)}`];
}
