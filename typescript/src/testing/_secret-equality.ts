import { expect } from "vitest";
import { Secret } from "../models/secret.ts";

function secretsEqual(a: unknown, b: unknown): boolean | undefined {
  const aIsSecret = Secret.is(a);
  const bIsSecret = Secret.is(b);
  if (aIsSecret && bIsSecret) return a.expose() === b.expose();
  return aIsSecret || bIsSecret ? false : undefined;
}

expect.addEqualityTesters([secretsEqual]);
