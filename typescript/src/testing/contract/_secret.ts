import { expect } from "vitest";
import { Secret, SECRET_PLACEHOLDER } from "../../models/secret.ts";

export function secretText(value: unknown, field: string): string {
  expect(
    Secret.is(value),
    `${field} must come back as a Secret: wrap the stored text with new Secret() when reading it`,
  ).toBe(true);
  const text = (value as Secret).expose();
  expect(
    text,
    `${field} came back as the placeholder: the store saved String(secret) instead of secret.expose()`,
  ).not.toBe(SECRET_PLACEHOLDER);
  return text;
}

export function expectSecretFields(
  record: unknown,
  fields: readonly string[],
  owner: string,
): void {
  expect(record, `${owner} must be found`).toBeTypeOf("object");
  for (const field of fields) {
    const value = (record as Record<string, unknown>)[field];
    if (value === undefined) continue;
    secretText(value, `${owner}.${field}`);
  }
}
