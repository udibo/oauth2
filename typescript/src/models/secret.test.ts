import { inspect } from "node:util";
import { describe, expect, it } from "vitest";
import { thrown } from "../_test_assert.ts";
import {
  isSecretPlaceholder,
  sameSecret,
  Secret,
  SECRET_PLACEHOLDER,
} from "./secret.ts";

function foreignSecret(value: string): object {
  const copy = Object.create({
    [Symbol.for("@udibo/oauth2/secret")]: true,
  });
  Object.defineProperty(copy, "expose", { value: () => value });
  return copy;
}

describe("Secret", () => {
  it("hands back the value it wraps only through expose()", () => {
    const secret = new Secret("2YotnFZFEjr1zCsicMWpAA");
    expect(secret.expose()).toBe("2YotnFZFEjr1zCsicMWpAA");
    expect(Object.keys(secret)).toStrictEqual([]);
    expect(
      JSON.stringify(Object.getOwnPropertyDescriptors(secret)),
    ).not.toContain("2YotnFZFEjr1zCsicMWpAA");
  });

  it("prints the placeholder through String, templates, JSON and inspect", () => {
    const secret = new Secret("tok");
    expect(String(secret)).toBe(SECRET_PLACEHOLDER);
    expect(`${secret}`).toBe(SECRET_PLACEHOLDER);
    expect(JSON.stringify({ secret })).toBe(
      `{"secret":"${SECRET_PLACEHOLDER}"}`,
    );
    expect(inspect(secret)).toBe("Secret([REDACTED])");
    expect(inspect({ nested: { secret } }, { depth: 5 })).not.toContain("tok");
  });

  it("refuses the placeholder, so a row saved without expose() fails when read back", () => {
    expect(isSecretPlaceholder(SECRET_PLACEHOLDER)).toBe(true);
    expect(isSecretPlaceholder("tok")).toBe(false);
    thrown(() => new Secret(SECRET_PLACEHOLDER), TypeError, "expose()");
    thrown(() => Secret.from(SECRET_PLACEHOLDER), TypeError, "expose()");
  });

  it.each([
    ["undefined", undefined],
    ["null", null],
    ["a number", 42],
    ["a plain object", { expose: () => "tok" }],
    ["an array", ["tok"]],
    ["a String object", new String("tok")],
  ])("throws TypeError for %s instead of coercing it", (_, value) => {
    thrown(() => new Secret(value as never), TypeError, "must be a string");
    thrown(() => Secret.from(value as never), TypeError, "must be a string");
  });

  it("allows an empty string and reports it as empty", () => {
    expect(new Secret("").isEmpty).toBe(true);
    expect(new Secret("x").isEmpty).toBe(false);
  });

  it("keeps a secret it is given and rewraps one from another copy of the package", () => {
    const secret = new Secret("tok");
    expect(Secret.from(secret)).toBe(secret);
    const foreign = foreignSecret("tok");
    expect(Secret.is(foreign)).toBe(true);
    const rewrapped = Secret.from(foreign as Secret);
    expect(rewrapped).toBeInstanceOf(Secret);
    expect(rewrapped.expose()).toBe("tok");
  });

  it("keeps working behind a Proxy", () => {
    const proxied = new Proxy(new Secret("tok"), {});
    expect(proxied.expose()).toBe("tok");
    expect(Secret.is(proxied)).toBe(true);
    expect(Secret.from(proxied).expose()).toBe("tok");
    expect(String(proxied)).toBe(SECRET_PLACEHOLDER);
  });

  it("leaves no value in a structured clone, which wrapping then refuses", () => {
    const copy: unknown = structuredClone(new Secret("tok"));
    expect(JSON.stringify(copy)).not.toContain("tok");
    expect(Secret.is(copy)).toBe(false);
    thrown(() => Secret.from(copy as Secret), TypeError, "must be a string");
  });

  it("compares by value, including multi-byte text and different lengths", () => {
    const secret = new Secret("päss");
    expect(secret.equals("päss")).toBe(true);
    expect(secret.equals(new Secret("päss"))).toBe(true);
    expect(secret.equals("pass")).toBe(false);
    expect(secret.equals("päss!")).toBe(false);
    expect(secret.equals("")).toBe(false);
    expect(new Secret("").equals("")).toBe(true);
    expect(new Secret("a\u0000").equals("a")).toBe(false);
  });

  it("treats two absent secrets as the same and an absent one as different", () => {
    expect(sameSecret(undefined, null)).toBe(true);
    expect(sameSecret(new Secret("a"), undefined)).toBe(false);
    expect(sameSecret(new Secret("a"), new Secret("a"))).toBe(true);
    expect(sameSecret(new Secret("a"), new Secret("b"))).toBe(false);
  });
});
