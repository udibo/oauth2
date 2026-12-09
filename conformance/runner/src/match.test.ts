import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";

import { interpolate, match } from "./match.ts";

describe("interpolate", () => {
  it("keeps the type of a whole reference and stringifies a partial one", () => {
    expect(interpolate({ a: "${n}", b: "x-${n}" }, { n: 3 })).toEqual({ a: 3, b: "x-3" });
  });

  it("refuses an undefined variable", () => {
    expect(() => interpolate("${missing}", {})).toThrow("${missing} is not defined");
  });
});

describe("match", () => {
  it("compares scalars exactly", () => {
    expect(match(200, 200)).toEqual([]);
    expect(match("200", 200)).toEqual(['$: expected 200, got "200"']);
  });

  it("matches the keys a mapping names and ignores others", () => {
    expect(match({ a: 1, b: 2 }, { a: 1 })).toEqual([]);
    expect(match({ a: 1 }, { a: 2 })).toEqual(["$.a: expected 2, got 1"]);
  });

  it("matches lists element by element with the same length", () => {
    expect(match([1, 2], [1, 2])).toEqual([]);
    expect(match([1, 2, 3], [1, 2])).toHaveLength(1);
  });

  it("supports the matcher operators", () => {
    expect(match({ a: "x" }, { a: { $type: "string" } })).toEqual([]);
    expect(match({}, { a: { $absent: true } })).toEqual([]);
    expect(match({ a: 1 }, { a: { $absent: true } })).toEqual(["$.a: expected absent, got 1"]);
    expect(match({ a: 1 }, { a: { $present: true } })).toEqual([]);
    expect(match("Bearer x", { $regex: "^Bearer " })).toEqual([]);
    expect(match(400, { $one_of: [400, 401] })).toEqual([]);
    expect(match(500, { $one_of: [400, 401] })).toHaveLength(1);
    expect(match(["S256", "plain"], { $includes: "S256" })).toEqual([]);
    expect(match(["plain"], { $includes: "S256" })).toHaveLength(1);
    expect(match("no-store, private", { $includes: "no-store" })).toEqual([]);
    expect(match("a", { $not: "b" })).toEqual([]);
    expect(match("a", { $not: "a" })).toHaveLength(1);
    expect(match("openid  email", { $space_set: "email openid" })).toEqual([]);
    expect(match("openid", { $space_set: "email openid" })).toHaveLength(1);
    expect(
      match("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", {
        $s256: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
      }),
    ).toEqual([]);
    expect(match("other", { $s256: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM" })).toHaveLength(1);
    expect(match(1, { $nope: 1 })).toEqual(["$: unknown matcher $nope"]);
  });

  it("decodes a JWT and matches its header and claims", async () => {
    const jwt = await new SignJWT({ sub: "user-alice" })
      .setProtectedHeader({ alg: "HS256", typ: "at+jwt" })
      .sign(new TextEncoder().encode("k".repeat(32)));
    expect(match(jwt, { $jwt: { header: { typ: "at+jwt" }, claims: { sub: "user-alice" } } })).toEqual([]);
    expect(match(jwt, { $jwt: { claims: { sub: "bob" } } })).toEqual([
      '$<claims>.sub: expected "bob", got "user-alice"',
    ]);
    expect(match("opaque", { $jwt: {} })).toEqual(['$: expected a JWT, got "opaque"']);
  });

  it("matches every entry of a list with $each and repeated entries with $distinct", () => {
    expect(match(["a1", "b2"], { $each: { $regex: "^[a-z][0-9]$" } })).toEqual([]);
    expect(match(["a1", "B2"], { $each: { $regex: "^[a-z][0-9]$" } })).toHaveLength(1);
    expect(match("a1", { $each: {} })).toHaveLength(1);
    expect(match(["a", "b"], { $distinct: true })).toEqual([]);
    expect(match(["a", "a"], { $distinct: true })).toHaveLength(1);
    expect(match(["a", "a"], { $distinct: false })).toEqual([]);
  });
});
