import { describe, expect, it } from "vitest";

import { parseDifferentialCli } from "./differential-cli.ts";
import { difference, newSide, normalizeSnapshot, normalizeValue, planRun, random, untriaged, type Diff } from "./differential.ts";

function jwt(header: object, payload: object): string {
  const part = (value: object): string => Buffer.from(JSON.stringify(value)).toString("base64url");
  return `${part(header)}.${part(payload)}.signature`;
}

describe("planRun", () => {
  it("gives the same plan for the same seed and run", () => {
    expect(planRun(7, 3, 25)).toEqual(planRun(7, 3, 25));
  });

  it("gives other plans for other runs", () => {
    expect(planRun(7, 3, 25)).not.toEqual(planRun(7, 4, 25));
  });

  it("covers every step kind over a campaign", () => {
    const kinds = new Set(Array.from({ length: 20 }, (_, run) => planRun(1, run, 40).steps.map((step) => step.kind)).flat());
    expect([...kinds].toSorted()).toEqual([
      "authorize", "clock", "discovery", "introspect", "revoke", "token_client_credentials", "token_code",
      "token_malformed", "token_refresh", "userinfo",
    ]);
  });

  it("draws numbers in [0, 1)", () => {
    const next = random(42);
    for (let index = 0; index < 1000; index++) {
      const value = next();
      expect(value).toBeGreaterThanOrEqual(0);
      expect(value).toBeLessThan(1);
    }
  });
});

describe("normalizeValue", () => {
  it("renames generated values in order of first appearance, so two sides compare equal", () => {
    const left = newSide("left", "http://127.0.0.1:1");
    const right = newSide("right", "http://127.0.0.1:2");
    const answer = (access: string, refresh: string): unknown => ({ access_token: access, refresh_token: refresh, scope: "read" });
    expect(normalizeValue(answer("a1", "r1"), left)).toEqual(normalizeValue(answer("b1", "s1"), right));
    expect(normalizeValue({ token: "a1" }, left)).toEqual(normalizeValue({ token: "b1" }, right));
    expect(normalizeValue({ token: "r1" }, left)).not.toEqual(normalizeValue({ token: "b1" }, right));
  });

  it("decodes a JWT and compares its claims, not its signature", () => {
    const side = newSide("left", "http://127.0.0.1:1");
    expect(normalizeValue({ id_token: jwt({ alg: "ES256" }, { sub: "user-alice", at_hash: "x", jti: "j1" }) }, side)).toEqual({
      id_token: { $jwt: { header: { alg: "ES256" }, payload: { at_hash: "<hash>", jti: "<generated #1>", sub: "user-alice" } } },
    });
  });

  it("hides error_description text but keeps the error code", () => {
    const side = newSide("left", "http://127.0.0.1:1");
    expect(normalizeValue({ error: "invalid_grant", error_description: "words" }, side)).toEqual({
      error: "invalid_grant",
      error_description: "<text>",
    });
  });
});

describe("normalizeSnapshot", () => {
  it("compares Allow as a set of methods without HEAD", () => {
    const side = newSide("left", "http://127.0.0.1:1");
    const snap = (allow: string) => ({ status: 405, headers: { allow }, text: "", json: undefined });
    expect(normalizeSnapshot(snap("GET,HEAD,POST"), side)).toEqual(normalizeSnapshot(snap("POST, GET"), side));
  });

  it("compares a redirect on the harness by path and its query with the code renamed", () => {
    const left = newSide("left", "http://127.0.0.1:1");
    const right = newSide("right", "http://127.0.0.1:2");
    const snap = (location: string) => ({ status: 302, headers: { location }, text: "", json: undefined });
    expect(normalizeSnapshot(snap("https://rp.example/cb?code=abc&state=s"), left)).toEqual(
      normalizeSnapshot(snap("https://rp.example/cb?state=s&code=xyz"), right),
    );
  });
});

describe("difference", () => {
  it("lists each differing path with both values", () => {
    expect(difference({ status: 400, body: { error: "a" } }, { status: 400, body: { error: "b" } })).toEqual([
      { path: "$.body.error", left: "a", right: "b" },
    ]);
  });

  it("finds no difference between equal values", () => {
    expect(difference({ a: [1, { b: 2 }] }, { a: [1, { b: 2 }] })).toEqual([]);
  });
});

describe("untriaged", () => {
  it("keeps only diffs the ledger does not list", () => {
    const diff = (id: string): Diff => ({ id, run: 0, step: 0, plan: { kind: "clock", seconds: 1 }, options: {}, differences: [] });
    const ledger = new Map([["a:$.status", { id: "a:$.status", reason: "r", issue: "https://github.com/udibo/oauth2/issues/1" }]]);
    expect(untriaged([diff("a:$.status"), diff("b:$.status")], ledger).map(({ id }) => id)).toEqual(["b:$.status"]);
  });
});

describe("parseDifferentialCli", () => {
  it("reads both targets and the campaign size", () => {
    expect(
      parseDifferentialCli(["--left", "http://127.0.0.1:1", "--right", "http://127.0.0.1:2", "--seed", "9", "--runs", "3"]),
    ).toEqual({
      left: "http://127.0.0.1:1",
      right: "http://127.0.0.1:2",
      leftName: "typescript",
      rightName: "rust",
      seed: 9,
      runs: 3,
      steps: 30,
    });
  });

  it("refuses a missing target and a non-numeric count", () => {
    expect(() => parseDifferentialCli(["--right", "http://127.0.0.1:2"])).toThrow("--left");
    expect(() => parseDifferentialCli(["--left", "http://a", "--right", "http://b", "--runs", "x"])).toThrow("--runs");
  });
});
