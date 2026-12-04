import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import { clientEntries, crossEntries, loadLedger, serverEntries, staleEntries } from "./ledger.ts";

const root = mkdtempSync(join(tmpdir(), "ledger-"));
mkdirSync(join(root, "expected-failures"));
afterAll(() => rmSync(root, { recursive: true, force: true }));

function write(entries: unknown): void {
  writeFileSync(join(root, "expected-failures", "demo.json"), JSON.stringify(entries));
}

const issue = "https://github.com/udibo/oauth2/issues/290";

describe("loadLedger", () => {
  it("reads entries by id", () => {
    write([{ id: "clock.a", reason: "no injected clock yet", issue }]);
    expect(loadLedger("demo", root).get("clock.a")?.issue).toBe(issue);
  });

  it("requires a reason and an issue URL for every entry", () => {
    write([{ id: "clock.a", reason: "", issue }]);
    expect(() => loadLedger("demo", root)).toThrow("reason must say why");
    write([{ id: "clock.a", reason: "x", issue: "#290" }]);
    expect(() => loadLedger("demo", root)).toThrow("GitHub issue URL");
  });

  it("refuses a repeated id and a missing ledger", () => {
    write([
      { id: "a", reason: "x", issue },
      { id: "a", reason: "y", issue },
    ]);
    expect(() => loadLedger("demo", root)).toThrow("listed twice");
    expect(() => loadLedger("absent", root)).toThrow();
  });
});

describe("staleEntries", () => {
  it("names ledger ids no scenario has", () => {
    write([
      { id: "a", reason: "x", issue },
      { id: "gone", reason: "x", issue },
    ]);
    expect(staleEntries(loadLedger("demo", root), new Set(["a"]))).toEqual(["gone"]);
  });
});

describe("clientEntries, crossEntries and serverEntries", () => {
  it("split the ledger by the client. and cross. prefixes", () => {
    const entry = (id: string) => [id, { id, reason: "r", issue: "https://github.com/a/b/issues/1" }] as const;
    const ledger = new Map([entry("client.flow.a"), entry("cross.flow.a"), entry("token.a")]);
    expect([...clientEntries(ledger).keys()]).toEqual(["client.flow.a"]);
    expect([...crossEntries(ledger).keys()]).toEqual(["cross.flow.a"]);
    expect([...serverEntries(ledger).keys()]).toEqual(["token.a"]);
  });
});
