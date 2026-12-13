import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { checkContractCoverage, listContractIds } from "./contract-coverage.ts";

const repositoryRoot = resolve(
  fileURLToPath(new URL("../..", import.meta.url)),
);
const schema = join(repositoryRoot, "conformance/contracts/schema.json");

const suite = (cases: string): string =>
  [
    "suite: demo-store",
    "trait: DemoStore",
    "runner: runDemoStoreContractTests",
    "source: typescript/src/demo.ts",
    "cases:",
    cases,
  ].join("\n");

const BOTH_CASES = [
  "  - id: demo-store/get/returns-record",
  "    rule: Get returns the saved record.",
  "    kind: behavior",
  "  - id: demo-store/take/exactly-one-taker",
  "    rule: Take hands a record to exactly one of several concurrent takers.",
  "    kind: race",
  "    guards: A get-then-delete take that hands one record to two callers.",
].join("\n");

describe("contract coverage", () => {
  let root: string;

  beforeEach(() => {
    root = mkdtempSync(join(tmpdir(), "contract-coverage-"));
    mkdirSync(join(root, "conformance/contracts/untested"), {
      recursive: true,
    });
    mkdirSync(join(root, "typescript/src"), { recursive: true });
    cpSync(schema, join(root, "conformance/contracts/schema.json"));
  });

  afterEach(() => {
    rmSync(root, { recursive: true, force: true });
  });

  function write(path: string, text: string): void {
    writeFileSync(join(root, path), text);
  }

  it("counts PHP fixture cases and ignores Composer dependencies", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    mkdirSync(join(root, "php/tests"), { recursive: true });
    mkdirSync(join(root, "php/vendor/library"), { recursive: true });
    write(
      "php/tests/Demo.php",
      "<?php /** [contract:demo-store/get/returns-record] */",
    );
    write(
      "php/vendor/library/Other.php",
      "<?php /** [contract:demo-store/stale] */",
    );
    write(
      "conformance/contracts/untested/php.yaml",
      "ids: [demo-store/take/exactly-one-taker]",
    );
    expect(checkContractCoverage(root, "php")).toEqual([]);
  });

  it("checks PHP contract traits and the pending ledger together", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    mkdirSync(join(root, "php/src/Testing/Contract"), { recursive: true });
    write(
      "php/src/Testing/Contract/Demo.php",
      "<?php /** [contract:demo-store/get/returns-record] */",
    );
    write(
      "conformance/contracts/untested/php.yaml",
      "ids: [demo-store/take/exactly-one-taker]",
    );
    expect(checkContractCoverage(root, "php")).toEqual([]);
  });

  it("passes when every listed id is tagged", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    write(
      "typescript/src/demo.ts",
      [
        'it("returns the record [contract:demo-store/get/returns-record]");',
        'it("one taker [contract:demo-store/take/exactly-one-taker]");',
      ].join("\n"),
    );
    expect(checkContractCoverage(root, "typescript")).toEqual([]);
  });

  it("reports a listed id with no tag", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    write(
      "typescript/src/demo.ts",
      'it("x [contract:demo-store/get/returns-record]");',
    );
    expect(checkContractCoverage(root, "typescript")).toEqual([
      "demo-store/take/exactly-one-taker has no typescript test tagged [contract:demo-store/take/exactly-one-taker]",
    ]);
  });

  it("accepts an untagged id listed as untested, and reports it once tagged", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    write(
      "conformance/contracts/untested/typescript.yaml",
      "ids:\n  - demo-store/take/exactly-one-taker\n",
    );
    write(
      "typescript/src/demo.ts",
      'it("x [contract:demo-store/get/returns-record]");',
    );
    expect(checkContractCoverage(root, "typescript")).toEqual([]);

    write(
      "typescript/src/demo.ts",
      [
        'it("x [contract:demo-store/get/returns-record]");',
        'it("y [contract:demo-store/take/exactly-one-taker]");',
      ].join("\n"),
    );
    expect(checkContractCoverage(root, "typescript")).toEqual([
      "demo-store/take/exactly-one-taker is tagged, so remove it from untested/typescript.yaml",
    ]);
  });

  it("reports a tag and an untested entry that name no listed id", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    write(
      "conformance/contracts/untested/typescript.yaml",
      "ids:\n  - demo-store/gone\n",
    );
    write(
      "typescript/src/demo.ts",
      [
        'it("x [contract:demo-store/get/returns-record]");',
        'it("y [contract:demo-store/take/exactly-one-taker]");',
        'it("z [contract:demo-store/renamed]");',
      ].join("\n"),
    );
    expect(checkContractCoverage(root, "typescript")).toEqual([
      `${join(root, "typescript/src/demo.ts")} tags demo-store/renamed, which no contract suite lists`,
      "untested/typescript.yaml lists demo-store/gone, which no contract suite lists",
    ]);
  });

  it("reports an id listed twice", () => {
    write(
      "conformance/contracts/demo-store.yaml",
      suite(
        [
          "  - id: demo-store/get/returns-record",
          "    rule: One.",
          "    kind: behavior",
          "  - id: demo-store/get/returns-record",
          "    rule: Two.",
          "    kind: behavior",
        ].join("\n"),
      ),
    );
    write(
      "typescript/src/demo.ts",
      'it("x [contract:demo-store/get/returns-record]");',
    );
    expect(checkContractCoverage(root, "typescript")).toEqual([
      "demo-store/get/returns-record is listed more than once",
    ]);
  });

  it("refuses a race case without guards", () => {
    write(
      "conformance/contracts/demo-store.yaml",
      suite(
        [
          "  - id: demo-store/take/exactly-one-taker",
          "    rule: Take hands a record to one taker.",
          "    kind: race",
        ].join("\n"),
      ),
    );
    expect(() => listContractIds(root)).toThrow(/guards/);
  });

  it("refuses an id outside its suite", () => {
    write(
      "conformance/contracts/demo-store.yaml",
      suite(
        [
          "  - id: other-store/get/returns-record",
          "    rule: Get returns the saved record.",
          "    kind: behavior",
        ].join("\n"),
      ),
    );
    expect(() => listContractIds(root)).toThrow(/must start with demo-store/);
  });

  it("reads Python docstring tags and skips virtual environments", () => {
    write("conformance/contracts/demo-store.yaml", suite(BOTH_CASES));
    mkdirSync(join(root, "python/tests"), { recursive: true });
    mkdirSync(join(root, "python/.venv/lib"), { recursive: true });
    write(
      "python/tests/test_demo.py",
      '"""Returns the record. [contract:demo-store/get/returns-record]"""',
    );
    write(
      "python/.venv/lib/stale.py",
      '"""[contract:demo-store/take/exactly-one-taker]"""',
    );
    expect(checkContractCoverage(root, "python")).toEqual([
      "demo-store/take/exactly-one-taker has no python test tagged [contract:demo-store/take/exactly-one-taker]",
    ]);
  });

  it("refuses an unknown language", () => {
    expect(() => checkContractCoverage(root, "cobol")).toThrow(
      'unknown language "cobol"',
    );
  });
});

describe("the repository's contract list", () => {
  it("is covered by the TypeScript tests", () => {
    expect(checkContractCoverage(repositoryRoot, "typescript")).toEqual([]);
  });
});
