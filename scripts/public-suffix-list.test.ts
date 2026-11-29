import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { diffRules, renderDriftReport } from "./public-suffix-list.ts";

describe("diffRules", () => {
  it("reports no drift when only the order of the rules differs", () => {
    expect(
      diffRules(["com", "co.uk", "*.ck"], ["*.ck", "com", "co.uk"]),
    ).toEqual({
      added: [],
      removed: [],
    });
  });

  it("separates the rules upstream gained from the ones it dropped", () => {
    expect(
      diffRules(
        ["com", "replit.dev", "leapcell.app"],
        ["com", "*.replit.dev", "softr.app"],
      ),
    ).toEqual({
      added: ["*.replit.dev", "softr.app"],
      removed: ["replit.dev", "leapcell.app"],
    });
  });
});

describe("renderDriftReport", () => {
  const removed = Array.from({ length: 25 }, (_, i) => `gone-${i}.example`);
  const added = Array.from({ length: 30 }, (_, i) => `new-${i}.example`);
  const report = renderDriftReport(
    { added, removed },
    { retrieved: "2026-09-22", bundledCount: 10330, upstreamCount: 10335 },
  );

  it("lists every removed and added rule, however many there are", () => {
    for (const rule of [...removed, ...added]) {
      expect(report).toContain(`\`${rule}\``);
    }
  });

  it("puts the removed rules, which can loosen wildcard acceptance, first", () => {
    expect(report.indexOf("Removed (25)")).toBeGreaterThan(-1);
    expect(report.indexOf("Removed (25)")).toBeLessThan(
      report.indexOf("Added (30)"),
    );
  });

  it("states the age and size of the bundled snapshot", () => {
    expect(report).toContain("2026-09-22");
    expect(report).toContain("10330");
    expect(report).toContain("10335");
  });

  it("says none when a side has no changes", () => {
    expect(
      renderDriftReport(
        { added: ["a.example"], removed: [] },
        { retrieved: "2026-09-22", bundledCount: 1, upstreamCount: 2 },
      ),
    ).toContain("Removed (0)\n\nNone.");
  });
});

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  with?: Record<string, unknown>;
}

interface Job {
  permissions?: Record<string, string>;
  needs?: string | string[];
  if?: string;
  steps: Step[];
}

describe("the freshness workflow", () => {
  const workflow = parse(
    readFileSync(
      new URL(
        "../.github/workflows/public-suffix-freshness.yml",
        import.meta.url,
      ),
      "utf8",
    ),
  ) as { permissions: Record<string, string>; jobs: Record<string, Job> };
  const jobs = Object.entries(workflow.jobs);
  const runsPackageCode = (job: Job): boolean =>
    job.steps.some((step) => /\b(pnpm|npm|npx|node)\b/.test(step.run ?? ""));
  const canWrite = (job: Job): boolean =>
    Object.values(job.permissions ?? {}).includes("write");

  it("grants no write permission by default", () => {
    expect(workflow.permissions).toEqual({ contents: "read" });
  });

  it("never runs package code in a job that holds a write permission", () => {
    const offenders = jobs
      .filter(([, job]) => runsPackageCode(job) && canWrite(job))
      .map(([name]) => name);
    expect(offenders).toEqual([]);
    expect(jobs.some(([, job]) => runsPackageCode(job))).toBe(true);
  });

  it("reports a failed check from a job that holds only the issue permission", () => {
    const report = workflow.jobs.report!;
    expect(report.permissions).toEqual({ issues: "write" });
    expect(report.needs).toBe("freshness");
    expect(report.if).toBe(
      "always() && needs.freshness.outputs.check-failed == 'true'",
    );
  });
});
