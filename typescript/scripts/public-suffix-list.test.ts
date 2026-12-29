import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import {
  PUBLIC_SUFFIX_RULES,
  publicSuffixListInfo,
} from "../src/server/public-suffix/rules.ts";
import {
  diffRules,
  renderDriftReport,
  renderRust,
} from "./public-suffix-list.ts";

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
  env?: Record<string, string>;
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
        "../../.github/workflows/public-suffix-freshness.yml",
        import.meta.url,
      ),
      "utf8",
    ),
  ) as {
    env: Record<string, string>;
    permissions: Record<string, string>;
    jobs: Record<string, Job>;
  };
  const jobs = Object.entries(workflow.jobs);
  const runsPackageCode = (job: Job): boolean =>
    job.steps.some(
      (step) =>
        /\b(pnpm|npm|npx|node|yarn|bun|tsx|python3?|ruby|php)\b|node_modules/.test(
          step.run ?? "",
        ) || (step.uses ?? "").startsWith("./"),
    );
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

  it("proposes the refreshed snapshot as a pull request instead of pushing to main", () => {
    const propose = workflow.jobs.propose!;
    expect(propose.permissions).toEqual({
      contents: "write",
      "pull-requests": "write",
    });
    const script = propose.steps.map((step) => step.run ?? "").join("\n");
    expect(script).toContain("gh pr create");
    expect(propose.steps.at(-1)!.env!.BRANCH).toBe(
      "automation/public-suffix-list",
    );
    expect(script.match(/git push[^\n]*/g)).toEqual([
      'git push --force origin "$BRANCH"',
    ]);
    expect(script).not.toMatch(/gh pr merge|\/merge\b|--auto\b/);
  });

  it("finds its own open pull request by owner and branch, never another repository's", () => {
    const script = workflow.jobs
      .propose!.steps.map((step) => step.run ?? "")
      .join("\n");
    expect(script).not.toMatch(/gh pr list/);
    expect(script).toContain(
      "pulls?state=open&head=$GITHUB_REPOSITORY_OWNER:$BRANCH",
    );
  });

  it("proposes only from a run on main, so a dispatch on another branch cannot fill the pull request", () => {
    expect(workflow.jobs.propose!.if).toBe(
      "always() && github.ref == 'refs/heads/main' && needs.freshness.outputs.drift == 'true'",
    );
  });

  it("stages nothing but every port's generated snapshot", () => {
    const script = workflow.jobs
      .propose!.steps.map((step) => step.run ?? "")
      .join("\n");
    expect(script.match(/git add [^\n]*/g)).toEqual([
      "git add $SNAPSHOT_FILES",
    ]);
  });

  it("lists every file in the repository that holds the snapshot's hash", () => {
    const root = fileURLToPath(new URL("../../", import.meta.url));
    const copies = execFileSync(
      "git",
      ["grep", "-l", "-F", publicSuffixListInfo.sha256],
      { cwd: root, encoding: "utf8" },
    );
    expect(workflow.env.SNAPSHOT_FILES!.split(" ").toSorted()).toEqual(
      copies.trim().split("\n").toSorted(),
    );
  });

  it("regenerates each port's copy with that port's own script", () => {
    const script = workflow.jobs
      .freshness!.steps.map((step) => step.run ?? "")
      .join("\n");
    for (const command of [
      "cd typescript && pnpm psl:update",
      "cd csharp && node scripts/public-suffix.ts",
      "cd java && node scripts/public-suffix.ts",
      "cd go && node scripts/public-suffix.ts",
      "cd php && node scripts/public-suffix.ts --write",
      "cd python && python3 scripts/public_suffix.py",
      "cd ruby && ruby scripts/public_suffix.rb",
    ]) {
      expect(script).toContain(`(${command})`);
    }
  });

  it("falls back to an issue only when a failed check produced no pull request", () => {
    const report = workflow.jobs.report!;
    expect(report.permissions).toEqual({ issues: "write" });
    expect(report.needs).toEqual(["freshness", "propose"]);
    expect(report.if).toBe(
      "always() && needs.freshness.result == 'failure' && needs.propose.result != 'success'",
    );
  });
});

describe("the Rust snapshot", () => {
  it("holds the same rules and source details as the TypeScript snapshot", () => {
    const rust = readFileSync(
      new URL(
        "../../rust/crates/udibo-oauth2/src/public_suffix/rules.rs",
        import.meta.url,
      ),
      "utf8",
    );
    expect(rust).toBe(
      renderRust(PUBLIC_SUFFIX_RULES.split("\n"), publicSuffixListInfo),
    );
  });

  it("refuses a rule it cannot write as a plain Rust string", () => {
    for (const rule of ['a"b', "a\\b", "a b", "é.example"]) {
      expect(() =>
        renderRust([rule], { retrieved: "2026-01-01", sha256: "0" }),
      ).toThrow(rule);
    }
  });
});
