import { readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";

import { parse } from "yaml";
import { describe, expect, it } from "vitest";

import { pinnedConsumerNpmProblem } from "./npm-smoke.ts";

interface Step {
  name?: string;
  run?: string;
  if?: string;
}
interface Workflow {
  jobs: Record<
    string,
    { strategy?: { matrix?: { node?: number[] } }; steps: Step[] }
  >;
}

const root = fileURLToPath(new URL("../", import.meta.url));
const workflow = parse(
  readFileSync(join(root, "../.github/workflows/ci-cd.yml"), "utf8"),
) as Workflow;
const packageJob = workflow.jobs.package!;

const CHANGED = "needs.changes.outputs.typescript == 'true'";

function matrixCondition(step: Step): string | undefined {
  if (step.if === CHANGED) return undefined;
  return step.if?.replace(new RegExp(`^${CHANGED} && \\((.*)\\)$`), "$1");
}

function stepsOnNode(node: number): Step[] {
  return packageJob.steps.filter((step) => {
    const condition = matrixCondition(step);
    return condition === undefined || condition === `matrix.node == ${node}`;
  });
}

function indexOfRun(steps: Step[], pattern: RegExp): number {
  return steps.findIndex((step) => pattern.test(step.run ?? ""));
}

describe("pinnedConsumerNpmProblem", () => {
  it("rejects npm 10, which crashes in #loadPeerSet on a trailing Vitest pin", () => {
    expect(pinnedConsumerNpmProblem("10.9.9")).toContain(
      "https://github.com/npm/cli/issues/9787",
    );
  });

  it("rejects the last npm 11 release before the fix", () => {
    expect(pinnedConsumerNpmProblem("11.5.0")).toContain("before 11.6.0");
  });

  it("accepts the first fixed npm and anything later", () => {
    expect(pinnedConsumerNpmProblem("11.6.0")).toBeUndefined();
    expect(pinnedConsumerNpmProblem("11.21.0\n")).toBeUndefined();
    expect(pinnedConsumerNpmProblem("12.0.0")).toBeUndefined();
  });

  it("rejects output it cannot read as a version", () => {
    expect(pinnedConsumerNpmProblem("not a version")).toContain(
      'cannot read the npm version from "not a version"',
    );
  });
});

describe("the package smoke job", () => {
  it("installs the tarball with Node 22's bundled npm before replacing it", () => {
    const steps = stepsOnNode(22);
    const bundled = indexOfRun(steps, /npm-smoke\.ts --install-only$/);
    const upgrade = indexOfRun(steps, /^npm install -g npm@/);
    const pinned = indexOfRun(steps, /^pnpm smoke$/);
    expect(bundled).toBeGreaterThan(-1);
    expect(upgrade).toBeGreaterThan(bundled);
    expect(pinned).toBeGreaterThan(upgrade);
  });

  it("upgrades Node 22 to an exact npm that can resolve the pinned consumer", () => {
    const upgrade = stepsOnNode(22).find((step) =>
      step.run?.startsWith("npm install -g npm@"),
    );
    const version = /npm@(\d+\.\d+\.\d+)$/.exec(upgrade?.run ?? "")?.[1];
    expect(version).toBeDefined();
    expect(pinnedConsumerNpmProblem(version!)).toBeUndefined();
  });

  it("runs the pinned consumer with the bundled npm on every newer Node", () => {
    const newer = (packageJob.strategy?.matrix?.node ?? []).filter(
      (node) => node > 22,
    );
    expect(newer.length).toBeGreaterThan(0);
    for (const node of newer) {
      const steps = stepsOnNode(node);
      expect(indexOfRun(steps, /^npm install -g npm@/)).toBe(-1);
      expect(indexOfRun(steps, /^pnpm smoke$/)).toBeGreaterThan(-1);
    }
  });
});

describe("the required TypeScript matrix checks", () => {
  it.each(["test", "package"])(
    "%s runs on every pull request and gates each step, so its matrix names always report",
    (name) => {
      const job = workflow.jobs[name] as { if?: string; steps: Step[] };
      expect(job.if).toBeUndefined();
      const guides =
        "matrix.coverage && needs.changes.outputs.guides == 'true'";
      const setup = ["Clone repository", "Setup pnpm", "Setup Node.js"];
      if (name === "test") {
        expect(job.steps.map((step) => step.name)).toEqual(
          expect.arrayContaining([...setup, "Check shared guide samples"]),
        );
      }
      for (const step of job.steps) {
        if (name === "test" && setup.includes(step.name ?? "")) {
          expect(step.if, step.name).toBe(`${CHANGED} || (${guides})`);
          continue;
        }
        if (name === "test" && step.name === "Check shared guide samples") {
          expect(step.if).toBe(guides);
          expect(step.run).toContain(
            "pnpm exec vitest run scripts/languages-manifest.test.ts",
          );
          continue;
        }
        expect(
          step.if === CHANGED || step.if?.startsWith(`${CHANGED} && (`),
          step.name,
        ).toBe(true);
      }
    },
  );
});
