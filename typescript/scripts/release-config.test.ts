import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runInNewContext } from "node:vm";

import { parse } from "yaml";
import { describe, expect, it, vi } from "vitest";

import { pinnedConsumerNpmProblem } from "./npm-smoke.ts";

interface Step {
  name?: string;
  uses?: string;
  run?: string;
  if?: string;
  env?: Record<string, string>;
  with?: Record<string, unknown>;
  "continue-on-error"?: boolean;
}
interface Job {
  strategy?: unknown;
  needs?: string[];
  if?: string;
  environment?: string | { name: string; url?: string };
  permissions?: Record<string, string>;
  steps: Step[];
}
interface Workflow {
  on: { pull_request: { types: string[] } };
  jobs: Record<string, Job>;
}

const root = fileURLToPath(new URL("../", import.meta.url));
const read = (path: string): string => readFileSync(join(root, path), "utf8");
const workflowText = read("../.github/workflows/ci-cd.yml");
const workflow = parse(workflowText) as Workflow;
const release = workflow.jobs.release!;

const releaseConfig = JSON.parse(read(".releaserc.json")) as {
  repositoryUrl?: string;
  plugins: (string | [string, Record<string, unknown>])[];
};
const pluginNames = releaseConfig.plugins.map((plugin) =>
  typeof plugin === "string" ? plugin : plugin[0],
);

function pluginOptions(name: string): Record<string, unknown> {
  for (const plugin of releaseConfig.plugins) {
    if (Array.isArray(plugin) && plugin[0] === name) return plugin[1];
  }
  throw new Error(`${name} is not configured`);
}

const TRUSTED_PUBLISHING_MIN_NPM = "11.5.1";

function npmInstalls(steps: Step[]): string[] {
  return steps.flatMap((step) =>
    (step.run ?? "")
      .split("\n")
      .map((line) => line.trim())
      .filter((line) => line.startsWith("npm install -g npm@")),
  );
}

function exactNpmVersion(install: string): string | undefined {
  return /^npm install -g npm@(\d+\.\d+\.\d+)$/.exec(install)?.[1];
}

function compareVersions(a: string, b: string): number {
  const [left, right] = [a, b].map((version) => version.split(".").map(Number));
  for (let index = 0; index < 3; index++) {
    const difference = left![index]! - right![index]!;
    if (difference !== 0) return difference;
  }
  return 0;
}

function environmentName(job: Job): string | undefined {
  return typeof job.environment === "string"
    ? job.environment
    : job.environment?.name;
}

const manifest = JSON.parse(read("package.json")) as {
  devDependencies: Record<string, string>;
};

describe("release configuration", () => {
  it("treats a breaking change as a minor while the package is 0.x", () => {
    const rules = pluginOptions("./scripts/release-commits.ts")
      .releaseRules as { breaking?: boolean; release: string }[];
    expect(rules.find((rule) => rule.breaking)?.release).toBe("minor");
  });

  it("reads a ! in the commit header as a breaking change", () => {
    expect(pluginOptions("./scripts/release-commits.ts").preset).toBe(
      "conventionalcommits",
    );
  });

  it("analyzes only the commits that change the TypeScript package, spec or suite", () => {
    expect(pluginNames).not.toContain("@semantic-release/commit-analyzer");
    expect(pluginNames).not.toContain(
      "@semantic-release/release-notes-generator",
    );
    expect(pluginNames[0]).toBe("./scripts/release-commits.ts");
  });

  it("type-checks the package before spending an immutable version", () => {
    expect(pluginNames).toContain("@sebbo2002/semantic-release-jsr");
    expect(JSON.stringify(releaseConfig)).not.toContain("--no-check");
  });

  it("publishes the package directory, which holds the built dist/", () => {
    expect(pluginNames).toContain("@semantic-release/npm");
    expect(JSON.stringify(releaseConfig)).not.toContain("pkgRoot");
  });

  it("commits the version files semantic-release rewrites, and no Deno file", () => {
    const assets = pluginOptions("@semantic-release/git").assets as string[];
    expect(assets).toEqual([
      "CHANGELOG.md",
      "package.json",
      "jsr.json",
      "README.md",
      "docs/**/*.md",
      "llms-full.txt",
      "skills/udibo-oauth2/SKILL.md",
    ]);
  });

  it("verifies the release before any file is prepared or published", () => {
    expect(pluginNames.indexOf("@semantic-release/exec")).toBeLessThan(
      pluginNames.indexOf("@semantic-release/npm"),
    );
    expect(pluginOptions("@semantic-release/exec").prepareCmd).toBe(
      "node scripts/skill-version.ts ${nextRelease.version}",
    );
    expect(pluginOptions("@semantic-release/exec")).toHaveProperty(
      "verifyReleaseCmd",
    );
  });

  it("pins every release plugin and its preset to an exact devDependency", () => {
    const needed = [
      "semantic-release",
      "conventional-changelog-conventionalcommits",
      "@semantic-release/commit-analyzer",
      "@semantic-release/release-notes-generator",
      ...pluginNames.filter((name) => !name.startsWith("./")),
    ];
    for (const name of needed) {
      expect(manifest.devDependencies[name], name).toMatch(/^\d+\.\d+\.\d+$/);
    }
  });
});

describe("release workflow", () => {
  it("stays skipped until the release gate variable is set", () => {
    const condition = release.if ?? "";
    expect(condition).toContain("vars.OAUTH2_RELEASE_ENABLED == 'true'");
    expect(condition).toContain("github.ref == 'refs/heads/main'");
    expect(condition).toContain("github.event_name == 'push'");
  });

  it("runs only after every other job passes", () => {
    const others = Object.keys(workflow.jobs).filter(
      (name) => name !== "release",
    );
    expect([...(release.needs ?? [])].sort()).toEqual(others.sort());
    expect(release.if ?? "").not.toMatch(
      /\b(?:always|cancelled|failure|success)\s*\(/i,
    );
  });

  it("requires a real browser test verdict without skipped or allowed failures", () => {
    const browser = workflow.jobs["react-browser"]!;
    expect(browser.if).toBe("needs.changes.outputs.typescript == 'true'");
    const run = browser.steps.find(
      (step) => step.run?.trim() === "pnpm test:browser",
    );
    expect(run).toBeDefined();
    const install = browser.steps.findIndex((step) =>
      step.run?.includes("playwright install --with-deps chromium"),
    );
    expect(install).toBeGreaterThan(-1);
    expect(install).toBeLessThan(browser.steps.indexOf(run!));
    for (const step of browser.steps) {
      expect(step.if).toBeUndefined();
      expect(step["continue-on-error"] ?? false).toBe(false);
    }
  });

  it("publishes from the release environment, so only main can reach its secrets", () => {
    expect(environmentName(release)).toBe("release");
  });

  it("mints an OIDC token instead of storing a registry credential", () => {
    expect(release.permissions).toEqual({
      contents: "write",
      "id-token": "write",
      issues: "write",
      "pull-requests": "write",
    });
    expect(workflowText).not.toMatch(/^\s*NPM_TOKEN:/m);
    expect(workflowText).not.toMatch(/NODE_AUTH_TOKEN/);
  });

  it("reads the whole history semantic-release derives the version from", () => {
    const checkout = release.steps.find((step) =>
      step.uses?.startsWith("actions/checkout@"),
    );
    expect(checkout?.with?.["fetch-depth"]).toBe(0);
  });

  it("pushes the release commit with the deploy key that bypasses branch protection", () => {
    const checkout = release.steps.find((step) =>
      step.uses?.startsWith("actions/checkout@"),
    );
    expect(checkout?.with?.["ssh-key"]).toBe("${{ secrets.DEPLOY_KEY }}");
  });

  it("pushes over the deploy key's SSH remote, not package.json's https URL", () => {
    expect(releaseConfig.repositoryUrl).toBe("git@github.com:udibo/oauth2.git");
  });

  it("checks branch commits and proposed squash text before PR admission", () => {
    const steps = workflow.jobs.test!.steps;
    const checkout = steps.find((step) =>
      step.uses?.startsWith("actions/checkout@"),
    );
    expect(checkout?.with?.["fetch-depth"]).toBe(0);
    const guard = steps.find((step) => step.run?.includes("--references-only"));
    expect(guard?.if).toContain("github.event_name == 'pull_request'");
    expect(guard?.env).toEqual({
      RELEASE_REFERENCE_BASE: "${{ github.event.pull_request.base.sha }}",
      RELEASE_REFERENCE_PR_TITLE: "${{ github.event.pull_request.title }}",
      RELEASE_REFERENCE_PR_BODY: "${{ github.event.pull_request.body }}",
    });
    expect(workflow.on.pull_request.types).toContain("edited");
  });

  it("refuses a JSR-resolved dependency before building or publishing anything", () => {
    const guard = release.steps.findIndex((step) =>
      step.run?.includes("verify-release.ts --dependencies-only"),
    );
    const build = release.steps.findIndex(
      (step) => step.run?.trim() === "pnpm build",
    );
    const smoke = release.steps.findIndex((step) =>
      step.run?.includes("npm-smoke.ts --release"),
    );
    const dryRun = release.steps.findIndex((step) =>
      step.run?.includes("semantic-release --dry-run"),
    );
    expect(guard).toBeGreaterThan(-1);
    expect(guard).toBeLessThan(build);
    expect(smoke).toBeGreaterThan(build);
    expect(smoke).toBeLessThan(dryRun);
  });

  it("catches up with main after the smoke test and before computing the version", () => {
    const smoke = release.steps.findIndex((step) =>
      step.run?.includes("npm-smoke.ts --release"),
    );
    const catchUp = release.steps.findIndex((step) =>
      step.run?.includes("git merge --ff-only origin/main"),
    );
    const dryRun = release.steps.findIndex((step) =>
      step.run?.includes("semantic-release --dry-run"),
    );
    expect(catchUp).toBeGreaterThan(smoke);
    expect(catchUp).toBeLessThan(dryRun);
  });

  it("prints the computed version before the step that publishes it", () => {
    const dryRun = release.steps.findIndex((step) =>
      step.run?.includes("semantic-release --dry-run"),
    );
    const publish = release.steps.findIndex((step) =>
      (step.run?.trim() ?? "").endsWith("semantic-release"),
    );
    expect(dryRun).toBeGreaterThan(-1);
    expect(publish).toBeGreaterThan(dryRun);
  });

  it("builds the package before semantic-release verifies npm auth", () => {
    const build = release.steps.findIndex(
      (step) => step.run?.trim() === "pnpm build",
    );
    const dryRun = release.steps.findIndex((step) =>
      step.run?.includes("semantic-release --dry-run"),
    );
    expect(build).toBeGreaterThan(-1);
    expect(build).toBeLessThan(dryRun);
  });

  it("never leaves npm authentication to setup-node's placeholder token", () => {
    const configuresRegistry = release.steps.some(
      (step) =>
        step.uses?.startsWith("actions/setup-node@") &&
        step.with?.["registry-url"] !== undefined,
    );
    expect(configuresRegistry).toBe(false);
  });

  it("installs one exact npm new enough for trusted publishing and the release smoke", () => {
    const installs = npmInstalls(release.steps);
    expect(installs).toHaveLength(1);
    const version = exactNpmVersion(installs[0]!);
    expect(version, installs[0]).toBeDefined();
    expect(
      compareVersions(version!, TRUSTED_PUBLISHING_MIN_NPM),
      `npm ${version} predates trusted publishing`,
    ).toBeGreaterThanOrEqual(0);
    expect(pinnedConsumerNpmProblem(version!)).toBeUndefined();
  });

  it("pins the same npm in every job that installs one", () => {
    const versions = Object.values(workflow.jobs).flatMap((job) =>
      npmInstalls(job.steps).map((line) => exactNpmVersion(line) ?? line),
    );
    expect(versions.length).toBeGreaterThan(1);
    expect(new Set(versions).size, versions.join(", ")).toBe(1);
  });

  it("gives both semantic-release invocations the same credentials", () => {
    const runs = release.steps.filter((step) =>
      /semantic-release( --dry-run)?$/.test(step.run?.trim() ?? ""),
    );
    expect(runs).toHaveLength(2);
    const [dryRun, publish] = runs.map((step) =>
      Object.keys(step.env ?? {}).sort(),
    );
    expect(dryRun).toEqual(publish);
    expect(dryRun).toContain("GITHUB_TOKEN");
  });

  it("takes no shared dependency cache into the job that holds id-token", () => {
    for (const step of release.steps) {
      expect(step.with?.cache, step.name).toBeUndefined();
    }
  });

  it("installs from the lockfile only", () => {
    for (const job of Object.values(workflow.jobs)) {
      for (const step of job.steps) {
        if (step.run?.includes("pnpm install")) {
          expect(step.run).toContain("--frozen-lockfile");
        }
      }
    }
  });

  it("builds and Node-smokes the npm package in a gating job", () => {
    const steps = workflow.jobs.package!.steps;
    for (const task of ["pnpm build", "pnpm smoke", "pnpm jsr:dry-run"]) {
      expect(
        steps.some((step) => step.run?.trim() === task),
        task,
      ).toBe(true);
    }
  });

  it("runs the matrix on Node 22, 24 and 26 and on Windows and macOS", () => {
    const include = (
      workflow.jobs.test as unknown as {
        strategy: { matrix: { include: { os: string; node: number }[] } };
      }
    ).strategy.matrix.include;
    const ubuntu = include.filter((entry) => entry.os === "ubuntu-latest");
    expect(ubuntu.map((entry) => entry.node).sort((a, b) => a - b)).toEqual([
      22, 24, 26,
    ]);
    expect(include.map((entry) => entry.os)).toEqual(
      expect.arrayContaining(["windows-latest", "macos-latest"]),
    );
  });
});

describe("every workflow", () => {
  const dir = join(root, "..", ".github", "workflows");
  const files = readdirSync(dir).filter((name) => /\.ya?ml$/.test(name));

  it("runs no job but the release jobs and the API reference deployment in an environment", () => {
    const environments: string[] = [];
    for (const file of files) {
      const { jobs } = parse(readFileSync(join(dir, file), "utf8")) as Workflow;
      for (const [name, job] of Object.entries(jobs)) {
        const environment = environmentName(job);
        if (environment) environments.push(`${file}: ${name} → ${environment}`);
      }
    }
    expect(environments.sort()).toEqual([
      "api-reference.yml: deploy → github-pages",
      "ci-cd.yml: release → release",
      "csharp-release.yml: publish → nuget",
      "csharp-release.yml: version → release",
      "go.yml: release → release",
      "java-release.yml: publish → maven-central",
      "java-release.yml: version → release",
      "php-release.yml: release → php-release",
      "php-release.yml: version → release",
      "python-release.yml: publish → pypi",
      "python-release.yml: version → release",
      "ruby-release.yml: release → rubygems",
      "ruby-release.yml: version → release",
      "rust-release.yml: release → crates-io",
      "rust-release.yml: version → release",
    ]);
  });

  it("creates every release tag that publishes with the deploy key, like the release commit", () => {
    for (const [file, name] of [
      ["go.yml", "release"],
      ["java-release.yml", "version"],
      ["php-release.yml", "version"],
      ["python-release.yml", "version"],
    ] as const) {
      const text = readFileSync(join(dir, file), "utf8");
      const job = (parse(text) as Workflow).jobs[name]!;
      const checkout = job.steps.find((step) =>
        step.uses?.startsWith("actions/checkout@"),
      );
      expect(checkout?.with?.["ssh-key"], file).toBe(
        "${{ secrets.DEPLOY_KEY }}",
      );
      expect(
        job.steps.some((step) =>
          /git push .*origin .*refs\/tags\//.test(step.run ?? ""),
        ),
        file,
      ).toBe(true);
      expect(text, file).not.toContain("/git/refs");
    }
  });

  it("pushes each Composer mirror with that mirror's own deploy key", () => {
    const php = parse(read("../.github/workflows/php-release.yml")) as Workflow;
    const push = php.jobs.release!.steps.find((step) =>
      step.run?.includes("php/scripts/split.sh"),
    )!;
    expect(push.env).toEqual({
      KEY_core: "${{ secrets.PHP_MIRROR_KEY }}",
      KEY_laravel: "${{ secrets.PHP_LARAVEL_MIRROR_KEY }}",
      KEY_symfony: "${{ secrets.PHP_SYMFONY_MIRROR_KEY }}",
      TAG: "${{ needs.version.outputs.tag }}",
    });
    expect(push.run).toContain("ssh -i $ssh/$package ");
    expect(push.run).toContain("-o StrictHostKeyChecking=yes");
    expect(push.run).not.toContain("https://github.com");
  });

  it("publishes to PyPI and Maven Central only from a dispatched run, so a tag push starts no second one", () => {
    for (const file of ["java-release.yml", "python-release.yml"]) {
      const { on } = parse(readFileSync(join(dir, file), "utf8")) as Workflow;
      expect(Object.keys(on).sort(), file).toEqual([
        "workflow_dispatch",
        "workflow_run",
      ]);
    }
  });

  it("restricts RubyGems OIDC to owner-enabled successful main builds", () => {
    const ruby = parse(
      read("../.github/workflows/ruby-release.yml"),
    ) as Workflow;
    const job = ruby.jobs.release!;
    expect(job.permissions?.["id-token"]).toBe("write");
    expect(job.if).toBe(
      "vars.RUBY_RELEASE_ENABLED == 'true' && github.event.workflow_run.conclusion == 'success' && contains(fromJSON('[\"push\",\"workflow_dispatch\"]'), github.event.workflow_run.event) && github.event.workflow_run.head_repository.full_name == github.repository && needs.version.outputs.tag != ''",
    );
    expect(ruby.on).toEqual({
      workflow_run: {
        workflows: ["Ruby CI"],
        types: ["completed"],
        branches: ["main"],
      },
    });
  });

  it("pins each action to a full commit SHA", () => {
    const unpinned: string[] = [];
    const pending = files.map((file) => `.github/workflows/${file}`);
    const scanned = new Set(pending);
    for (const file of pending) {
      const text = readFileSync(join(dir, "../..", file), "utf8");
      if (file.endsWith("/action.yml"))
        expect(text, file).toMatch(/^ {2}using: composite$/m);
      for (const match of text.matchAll(/^\s*(?:-\s+)?uses:\s*(\S+)/gm)) {
        const action = match[1]!;
        if (action.startsWith("./")) {
          const shared = `${action.slice(2)}/action.yml`;
          if (!scanned.has(shared)) pending.push(shared);
          scanned.add(shared);
        } else if (!/@[0-9a-f]{40}$/.test(action))
          unpinned.push(`${file}: ${action}`);
      }
    }
    expect(unpinned).toEqual([]);
  });

  it("confines Deno to the read-only consumer matrix", () => {
    const { runtime, ...others } = workflow.jobs;
    expect(runtime?.permissions).toEqual({ contents: "read" });
    expect(runtime?.strategy).toMatchObject({
      matrix: { tool: ["deno", "bun", "wrangler"] },
    });
    for (const file of files) {
      const source =
        file === "ci-cd.yml"
          ? JSON.stringify(others)
          : readFileSync(join(dir, file), "utf8");
      expect(source, file).not.toMatch(/deno/i);
    }
  });

  it("tracks one Workers failure until recovery without running checkout code in the reporter", async () => {
    const nightly = parse(
      read("../.github/workflows/typescript-workers-nightly.yml"),
    ) as Workflow;
    const { browser, report } = nightly.jobs;
    expect(browser?.permissions).toEqual({ contents: "read" });
    expect(report?.permissions).toEqual({ issues: "write" });
    expect(report?.if).toContain("github.event_name == 'schedule'");
    expect(report?.steps).toHaveLength(1);
    expect(report?.steps[0]?.uses).toMatch(/^actions\/github-script@/);
    const script = report?.steps[0]?.with?.script;
    const issues = { create: vi.fn(), createComment: vi.fn(), update: vi.fn() };
    const open = [
      {
        title: "Workers browser sign-in failed",
        number: 1,
        user: { login: "someone" },
      },
    ];
    const run = async (result: string) => {
      await runInNewContext(`(async () => { ${String(script)} })()`, {
        process: { env: { RESULT: result } },
        github: { rest: { issues }, paginate: () => open },
        context: {
          repo: { owner: "owner", repo: "repo" },
          serverUrl: "https://github.com",
          runId: 123,
        },
      });
    };
    await run("failure");
    expect(issues.create).toHaveBeenCalledOnce();
    open.push({
      title: issues.create.mock.calls[0]![0].title,
      number: 2,
      user: { login: "github-actions[bot]" },
    });
    await run("failure");
    expect(issues.create).toHaveBeenCalledOnce();
    expect(issues.createComment).not.toHaveBeenCalled();
    expect(issues.update).not.toHaveBeenCalled();
    await run("success");
    expect(issues.update).toHaveBeenCalledWith(
      expect.objectContaining({ issue_number: 2, state: "closed" }),
    );
  });
});
