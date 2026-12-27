import { execFileSync } from "node:child_process";
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import {
  analyzeCommits,
  isShipped,
  releaseCommits,
  touchesReleasePaths,
} from "./release-commits.ts";

const logger = { log: (): void => {} };

const packageDir = new URL("../", import.meta.url);

function readJson<T>(file: string): T {
  return JSON.parse(readFileSync(new URL(file, packageDir), "utf8")) as T;
}

function sampleFile(pattern: string): string {
  const path = pattern.replace("**/", "nested/").replace("*", "sample");
  return `typescript/${path.endsWith("/") ? `${path}guide.md` : path}`;
}

describe("touchesReleasePaths", () => {
  it("accepts the package source, guides, manifest and published docs", () => {
    expect(touchesReleasePaths(["typescript/src/errors.ts"])).toBe(true);
    expect(touchesReleasePaths(["typescript/src/react/form.tsx"])).toBe(true);
    expect(touchesReleasePaths(["typescript/docs/getting-started.md"])).toBe(
      true,
    );
    expect(touchesReleasePaths(["typescript/package.json"])).toBe(true);
    expect(
      touchesReleasePaths(["typescript/skills/udibo-oauth2/SKILL.md"]),
    ).toBe(true);
    expect(touchesReleasePaths(["typescript/tsconfig.build.json"])).toBe(true);
  });

  it("rejects tests, harnesses, tooling, the spec and other languages", () => {
    expect(touchesReleasePaths(["typescript/src/errors.test.ts"])).toBe(false);
    expect(touchesReleasePaths(["typescript/src/react/form.test.tsx"])).toBe(
      false,
    );
    expect(touchesReleasePaths(["typescript/src/server/flow.e2e.ts"])).toBe(
      false,
    );
    expect(touchesReleasePaths(["typescript/src/_test_store.ts"])).toBe(false);
    expect(touchesReleasePaths(["typescript/docs/migration-tests.md"])).toBe(
      false,
    );
    expect(
      touchesReleasePaths([
        "typescript/conformance/harness.ts",
        "typescript/scripts/verify-release.ts",
        "typescript/examples/hono/main.ts",
        "typescript/templates/bff/app.ts",
        "typescript/CHANGELOG.md",
        "typescript/pnpm-lock.yaml",
        "typescript/vitest.config.ts",
        "spec/errors.yaml",
        "conformance/oidf/run.sh",
        "rust/Cargo.toml",
        ".github/workflows/ci-cd.yml",
        "README.md",
      ]),
    ).toBe(false);
    expect(touchesReleasePaths(["typescriptish/src/x.ts"])).toBe(false);
    expect(touchesReleasePaths(["typescript/src-old/x.ts"])).toBe(false);
    expect(touchesReleasePaths([])).toBe(false);
  });

  it("leaves the bundled guides for the next release unless another published file changed", () => {
    expect(isShipped("typescript/llms-full.txt")).toBe(true);
    expect(
      touchesReleasePaths(["typescript/llms-full.txt", "docs/hardening.md"]),
    ).toBe(false);
    expect(
      touchesReleasePaths([
        "typescript/llms-full.txt",
        "typescript/docs/getting-started.md",
      ]),
    ).toBe(true);
  });

  it("covers every file the JSR publish includes and skips what it excludes", () => {
    const { publish } = readJson<{
      publish: { include: string[]; exclude: string[] };
    }>("jsr.json");
    for (const pattern of publish.include) {
      expect(isShipped(sampleFile(pattern)), pattern).toBe(true);
    }
    for (const pattern of publish.exclude) {
      expect(isShipped(sampleFile(pattern)), pattern).toBe(false);
    }
  });

  it("covers every file the npm package includes and skips what the build excludes", () => {
    const { files } = readJson<{ files: string[] }>("package.json");
    for (const entry of files.filter(
      (file) => file !== "dist" && !file.startsWith("!"),
    )) {
      expect(isShipped(sampleFile(entry)), entry).toBe(true);
    }
    const build = readJson<{ include: string[]; exclude: string[] }>(
      "tsconfig.build.json",
    );
    for (const dir of build.include) {
      expect(isShipped(sampleFile(`${dir}/**/*.ts`)), dir).toBe(true);
    }
    for (const pattern of build.exclude) {
      expect(isShipped(sampleFile(pattern)), pattern).toBe(false);
    }
  });
});

describe("releaseCommits", () => {
  it("keeps only the commits that change a published file", () => {
    const files: Record<string, string[]> = {
      a: ["rust/src/lib.rs"],
      b: ["rust/src/lib.rs", "typescript/src/errors.ts"],
      c: ["typescript/conformance/harness.ts", "conformance/runner/run.ts"],
    };
    const kept = releaseCommits(
      {
        cwd: ".",
        logger,
        commits: ["a", "b", "c"].map((hash) => ({ hash, message: "feat: x" })),
      },
      (hash) => files[hash]!,
    );
    expect(kept.map((commit) => commit.hash)).toEqual(["b"]);
  });
});

describe("analyzeCommits against a real repository", () => {
  const dir = mkdtempSync(join(tmpdir(), "release-commits-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const git = (...args: string[]): string =>
    execFileSync("git", args, { cwd: dir, encoding: "utf8" }).trim();
  git("init", "-q");
  git("config", "user.email", "test@example.com");
  git("config", "user.name", "Test");
  git("config", "commit.gpgsign", "false");

  function commit(
    path: string,
    message: string,
  ): { hash: string; message: string } {
    mkdirSync(join(dir, path, ".."), { recursive: true });
    writeFileSync(join(dir, path), message);
    git("add", "-A");
    git("commit", "-q", "-m", message);
    return { hash: git("rev-parse", "HEAD"), message };
  }

  const config = readJson<{
    plugins: [[string, Record<string, unknown>], ...unknown[]];
  }>(".releaserc.json").plugins[0][1];

  it.each([
    ["fix!: graduate the package", "major"],
    [
      "feat(client): change a default\n\nBREAKING CHANGE: migrate callers",
      "major",
    ],
    ["fix: keep the default", "patch"],
    ["chore(deps): update runtime", "patch"],
    ["test: check the default", null],
  ])("classifies %s with the published-file rules", async (message, level) => {
    const commits = [commit("typescript/src/change.ts", message)];
    expect(await analyzeCommits(config, { cwd: dir, logger, commits })).toBe(
      level,
    );
  });

  it("releases nothing for a feature that touches only rust/", async () => {
    const commits = [commit("rust/src/lib.rs", "feat: add a rust thing")];
    expect(await analyzeCommits(config, { cwd: dir, logger, commits })).toBe(
      null,
    );
  });

  it("releases nothing for a feature that touches only the conformance harness", async () => {
    const commits = [
      commit("typescript/conformance/harness.ts", "feat(conformance): x"),
      commit("conformance/runner/run.ts", "feat(conformance): y"),
    ];
    expect(await analyzeCommits(config, { cwd: dir, logger, commits })).toBe(
      null,
    );
  });

  it("cuts a minor for a feature in the package source", async () => {
    const commits = [
      commit("rust/src/lib.rs", "feat: add another rust thing"),
      commit("typescript/src/x.ts", "feat: add a typescript thing"),
    ];
    expect(await analyzeCommits(config, { cwd: dir, logger, commits })).toBe(
      "minor",
    );
  });
});
