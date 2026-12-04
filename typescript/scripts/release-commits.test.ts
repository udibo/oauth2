import { execFileSync } from "node:child_process";
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterAll, describe, expect, it } from "vitest";

import {
  analyzeCommits,
  releaseCommits,
  touchesReleasePaths,
} from "./release-commits.ts";

const logger = { log: (): void => {} };

describe("touchesReleasePaths", () => {
  it("accepts the TypeScript package, the spec and the conformance suite", () => {
    expect(touchesReleasePaths(["typescript/src/errors.ts"])).toBe(true);
    expect(touchesReleasePaths(["spec/errors.yaml"])).toBe(true);
    expect(touchesReleasePaths(["conformance/oidf/run.sh"])).toBe(true);
  });

  it("rejects a commit that changes only another language or root files", () => {
    expect(touchesReleasePaths(["rust/Cargo.toml", "README.md"])).toBe(false);
    expect(touchesReleasePaths(["typescriptish/x.ts"])).toBe(false);
    expect(touchesReleasePaths([])).toBe(false);
  });
});

describe("releaseCommits", () => {
  it("keeps only the commits that change a release path", () => {
    const files: Record<string, string[]> = {
      a: ["rust/src/lib.rs"],
      b: ["rust/src/lib.rs", "spec/errors.yaml"],
      c: [".github/workflows/rust.yml"],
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

  const config = { preset: "conventionalcommits" };

  it("releases nothing for a feature that touches only rust/", async () => {
    const commits = [commit("rust/src/lib.rs", "feat: add a rust thing")];
    expect(await analyzeCommits(config, { cwd: dir, logger, commits })).toBe(
      null,
    );
  });

  it("cuts a minor for a feature under typescript/", async () => {
    const commits = [
      commit("rust/src/lib.rs", "feat: add another rust thing"),
      commit("typescript/src/x.ts", "feat: add a typescript thing"),
    ];
    expect(await analyzeCommits(config, { cwd: dir, logger, commits })).toBe(
      "minor",
    );
  });
});
