import { execFileSync } from "node:child_process";

import { analyzeCommits as analyze } from "@semantic-release/commit-analyzer";
import { generateNotes as notes } from "@semantic-release/release-notes-generator";

/**
 * Repository paths whose files ship in the npm or JSR package. Keep in step
 * with `files` in `package.json`, `publish` in `jsr.json` and
 * `tsconfig.build.json`; `release-commits.test.ts` fails when they drift.
 */
export const SHIPPED_PATHS = [
  "typescript/src/",
  "typescript/codemods/",
  "typescript/docs/",
  "typescript/skills/udibo-oauth2/SKILL.md",
  "typescript/README.md",
  "typescript/LICENSE",
  "typescript/SECURITY.md",
  "typescript/CONTRIBUTING.md",
  "typescript/llms.txt",
  "typescript/llms-full.txt",
  "typescript/package.json",
  "typescript/jsr.json",
  "typescript/tsconfig.json",
  "typescript/tsconfig.build.json",
] as const;

const UNSHIPPED = [
  /^typescript\/codemods\/.*\.test\.ts$/,
  /^typescript\/codemods\/build-table\.mjs$/,
  /^typescript\/src\/.*\.test\.tsx?$/,
  /^typescript\/src\/.*\.e2e\.ts$/,
  /^typescript\/src\/(?:.*\/)?_test_/,
  /^typescript\/docs\/migration-tests\.md$/,
];

interface Commit {
  hash: string;
  message: string;
}

interface Context {
  cwd: string;
  commits: Commit[];
  logger: { log(message: string, ...args: unknown[]): void };
}

/** Whether `file` (a repository-root path) ships in the published npm or JSR package. */
export function isShipped(file: string): boolean {
  return (
    SHIPPED_PATHS.some((path) =>
      path.endsWith("/") ? file.startsWith(path) : file === path,
    ) && !UNSHIPPED.some((pattern) => pattern.test(file))
  );
}

/** Whether a commit that changed `files` (repository-root paths) changed the published package, so it can release it. */
export function touchesReleasePaths(files: readonly string[]): boolean {
  return files.some(isShipped);
}

function changedFiles(hash: string, cwd: string): string[] {
  return execFileSync(
    "git",
    ["diff-tree", "--root", "--no-commit-id", "--name-only", "-r", hash],
    { cwd, encoding: "utf8" },
  )
    .split("\n")
    .filter(Boolean);
}

/** The commits in `context` that changed a published file, so tests, tooling, CI and other languages never cut a TypeScript release. */
export function releaseCommits(
  context: Context,
  filesOf: (hash: string, cwd: string) => string[] = changedFiles,
): Commit[] {
  return context.commits.filter((commit) => {
    const included = touchesReleasePaths(filesOf(commit.hash, context.cwd));
    if (!included) {
      context.logger.log(
        "Skipping commit %s: it changes no file the package publishes",
        commit.hash.slice(0, 7),
      );
    }
    return included;
  });
}

/** semantic-release `analyzeCommits` step: `@semantic-release/commit-analyzer` over the commits that changed a published file. */
export async function analyzeCommits(
  pluginConfig: Record<string, unknown>,
  context: Context,
): Promise<string | null> {
  return await analyze(pluginConfig, {
    ...context,
    commits: releaseCommits(context),
  });
}

/** semantic-release `generateNotes` step: `@semantic-release/release-notes-generator` over the commits that changed a published file. */
export async function generateNotes(
  pluginConfig: Record<string, unknown>,
  context: Context,
): Promise<string> {
  return await notes(pluginConfig, {
    ...context,
    commits: releaseCommits(context),
  });
}
