/**
 * Which repository paths ship in the published `@udibo/oauth2` package. No
 * dependencies, so pull-request CI can run the release guards before install.
 *
 * @module
 */
import { execFileSync } from "node:child_process";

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

/** Whether `file` (a repository-root path) ships in the published npm or JSR package. */
export function isShipped(file: string): boolean {
  return (
    SHIPPED_PATHS.some((path) =>
      path.endsWith("/") ? file.startsWith(path) : file === path,
    ) && !UNSHIPPED.some((pattern) => pattern.test(file))
  );
}

/** Generated from the guides, the shared `docs/` included, so on its own it changes with another language's feature. */
const BUNDLED_GUIDES = "typescript/llms-full.txt";

/** Whether a commit that changed `files` (repository-root paths) changed the published package, so it can release it. The bundled guides alone do not: they ship with the next release. */
export function touchesReleasePaths(files: readonly string[]): boolean {
  return files.some((file) => file !== BUNDLED_GUIDES && isShipped(file));
}

/** The repository-root paths that commit `hash` changed. */
export function changedFiles(hash: string, cwd: string): string[] {
  return execFileSync(
    "git",
    ["diff-tree", "--root", "--no-commit-id", "--name-only", "-r", hash],
    { cwd, encoding: "utf8" },
  )
    .split("\n")
    .filter(Boolean);
}
