import { execFileSync } from "node:child_process";

import { analyzeCommits as analyze } from "@semantic-release/commit-analyzer";
import { generateNotes as notes } from "@semantic-release/release-notes-generator";

/** Repository paths whose changes can release the TypeScript package. */
export const RELEASE_PATHS = ["typescript/", "spec/", "conformance/"] as const;

interface Commit {
  hash: string;
  message: string;
}

interface Context {
  cwd: string;
  commits: Commit[];
  logger: { log(message: string, ...args: unknown[]): void };
}

/** Whether a commit that changed `files` (repository-root paths) can release the TypeScript package. */
export function touchesReleasePaths(files: readonly string[]): boolean {
  return files.some((file) =>
    RELEASE_PATHS.some((prefix) => file.startsWith(prefix)),
  );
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

/** The commits in `context` that changed a release path, so another language's commits never cut a TypeScript release. */
export function releaseCommits(
  context: Context,
  filesOf: (hash: string, cwd: string) => string[] = changedFiles,
): Commit[] {
  return context.commits.filter((commit) => {
    const included = touchesReleasePaths(filesOf(commit.hash, context.cwd));
    if (!included) {
      context.logger.log(
        "Skipping commit %s: it changes nothing under %s",
        commit.hash.slice(0, 7),
        RELEASE_PATHS.join(", "),
      );
    }
    return included;
  });
}

/** semantic-release `analyzeCommits` step: `@semantic-release/commit-analyzer` over the release-path commits only. */
export async function analyzeCommits(
  pluginConfig: Record<string, unknown>,
  context: Context,
): Promise<string | null> {
  return await analyze(pluginConfig, {
    ...context,
    commits: releaseCommits(context),
  });
}

/** semantic-release `generateNotes` step: `@semantic-release/release-notes-generator` over the release-path commits only. */
export async function generateNotes(
  pluginConfig: Record<string, unknown>,
  context: Context,
): Promise<string> {
  return await notes(pluginConfig, {
    ...context,
    commits: releaseCommits(context),
  });
}
