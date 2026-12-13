import { analyzeCommits as analyze } from "@semantic-release/commit-analyzer";
import { generateNotes as notes } from "@semantic-release/release-notes-generator";

export {
  isShipped,
  SHIPPED_PATHS,
  touchesReleasePaths,
} from "./_shipped-paths.ts";
import { changedFiles, touchesReleasePaths } from "./_shipped-paths.ts";

interface Commit {
  hash: string;
  message: string;
}

interface Context {
  cwd: string;
  commits: Commit[];
  logger: { log(message: string, ...args: unknown[]): void };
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
