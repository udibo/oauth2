/**
 * Pre-publication guards. `pnpm exec semantic-release` runs them from the
 * `verifyReleaseCmd` in `.releaserc.json`, before notes are generated, files
 * are prepared, or anything is pushed or published; pull-request CI runs the
 * references guard alone.
 *
 * - Unreleased commits that change a published file must not reference the
 *   private application repository, by URL, by `owner/repo` name, or by the
 *   `repo#N` shorthand that release notes would link to it. Only those commits
 *   reach the release notes (`release-commits.ts`); pull-request CI checks
 *   every commit on the branch.
 * - A runtime dependency must not resolve through JSR, and `.npmrc` must not
 *   route the `@jsr` scope, because the npm package would then fail to install
 *   for anyone without that registry configured (see PUBLISHING.md).
 *
 * @module
 */
import { execFileSync } from "node:child_process";
import { existsSync, readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { isMain } from "./_main.ts";
import { changedFiles, touchesReleasePaths } from "./_shipped-paths.ts";

const DEFAULT_ROOT = resolve(fileURLToPath(new URL("../", import.meta.url)));
const PRIVATE_REFERENCE =
  /(?<![a-z0-9_./-])\/?udibo(?:#[\w-]|\/udibo(?:\.git)?(?![a-z0-9_-]|\.[a-z0-9_-]))|(?<![a-z0-9_.-])(?:https?:\/\/)?(?:www\.)?github\.com\/udibo\/udibo(?:\.git)?(?![a-z0-9_-]|\.[a-z0-9_-])/i;
const DEPENDENCY_FIELDS = [
  "dependencies",
  "optionalDependencies",
  "peerDependencies",
] as const;

/**
 * Refuses a commit range, and optional proposed squash text, that references a
 * private repository. Checks every commit when `previousGitHead` is omitted;
 * with `shippedOnly`, only the commits that change a published file, which are
 * the ones release notes include.
 */
export function verifyReleaseReferences(
  root: string = DEFAULT_ROOT,
  previousGitHead?: string,
  proposedMessage = "",
  { shippedOnly = false }: { shippedOnly?: boolean } = {},
): void {
  if (
    previousGitHead &&
    !/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(previousGitHead)
  ) {
    throw new Error("Last release Git head must be a full commit hash");
  }
  const range = previousGitHead ? `${previousGitHead}..HEAD` : "HEAD";
  let commits: string;
  try {
    commits = shippedOnly
      ? git(root, "log", "--format=%H", range, "--")
          .split("\n")
          .filter(
            (hash) => hash && touchesReleasePaths(changedFiles(hash, root)),
          )
          .map((hash) => git(root, "log", "-1", "--format=%B", hash, "--"))
          .join("\n")
      : git(root, "log", "--format=%B", range, "--");
  } catch {
    throw new Error("Cannot inspect unreleased commits");
  }
  if (PRIVATE_REFERENCE.test(`${commits}\n${proposedMessage}`)) {
    throw new Error(
      "Release input references a private repository. Remove those references before merging or publishing.",
    );
  }
}

function git(root: string, ...args: string[]): string {
  return execFileSync("git", args, {
    cwd: root,
    encoding: "utf8",
    stdio: ["ignore", "pipe", "pipe"],
  });
}

/**
 * Refuses a release while a runtime dependency resolves through JSR or
 * `.npmrc` routes the `@jsr` scope to the JSR npm registry.
 */
export function verifyReleaseDependencies(root: string = DEFAULT_ROOT): void {
  const manifest = JSON.parse(
    readFileSync(resolve(root, "package.json"), "utf8"),
  ) as Record<string, Record<string, string> | undefined>;
  const viaJsr: string[] = [];
  for (const field of DEPENDENCY_FIELDS) {
    for (const [name, spec] of Object.entries(manifest[field] ?? {})) {
      if (/^jsr:|@jsr\//.test(spec) || name.startsWith("@jsr/")) {
        viaJsr.push(`${name}@${spec}`);
      }
    }
  }
  const npmrc = resolve(root, ".npmrc");
  const routesJsr =
    existsSync(npmrc) &&
    /^\s*@jsr:registry\s*=/m.test(readFileSync(npmrc, "utf8"));
  if (viaJsr.length > 0 || routesJsr) {
    const reasons = [
      ...(viaJsr.length > 0
        ? [`dependencies resolve through JSR: ${viaJsr.join(", ")}`]
        : []),
      ...(routesJsr ? [".npmrc routes the @jsr scope to npm.jsr.io"] : []),
    ];
    throw new Error(
      `Refusing to release: ${reasons.join("; ")}. Switch them to npm versions first (PUBLISHING.md, "Before the first npm release").`,
    );
  }
}

/** Runs every guard `semantic-release` needs before it publishes. */
export function verifyRelease(
  root: string = DEFAULT_ROOT,
  previousGitHead?: string,
): void {
  verifyReleaseReferences(root, previousGitHead, "", { shippedOnly: true });
  verifyReleaseDependencies(root);
}

function main(args: string[]): void {
  if (args[0] === "--dependencies-only") {
    verifyReleaseDependencies();
    return;
  }
  if (args[0] === "--references-only") {
    const base = process.env.RELEASE_REFERENCE_BASE;
    if (!base) throw new Error("Pull request base Git head is required");
    verifyReleaseReferences(
      undefined,
      base,
      [
        process.env.RELEASE_REFERENCE_PR_TITLE ?? "",
        process.env.RELEASE_REFERENCE_PR_BODY ?? "",
      ].join("\n"),
    );
    return;
  }
  verifyRelease(undefined, args[0] || undefined);
}

if (isMain(import.meta.url)) {
  try {
    main(process.argv.slice(2));
  } catch (error) {
    console.error(error instanceof Error ? error.message : error);
    process.exit(1);
  }
}
