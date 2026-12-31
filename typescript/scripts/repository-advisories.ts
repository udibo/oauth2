/**
 * Fails on a high or critical advisory that a locked package's maintainer has
 * published on the package's own repository.
 *
 * `pnpm audit` reports an advisory only once GitHub has reviewed it into its
 * global database, which can be weeks after the maintainer published it, or
 * never. The daily `Dependency audit` run reads the source as well.
 *
 * Usage: `GITHUB_TOKEN=... node scripts/repository-advisories.ts [directory]`,
 * where the directory holds `pnpm-lock.yaml` and `pnpm-workspace.yaml`. An id in
 * that workspace's `auditConfig.ignoreGhsas` does not fail it. Install the
 * project first: its packages say where their repositories are when npm answers
 * 429, as it does to a runner that asks too often.
 *
 * @module
 */
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

import { coerce, lte, minVersion, satisfies } from "semver";
import { parse, parseAllDocuments } from "yaml";

import { isMain } from "./_main.ts";

const DEADLINE_MS = 600_000;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

const TOLERATED_SEVERITIES: ReadonlySet<string> = new Set(["low", "moderate"]);

/** Whether a repository advisory fails the gate; one with no severity does. */
export function isBlocking({ severity }: { severity: string }): boolean {
  return !TOLERATED_SEVERITIES.has(severity);
}

/** An advisory that covers a locked version, and the page that describes it. */
export interface RepositoryAdvisory {
  id: string;
  severity: string;
  packageName: string;
  title: string;
  vulnerableVersions: string;
  patchedVersions: string;
  url: string;
}

/** What {@linkcode readRepositoryAdvisories} found and what it could not read. */
export interface RepositoryAdvisories {
  /** The advisories that cover a locked version, at any severity. */
  advisories: RepositoryAdvisory[];
  /** How many published advisories each repository has, covering us or not. */
  read: { repository: string; published: number }[];
  /** npm names the advisories cover that we do not lock, where a misspelt name would show. */
  unlocked: string[];
  /** Packages and repositories with nothing to read, and why. */
  skipped: string[];
  /** Reads that failed; any entry means the result is incomplete and the gate must fail. */
  failures: string[];
  /** GitHub requests left in the token's hour, when GitHub said. */
  remaining: number | undefined;
}

/** Where and how the registry and GitHub are reached; `fetch` and `retryDelays` are injectable for tests. */
export interface RepositoryAdvisoryOptions {
  /** The text of `pnpm-lock.yaml`. */
  lockfile: string;
  token: string;
  signal: AbortSignal;
  /** The `repository` field of a package's installed copy, for when npm does not answer. */
  installedRepository?: (name: string) => Promise<unknown>;
  fetch?: (url: string, init: RequestInit) => Promise<Response>;
  retryDelays?: readonly number[];
}

const REGISTRY_URL = "https://registry.npmjs.org";
const GITHUB_URL = "https://api.github.com";
// npm starts answering 429 to a client that asks faster than this.
const REGISTRY_CONCURRENCY = 4;
const GITHUB_CONCURRENCY = 8;
const RETRY_DELAYS_MS: readonly number[] = [2_000, 5_000, 10_000];
const PACKAGE_NAME = /^(?:@[^/\s,@]+\/)?[^/\s,@]+$/;
const GONE: ReadonlySet<number> = new Set([404, 410, 451]);

/** A refusal that asking again would not change. */
class FinalError extends Error {}

/** GitHub declining the token for one address, rather than limiting its rate. */
class RefusedError extends FinalError {}

/** npm answered 429. */
class NpmLimitError extends Error {}

/** `undefined` when the address is gone. */
type Answer = { response: Response; body: unknown } | undefined;

/** Every registry package in a `pnpm-lock.yaml`, with each version it resolves. */
export function lockedPackages(lockfile: string): Map<string, Set<string>> {
  const locked = new Map<string, Set<string>>();
  for (const document of parseAllDocuments(lockfile)) {
    const json: unknown = document.toJSON();
    if (!isRecord(json) || !isRecord(json.packages)) continue;
    for (const key of Object.keys(json.packages)) {
      const at = key.indexOf("@", 1);
      const name = key.slice(0, at);
      const versions = locked.get(name) ?? new Set();
      locked.set(name, versions.add(key.slice(at + 1)));
    }
  }
  if (locked.size === 0) throw new Error("pnpm-lock.yaml names no package");
  return locked;
}

/** The lowercased `owner/repo` an npm `repository` field names, unless it is not on GitHub. */
export function githubRepository(repository: unknown): string | undefined {
  const url = isRecord(repository) ? repository.url : repository;
  if (typeof url !== "string") return undefined;
  const match =
    /^(?:github:)?([\w.-]+)\/([\w.-]+)$/.exec(url) ??
    /(?:^|[/@.])github\.com(?::\d+)?[/:]([\w.-]+)\/([\w.-]+)/i.exec(url);
  return match
    ? `${match[1]}/${match[2].replace(/\.git$/, "")}`.toLowerCase()
    : undefined;
}

/**
 * Whether a maintainer's free-text version range covers `version`, or
 * `undefined` when the range cannot be read with confidence. GitHub joins
 * comparators with a comma, meaning "and", so anything but one lower and one
 * upper bound was probably meant as a list. A list is read as one only when each
 * entry has its own upper bound. Maintainers also write
 * `6.0.0 < 6.21.2; 7.0.0 < 7.5.0` and `3.0.0-3.1.4`, which have one reading.
 */
export function covers(range: string, version: string): boolean | undefined {
  const parts = range
    .split(/\|\||;/)
    .flatMap(listEntries)
    .map((part) =>
      part
        .trim()
        .replace(/^(\d+\.\d+\.\d+)\s+</, ">=$1 <")
        .replace(/^(\d+\.\d+\.\d+)-(\d+\.\d+\.\d+)$/, "$1 - $2"),
    );
  const listsReleases =
    range.includes(";") && !parts.every((part) => part.includes("<"));
  if (listsReleases || !parts.every(isReadable)) return undefined;
  return parts.some((part) =>
    satisfies(version, part.replaceAll(",", " "), { includePrerelease: true }),
  );
}

function listEntries(part: string): string[] {
  const entries = part.split(",");
  const eachHasAnEnd = entries.every((entry) => /<|\d\s*-\s*\d/.test(entry));
  return eachHasAnEnd ? entries : [part];
}

function isReadable(part: string): boolean {
  const comparators = part
    .replaceAll(/([<>=])\s+/g, "$1")
    .split(/[\s,]+/)
    .filter(Boolean);
  const [first, middle] = comparators;
  const spansVersions =
    comparators.length === 3 && middle === "-" && !/[<>=,]/.test(part);
  const unclearSuffix = spansVersions ? /-.*\D$/ : /^=?v?\d[^-]*-./;
  const looksLikeTwoVersions = comparators.some(
    (comparator) => /-v?\d/.test(comparator) || unclearSuffix.test(comparator),
  );
  if (first === undefined || first === "*" || looksLikeTwoVersions)
    return false;
  if (comparators.length > 1 && !spansVersions) {
    const lower = comparators.filter((comparator) =>
      comparator.startsWith(">"),
    );
    const upper = comparators.filter((comparator) =>
      comparator.startsWith("<"),
    );
    if (comparators.length !== 2 || lower.length !== 1 || upper.length !== 1)
      return false;
  }
  try {
    return minVersion(part.replaceAll(",", " ")) !== null;
  } catch {
    return false;
  }
}

/**
 * Whether `version` has the fix an advisory with an unreadable `range` names:
 * `patched` is one release, `version` is a compatible one at or after it, and
 * the range mentions nothing later that a second fix might be needed for.
 */
function hasFix(range: string, patched: string, version: string): boolean {
  const release = /^(?:>=\s*)?v?(\d+\.\d+\.\d+)$/.exec(patched)?.[1];
  if (release === undefined || !satisfies(version, `^${release}`)) return false;
  return (range.match(/\d+(?:\.\d+)*/g) ?? []).every((mentioned) => {
    const affected = coerce(mentioned);
    return affected !== null && lte(affected, release);
  });
}

interface Vulnerability {
  names: string[];
  range: string;
  patched: string;
}

function text(value: unknown): string {
  return typeof value === "string" ? value.trim() : "";
}

function severityOf(advisory: Record<string, unknown>): string {
  const severity = text(advisory.severity) || "unknown";
  return severity === "medium" ? "moderate" : severity;
}

/**
 * The locked packages an advisory covers. An entry that names no package, or
 * one npm would not know, speaks for all of `repositoryPackages`. An npm name
 * we do not lock is added to `unlocked`.
 */
function covering(
  advisory: Record<string, unknown>,
  repositoryPackages: readonly string[],
  locked: ReadonlyMap<string, ReadonlySet<string>>,
  unlocked: Set<string>,
): Vulnerability[] {
  const entries = Array.isArray(advisory.vulnerabilities)
    ? advisory.vulnerabilities
    : [];
  return (entries.length > 0 ? entries : [{}])
    .filter(isRecord)
    .flatMap((entry) => {
      const target = isRecord(entry.package) ? entry.package : {};
      const ecosystem = text(target.ecosystem);
      if (!["", "npm", "other"].includes(ecosystem)) return [];
      const given = text(target.name);
      const name = [...locked.keys()].find(
        (key) => key.toLowerCase() === given.toLowerCase(),
      );
      if (
        given !== "" &&
        ecosystem === "npm" &&
        name === undefined &&
        PACKAGE_NAME.test(given)
      ) {
        unlocked.add(given);
        return [];
      }
      const range = text(entry.vulnerable_version_range);
      const patched =
        text(entry.patched_versions) || text(entry.first_patched_version);
      const names = (name === undefined ? repositoryPackages : [name]).filter(
        (candidate) =>
          [...(locked.get(candidate) ?? [])].some(
            (version) =>
              covers(range, version) ?? !hasFix(range, patched, version),
          ),
      );
      return names.length > 0 ? { names, range, patched } : [];
    });
}

async function forEachConcurrently<T>(
  items: Iterable<T>,
  concurrency: number,
  visit: (item: T) => Promise<void>,
): Promise<void> {
  const queue = [...items];
  await Promise.all(
    Array.from({ length: concurrency }, async () => {
      for (let item = queue.shift(); item !== undefined; item = queue.shift())
        await visit(item);
    }),
  );
}

function nextPage(response: Response): string | undefined {
  const link = response.headers.get("link") ?? "";
  return /<([^>]+)>;\s*rel="next"/.exec(link)?.[1];
}

/**
 * Finds each locked package's repository, then reads that repository's
 * published advisories from GitHub, and keeps those that cover a locked
 * version. A range that cannot be read covers every version
 * without a known fix. When GitHub has reviewed an advisory that would block,
 * its reviewed ranges and severity replace the maintainer's.
 *
 * Never throws for a failed read: it is returned in `failures`.
 */
export async function readRepositoryAdvisories(
  options: RepositoryAdvisoryOptions,
): Promise<RepositoryAdvisories> {
  const { token, signal, retryDelays = RETRY_DELAYS_MS } = options;
  const send = options.fetch ?? fetch;
  const locked = lockedPackages(options.lockfile);
  const result: RepositoryAdvisories = {
    advisories: [],
    read: [],
    unlocked: [],
    skipped: [],
    failures: [],
    remaining: undefined,
  };
  const unlocked = new Set<string>();
  let rateLimited = false;

  async function attemptGet(
    url: string,
    headers: Record<string, string>,
  ): Promise<Answer> {
    const response = await send(url, { headers, signal });
    const left = response.headers.get("x-ratelimit-remaining");
    if (left !== null && "authorization" in headers)
      result.remaining = Math.min(result.remaining ?? Infinity, Number(left));
    if (response.ok) return { response, body: await response.json() };
    const answer = await response.text();
    if (GONE.has(response.status)) return undefined;
    const problem = `${url} answered ${response.status}`;
    if (url.startsWith(GITHUB_URL) && [403, 429].includes(response.status)) {
      const limited =
        response.status === 429 ||
        left === "0" ||
        response.headers.has("retry-after") ||
        /rate limit/i.test(answer);
      rateLimited ||= limited && "authorization" in headers;
      if (limited) throw new FinalError(`${problem}: rate limited`);
      throw new RefusedError(
        `${problem}: refused, saying ${answer.slice(0, 200)}`,
      );
    }
    if (response.status === 429) throw new NpmLimitError(problem);
    throw new Error(problem);
  }

  async function get(
    url: string,
    headers: Record<string, string> = {},
    { waitOutLimit = true }: { waitOutLimit?: boolean } = {},
  ): Promise<Answer> {
    for (const wait of retryDelays) {
      try {
        return await attemptGet(url, headers);
      } catch (error) {
        const giveUp =
          error instanceof FinalError ||
          (error instanceof NpmLimitError && !waitOutLimit);
        if (giveUp || signal.aborted) throw error;
        await delay(wait, undefined, { signal });
      }
    }
    return await attemptGet(url, headers);
  }

  const publicHeaders = {
    accept: "application/vnd.github+json",
    "x-github-api-version": "2022-11-28",
  };
  const github = (url: string): Promise<Answer> =>
    get(url, { ...publicHeaders, authorization: `Bearer ${token}` });

  /** An organization can refuse our token for a repository anyone may read. */
  async function repositoryPage(url: string): Promise<Answer> {
    try {
      return await github(url);
    } catch (error) {
      if (!(error instanceof RefusedError)) throw error;
      const answer = await get(url, publicHeaders);
      if (answer === undefined) throw error;
      return answer;
    }
  }

  /** GitHub's review of an advisory. It refuses some it has not reviewed, so a refusal is no review. */
  async function review(id: string): Promise<unknown> {
    try {
      return (await github(`${GITHUB_URL}/advisories/${id}`))?.body;
    } catch (error) {
      if (error instanceof RefusedError) return undefined;
      throw error;
    }
  }

  async function recordFailure(
    what: string,
    read: () => Promise<void>,
  ): Promise<void> {
    if (rateLimited || signal.aborted) return;
    try {
      await read();
    } catch (error) {
      result.failures.push(
        `${what}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }

  const installed = new Map<string, string>();
  for (const name of locked.keys()) {
    const repository = githubRepository(
      await options.installedRepository?.(name),
    );
    if (repository !== undefined) installed.set(name, repository);
  }

  const packagesByRepository = new Map<string, string[]>();
  let npmLimit: NpmLimitError | undefined;
  let npmProblem: unknown;
  let fromInstalled = 0;

  /** npm knows where a package moved to. Its installed copy answers only while npm does not. */
  async function repositoryOf(name: string): Promise<string | undefined> {
    const url = `${REGISTRY_URL}/${name.replace("/", "%2f")}/latest`;
    const known = installed.get(name);
    let answer: Answer;
    try {
      if (npmLimit !== undefined && known !== undefined) throw npmLimit;
      answer = await get(url, {}, { waitOutLimit: known === undefined });
    } catch (error) {
      if (known === undefined || signal.aborted) throw error;
      if (error instanceof NpmLimitError) npmLimit = error;
      npmProblem ??= error;
      fromInstalled += 1;
      return known;
    }
    const manifest = answer?.body;
    const repository = isRecord(manifest)
      ? githubRepository(manifest.repository)
      : undefined;
    if (repository === undefined && known === undefined)
      result.skipped.push(
        `${name}: ${answer ? "npm names no GitHub repository" : "not on the npm registry"}`,
      );
    return repository ?? known;
  }

  const uninstalledFirst = [...locked.keys()].toSorted(
    (a, b) => Number(installed.has(a)) - Number(installed.has(b)),
  );
  await forEachConcurrently(uninstalledFirst, REGISTRY_CONCURRENCY, (name) =>
    recordFailure(name, async () => {
      const repository = await repositoryOf(name);
      if (repository === undefined) return;
      packagesByRepository.set(repository, [
        ...(packagesByRepository.get(repository) ?? []),
        name,
      ]);
    }),
  );
  if (fromInstalled > 0)
    result.skipped.push(
      `npm left ${fromInstalled} packages unanswered (${String(npmProblem)}): their installed copies named the repository instead, which misses one that moved`,
    );

  async function published(
    repository: string,
  ): Promise<Record<string, unknown>[] | undefined> {
    const found: Record<string, unknown>[] = [];
    let url: string | undefined =
      `${GITHUB_URL}/repos/${repository}/security-advisories?state=published&per_page=100`;
    while (url !== undefined) {
      const answer: Answer = await repositoryPage(url);
      if (answer === undefined) return undefined;
      if (!Array.isArray(answer.body) || !answer.body.every(isRecord)) {
        throw new Error(`${url} did not answer with a list of advisories`);
      }
      found.push(...answer.body);
      url = nextPage(answer.response);
    }
    return found;
  }

  async function check(
    advisory: Record<string, unknown>,
    repositoryPackages: readonly string[],
  ): Promise<void> {
    const id = text(advisory.ghsa_id);
    if (id === "") throw new Error("an advisory has no ghsa_id");
    if (text(advisory.withdrawn_at) !== "") return;
    let severity = severityOf(advisory);
    let hits = covering(advisory, repositoryPackages, locked, unlocked);
    if (hits.length > 0 && isBlocking({ severity })) {
      const reviewed = await review(id);
      if (isRecord(reviewed) && reviewed.type === "reviewed") {
        severity = severityOf(reviewed);
        hits =
          text(reviewed.withdrawn_at) === ""
            ? covering(reviewed, repositoryPackages, locked, unlocked)
            : [];
      }
    }
    if (hits.length === 0 || result.advisories.some((seen) => seen.id === id))
      return;
    const join = (values: string[]): string => [...new Set(values)].join("; ");
    result.advisories.push({
      id,
      severity,
      packageName: join(hits.flatMap(({ names }) => names)),
      title: text(advisory.summary),
      vulnerableVersions: join(hits.map(({ range }) => range || "unknown")),
      patchedVersions: join(hits.map(({ patched }) => patched || "unknown")),
      url: text(advisory.html_url) || `https://github.com/advisories/${id}`,
    });
  }

  await forEachConcurrently(
    packagesByRepository,
    GITHUB_CONCURRENCY,
    ([repository, names]) =>
      recordFailure(repository, async () => {
        const found = await published(repository);
        if (found === undefined) {
          result.skipped.push(
            `${repository}: gone, or its advisories are turned off`,
          );
          return;
        }
        for (const advisory of found) await check(advisory, names);
        result.read.push({ repository, published: found.length });
      }),
  );

  if (signal.aborted)
    result.failures.push(`stopped at ${String(signal.reason)}`);
  if (result.read.length === 0)
    result.failures.push("no repository's advisories could be read");
  result.unlocked = [...unlocked].sort();
  result.read.sort((a, b) => a.repository.localeCompare(b.repository));
  return result;
}

/** The advisory ids a `pnpm-workspace.yaml` accepts in `auditConfig.ignoreGhsas`. */
export function acceptedIds(workspace: string): Set<string> {
  const settings: unknown = parse(workspace);
  const config = isRecord(settings) ? settings.auditConfig : undefined;
  const ids = isRecord(config) ? config.ignoreGhsas : undefined;
  return new Set(Array.isArray(ids) ? ids.map(String) : []);
}

/** The run's output, and whether it passes: nothing blocking and every read answered. */
export function report(
  {
    advisories,
    read,
    unlocked,
    skipped,
    failures,
    remaining,
  }: RepositoryAdvisories,
  accepted: ReadonlySet<string>,
): { ok: boolean; lines: string[] } {
  const total = read.reduce((sum, { published }) => sum + published, 0);
  const blocking = advisories.filter(
    (advisory) => isBlocking(advisory) && !accepted.has(advisory.id),
  );
  const lines = [
    `Read ${total} published advisories from ${read.length} package repositories` +
      `${remaining === undefined ? "" : ` (${remaining} GitHub requests left this hour)`}.`,
    ...skipped.map((reason) => `skipped: ${reason}`),
    ...(unlocked.length > 0
      ? [`about packages we do not lock: ${unlocked.join(", ")}`]
      : []),
    ...advisories.map(
      (advisory) =>
        `${blocking.includes(advisory) ? "BLOCKING" : accepted.has(advisory.id) ? "accepted" : "tolerated"}: ` +
        `${advisory.severity} in ${advisory.packageName} ${advisory.vulnerableVersions}, ` +
        `patched in ${advisory.patchedVersions}: ${advisory.title}\n  ${advisory.url}`,
    ),
    ...failures.map((failure) => `FAILED TO READ: ${failure}`),
    ...(failures.length > 0
      ? [
          "The result is incomplete, so this fails. Run it again once the service answers.",
        ]
      : []),
  ];
  return { ok: blocking.length === 0 && failures.length === 0, lines };
}

async function installedRepository(
  directory: string,
  name: string,
): Promise<unknown> {
  for (const modules of ["node_modules", "node_modules/.pnpm/node_modules"]) {
    try {
      const manifest: unknown = JSON.parse(
        await readFile(join(directory, modules, name, "package.json"), "utf8"),
      );
      if (isRecord(manifest)) return manifest.repository;
    } catch {
      continue;
    }
  }
  return undefined;
}

/**
 * Reads the project in `directory`, prints the result and returns the process
 * exit code: 0 only when nothing blocks and every read answered.
 */
export async function main(
  directory: string,
  options: Omit<RepositoryAdvisoryOptions, "lockfile">,
): Promise<number> {
  const lockfile = await readFile(join(directory, "pnpm-lock.yaml"), "utf8");
  const workspace = await readFile(
    join(directory, "pnpm-workspace.yaml"),
    "utf8",
  );
  const result = await readRepositoryAdvisories({
    installedRepository: (name) => installedRepository(directory, name),
    ...options,
    lockfile,
  });
  const { ok, lines } = report(result, acceptedIds(workspace));
  for (const line of lines) console.log(line);
  return ok ? 0 : 1;
}

if (isMain(import.meta.url)) {
  const token = process.env.GITHUB_TOKEN;
  if (!token) {
    throw new Error("GITHUB_TOKEN is required to read GitHub's advisories");
  }
  process.exitCode = await main(process.argv[2] ?? ".", {
    token,
    signal: AbortSignal.timeout(DEADLINE_MS),
  });
}
