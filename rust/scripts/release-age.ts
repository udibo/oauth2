/**
 * Refuses a Cargo.lock that holds a crates.io version published less than
 * three days ago, the same age the TypeScript package's pnpm
 * `minimumReleaseAge` enforces. Run from `rust/`:
 *
 *     node scripts/release-age.ts
 *
 * An exact `name@version` listed in `release-age-exemptions.json` passes
 * regardless of age; an exemption needs the founder's approval. Udibo's own
 * crates (`UDIBO_CRATES`) always pass, as `@udibo/*` does in pnpm.
 */
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

export const MINIMUM_AGE_MS = 3 * 24 * 60 * 60 * 1000;

const CRATES_IO_SOURCES = new Set([
  "registry+https://github.com/rust-lang/crates.io-index",
  "sparse+https://index.crates.io/",
]);

/** The crates Udibo publishes, which pass at any age; named exactly so a look-alike name does not. */
export const UDIBO_CRATES: ReadonlySet<string> = new Set([
  "udibo-http-error",
  "udibo-oauth2",
  "udibo-oauth2-axum",
  "udibo-oauth2-cli",
  "udibo-oauth2-identity",
  "udibo-oauth2-testing",
]);

export interface LockedCrate {
  name: string;
  version: string;
}

export interface Exemption extends LockedCrate {
  reason: string;
}

export interface TooNew extends LockedCrate {
  published: Date;
}

/** The crates.io packages a Cargo.lock pins; path and git packages are left out. */
export function parseLockfile(text: string): LockedCrate[] {
  const crates: LockedCrate[] = [];
  for (const block of text.split(/^\[\[package\]\]$/m).slice(1)) {
    const field = (key: string): string | undefined =>
      new RegExp(`^${key} = "([^"]*)"$`, "m").exec(block)?.[1];
    const name = field("name");
    const version = field("version");
    const source = field("source");
    if (name && version && source && CRATES_IO_SOURCES.has(source)) {
      crates.push({ name, version });
    }
  }
  return crates;
}

/** The sparse-index path of a crate, per https://doc.rust-lang.org/cargo/reference/registry-index.html#index-files. */
export function indexPath(name: string): string {
  const lower = name.toLowerCase();
  if (lower.length <= 2) return `${lower.length}/${lower}`;
  if (lower.length === 3) return `3/${lower[0]}/${lower}`;
  return `${lower.slice(0, 2)}/${lower.slice(2, 4)}/${lower}`;
}

/** When crates.io published `version` of `name`, or `undefined` when its index entry predates the `pubtime` field. */
export async function publishTime(
  crate: LockedCrate,
  fetchIndex: (path: string) => Promise<string>,
): Promise<Date | undefined> {
  const lines = (await fetchIndex(indexPath(crate.name))).split("\n");
  for (const line of lines) {
    if (!line) continue;
    const entry = JSON.parse(line) as { vers: string; pubtime?: string };
    if (entry.vers === crate.version) {
      return entry.pubtime ? new Date(entry.pubtime) : undefined;
    }
  }
  throw new Error(`${crate.name}@${crate.version} is not in the crates.io index`);
}

/** The locked crates published within `MINIMUM_AGE_MS` of `now` that are not Udibo's own and no exemption names. */
export async function findTooNew(
  crates: readonly LockedCrate[],
  exemptions: readonly Exemption[],
  now: Date,
  fetchIndex: (path: string) => Promise<string>,
): Promise<TooNew[]> {
  const exempt = new Set(exemptions.map((e) => `${e.name}@${e.version}`));
  const pending = crates.filter(
    (crate) => !UDIBO_CRATES.has(crate.name) && !exempt.has(`${crate.name}@${crate.version}`),
  );
  // A few connections at a time: hundreds opened at once time out on CI.
  const checked: (LockedCrate & { published: Date | undefined })[] = [];
  let next = 0;
  const worker = async () => {
    while (next < pending.length) {
      const crate = pending[next++]!;
      checked.push({ ...crate, published: await publishTime(crate, fetchIndex) });
    }
  };
  await Promise.all(Array.from({ length: FETCH_CONCURRENCY }, worker));
  return checked.filter(
    (crate): crate is TooNew =>
      crate.published !== undefined &&
      now.getTime() - crate.published.getTime() < MINIMUM_AGE_MS,
  );
}

const FETCH_CONCURRENCY = 8;
const FETCH_ATTEMPTS = 3;

/** Retries `attempt` when it fails to connect (a `TypeError` from fetch), not when the index answers. */
export async function withRetries<T>(
  attempt: () => Promise<T>,
  attempts: number = FETCH_ATTEMPTS,
  delayMs: number = 1000,
): Promise<T> {
  for (let i = 1; ; i++) {
    try {
      return await attempt();
    } catch (error) {
      if (!(error instanceof TypeError) || i >= attempts) throw error;
      await new Promise((resolve) => setTimeout(resolve, delayMs * i));
    }
  }
}

async function fetchCratesIoIndex(path: string): Promise<string> {
  const response = await withRetries(() =>
    fetch(`https://index.crates.io/${path}`, {
      headers: { "user-agent": "udibo-oauth2-release-age-check" },
    }),
  );
  if (!response.ok) {
    throw new Error(`index.crates.io/${path} answered ${response.status}`);
  }
  return await response.text();
}

/** Checks `Cargo.lock` in `dir` and returns the process exit code. */
export async function main(
  dir: string,
  now: Date = new Date(),
  fetchIndex: (path: string) => Promise<string> = fetchCratesIoIndex,
): Promise<number> {
  const crates = parseLockfile(readFileSync(`${dir}/Cargo.lock`, "utf8"));
  const { exemptions } = JSON.parse(
    readFileSync(`${dir}/release-age-exemptions.json`, "utf8"),
  ) as { exemptions: Exemption[] };
  const tooNew = await findTooNew(crates, exemptions, now, fetchIndex);
  for (const crate of tooNew) {
    console.error(
      `${crate.name}@${crate.version} was published ${crate.published.toISOString()}, less than 3 days ago`,
    );
  }
  if (tooNew.length === 0) {
    console.log(`All ${crates.length} crates.io packages in Cargo.lock are at least 3 days old.`);
    return 0;
  }
  return 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = await main(process.cwd());
}
