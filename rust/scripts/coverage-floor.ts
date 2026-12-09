/**
 * Prints line coverage per crate from a cargo-llvm-cov lcov report and fails
 * when the total or a crate falls below its floor in `coverage-floors.json`.
 * Run from `rust/` after `cargo llvm-cov ... --lcov --output-path lcov.info`:
 *
 *     node scripts/coverage-floor.ts lcov.info
 *
 * When `GITHUB_STEP_SUMMARY` is set, the table is also added to the job summary.
 */
import { appendFileSync, readFileSync } from "node:fs";
import { relative, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

export interface Floors {
  total: number;
  crates: Record<string, number>;
}

export interface Tally {
  lines: number;
  hit: number;
}

export function percent(tally: Tally): number {
  return tally.lines === 0 ? 100 : (100 * tally.hit) / tally.lines;
}

/** Sums `LF`/`LH` per crate, keyed by the directory under `crates/`; files outside `crates/` are skipped. */
export function parseLcov(text: string, workspace: string): Map<string, Tally> {
  const crates = new Map<string, Tally>();
  let crate: string | undefined;
  for (const line of text.split(/\r?\n/)) {
    if (line.startsWith("SF:")) {
      const parts = relative(workspace, resolve(workspace, line.slice(3))).split(sep);
      crate = parts[0] === "crates" && parts.length > 2 ? parts[1] : undefined;
    } else if (crate && (line.startsWith("LF:") || line.startsWith("LH:"))) {
      const tally = crates.get(crate) ?? { lines: 0, hit: 0 };
      const count = Number(line.slice(3));
      if (line.startsWith("LF:")) tally.lines += count;
      else tally.hit += count;
      crates.set(crate, tally);
    } else if (line === "end_of_record") {
      crate = undefined;
    }
  }
  return crates;
}

export function check(crates: Map<string, Tally>, floors: Floors): { table: string; failures: string[] } {
  const failures: string[] = [];
  const rows = ["| Crate | Lines | Covered | Coverage | Floor |", "| --- | ---: | ---: | ---: | ---: |"];
  const total: Tally = { lines: 0, hit: 0 };
  for (const name of [...crates.keys()].sort()) {
    const tally = crates.get(name)!;
    total.lines += tally.lines;
    total.hit += tally.hit;
    const floor = floors.crates[name];
    if (floor === undefined) {
      failures.push(`${name} has no floor in coverage-floors.json`);
    } else if (percent(tally) < floor) {
      failures.push(`${name} is at ${percent(tally).toFixed(2)}%, under its ${floor.toFixed(1)}% floor`);
    }
    const floorText = floor === undefined ? "missing" : `${floor.toFixed(1)}%`;
    rows.push(`| \`${name}\` | ${tally.lines} | ${tally.hit} | ${percent(tally).toFixed(2)}% | ${floorText} |`);
  }
  rows.push(
    `| **Total** | ${total.lines} | ${total.hit} | ${percent(total).toFixed(2)}% | ${floors.total.toFixed(1)}% |`,
  );
  if (percent(total) < floors.total) {
    failures.push(`total is at ${percent(total).toFixed(2)}%, under its ${floors.total.toFixed(1)}% floor`);
  }
  for (const name of Object.keys(floors.crates)) {
    if (!crates.has(name)) failures.push(`${name} has a floor but no coverage data`);
  }
  return { table: rows.join("\n"), failures: failures.sort() };
}

export function main(args: string[], workspace = process.cwd()): number {
  if (args.length !== 1) {
    console.error("usage: node scripts/coverage-floor.ts <lcov.info>");
    return 1;
  }
  const crates = parseLcov(readFileSync(args[0], "utf8"), workspace);
  const floors = JSON.parse(readFileSync(resolve(workspace, "coverage-floors.json"), "utf8")) as Floors;
  const { table, failures } = check(crates, floors);
  console.log(table);
  if (process.env.GITHUB_STEP_SUMMARY) {
    appendFileSync(process.env.GITHUB_STEP_SUMMARY, `### Rust coverage\n\n${table}\n`);
  }
  for (const failure of failures) console.error(failure);
  return failures.length === 0 ? 0 : 1;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
