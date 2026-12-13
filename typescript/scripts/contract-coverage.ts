/**
 * Store contract coverage gate: every case in `conformance/contracts/*.yaml`
 * has a test tagged `[contract:<id>]` in a language's sources, or is listed in
 * that language's `conformance/contracts/untested/<language>.yaml`.
 *
 * Run `node scripts/contract-coverage.ts [--language <name>]`; it exits 1 and
 * prints each problem when coverage is incomplete.
 *
 * @module
 */
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { Ajv2020 } from "ajv/dist/2020.js";
import { parse } from "yaml";

import { isMain } from "./_main.ts";

/** Where each language's tagged tests live, relative to the repository root. */
export const LANGUAGE_SOURCES: Readonly<Record<string, string>> = {
  typescript: "typescript/src",
  rust: "rust",
  python: "python",
  ruby: "ruby",
  php: "php/src/Testing/Contract",
};

const SOURCE_EXTENSIONS = /\.(ts|tsx|rs|py|rb|php)$/;
const SKIPPED_DIRECTORIES = new Set([
  "node_modules",
  "target",
  "dist",
  ".git",
  ".venv",
  "__pycache__",
]);
const TAG = /\[contract:([a-z0-9][a-z0-9/-]*)\]/g;

interface ContractCase {
  id: string;
}

interface ContractSuite {
  suite: string;
  cases: ContractCase[];
}

/** Every contract case id, in file order, after validating each suite against `schema.json`. */
export function listContractIds(root: string): string[] {
  const directory = join(root, "conformance/contracts");
  const ajv = new Ajv2020({
    allErrors: true,
    strict: true,
    strictRequired: false,
  });
  const validate = ajv.compile(
    JSON.parse(readFileSync(join(directory, "schema.json"), "utf8")) as object,
  );
  const ids: string[] = [];
  for (const name of readdirSync(directory).toSorted((a, b) =>
    a.localeCompare(b),
  )) {
    if (!name.endsWith(".yaml")) continue;
    const suite = parse(
      readFileSync(join(directory, name), "utf8"),
    ) as ContractSuite;
    if (!validate(suite)) {
      throw new Error(
        `${name}: ${ajv.errorsText(validate.errors, { dataVar: "suite" })}`,
      );
    }
    if (`${suite.suite}.yaml` !== name) {
      throw new Error(
        `${name}: suite "${suite.suite}" must match its file name`,
      );
    }
    for (const entry of suite.cases) {
      if (!entry.id.startsWith(`${suite.suite}/`)) {
        throw new Error(`${name}: ${entry.id} must start with ${suite.suite}/`);
      }
      ids.push(entry.id);
    }
  }
  return ids;
}

function collectTags(directory: string, tags: Map<string, string[]>): void {
  if (!existsSync(directory)) return;
  for (const entry of readdirSync(directory, { withFileTypes: true })) {
    if (SKIPPED_DIRECTORIES.has(entry.name)) continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) {
      collectTags(path, tags);
    } else if (entry.isFile() && SOURCE_EXTENSIONS.test(entry.name)) {
      for (const match of readFileSync(path, "utf8").matchAll(TAG)) {
        const files = tags.get(match[1]!) ?? [];
        files.push(path);
        tags.set(match[1]!, files);
      }
    }
  }
}

/**
 * The problems that keep `language` from covering the contract list: duplicate
 * or untagged ids, tags naming no listed id, and stale entries in its untested
 * file. An empty array means full coverage.
 *
 * @throws {Error} If `language` has no entry in {@link LANGUAGE_SOURCES} or a
 *   suite file is malformed.
 */
export function checkContractCoverage(
  root: string,
  language: string,
): string[] {
  const sources = LANGUAGE_SOURCES[language];
  if (!sources) throw new Error(`unknown language "${language}"`);
  const ids = listContractIds(root);
  const listed = new Set(ids);
  const problems: string[] = [];

  const seen = new Set<string>();
  for (const id of ids) {
    if (seen.has(id)) problems.push(`${id} is listed more than once`);
    seen.add(id);
  }

  const untestedPath = join(
    root,
    "conformance/contracts/untested",
    `${language}.yaml`,
  );
  const untested = new Set(
    existsSync(untestedPath)
      ? ((parse(readFileSync(untestedPath, "utf8")) as { ids?: string[] })
          .ids ?? [])
      : [],
  );

  const tags = new Map<string, string[]>();
  collectTags(join(root, sources), tags);

  for (const id of listed) {
    if (!tags.has(id) && !untested.has(id)) {
      problems.push(`${id} has no ${language} test tagged [contract:${id}]`);
    }
  }
  for (const [id, files] of tags) {
    if (!listed.has(id)) {
      problems.push(`${files[0]} tags ${id}, which no contract suite lists`);
    } else if (untested.has(id)) {
      problems.push(
        `${id} is tagged, so remove it from untested/${language}.yaml`,
      );
    }
  }
  for (const id of untested) {
    if (!listed.has(id)) {
      problems.push(
        `untested/${language}.yaml lists ${id}, which no contract suite lists`,
      );
    }
  }
  return problems;
}

function main(args: readonly string[]): number {
  const flag = args.indexOf("--language");
  const language = flag === -1 ? "typescript" : (args[flag + 1] ?? "");
  const root = resolve(fileURLToPath(new URL("../..", import.meta.url)));
  const problems = checkContractCoverage(root, language);
  for (const problem of problems)
    console.error(`contract-coverage: ${problem}`);
  if (problems.length) return 1;
  console.log(
    `contract-coverage: ${language} covers every listed store contract case.`,
  );
  return 0;
}

if (isMain(import.meta.url)) {
  process.exit(main(process.argv.slice(2)));
}
