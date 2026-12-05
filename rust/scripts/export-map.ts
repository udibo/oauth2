/**
 * Generates `EXPORTS.md`, the table of where each public TypeScript export
 * lives in the Rust crates, from `porting/export-map.json` and the
 * TypeScript package's public surface. Run from `rust/`:
 *
 *     node scripts/export-map.ts          # rewrite EXPORTS.md
 *     node scripts/export-map.ts --check  # exit 1 when it is stale or a file is unmapped
 *
 * `PORTING.md` → _Export map_ explains the naming rules applied here.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { publicSymbols, type PublicSymbol } from "../../typescript/scripts/_exports.ts";

export interface FileEntry {
  crate?: string;
  module?: string;
  feature?: string;
  note?: string;
  stripPrefix?: string;
  skip?: string;
}

export interface SymbolEntry {
  crate?: string;
  name?: string;
  module?: string;
  feature?: string;
  note?: string;
  skip?: string;
}

export interface ExportMap {
  files: Record<string, FileEntry>;
  symbols: Record<string, SymbolEntry>;
}

export type Kind = "function" | "const" | "class" | "interface" | "type" | "enum" | "unknown";

export interface Row {
  specifier: string;
  name: string;
  rust: string;
  crate: string;
  feature: string;
  note: string;
}

/** Converts a camelCase TypeScript value name to snake_case. */
export function snakeCase(name: string): string {
  return name
    .replaceAll("OAuth", "Oauth")
    .replace(/([a-z0-9])([A-Z])/g, "$1_$2")
    .replace(/([A-Z]+)([A-Z][a-z])/g, "$1_$2")
    .toLowerCase();
}

/** The Rust name of a TypeScript export with no override, per `PORTING.md` → _Naming_. */
export function rustName(name: string, kind: Kind, stripPrefix?: string): string {
  let result = name;
  if (stripPrefix) {
    const lower = stripPrefix[0]!.toLowerCase() + stripPrefix.slice(1);
    for (const prefix of [stripPrefix, lower]) {
      if (result.startsWith(prefix) && result.length > prefix.length) {
        result = result.slice(prefix.length);
        if (prefix === lower) result = result[0]!.toLowerCase() + result.slice(1);
        break;
      }
    }
  }
  if (kind === "class" || kind === "interface" || kind === "type" || kind === "enum") {
    return result.endsWith("Interface") && result !== "Interface"
      ? result.slice(0, -"Interface".length)
      : result;
  }
  if (/^[A-Z][A-Z0-9_]*$/.test(result) || /^[A-Z]/.test(result)) return result;
  return snakeCase(result);
}

/** The file entry for `file`, matching an exact key first and then a `dir/*` prefix key. */
export function fileEntry(map: ExportMap, file: string): FileEntry | undefined {
  if (map.files[file]) return map.files[file];
  const prefix = Object.keys(map.files)
    .filter((key) => key.endsWith("/*") && file.startsWith(key.slice(0, -1)))
    .sort((a, b) => b.length - a.length)[0];
  return prefix ? map.files[prefix] : undefined;
}

/** Builds one row per public symbol; throws listing every source file the map does not cover. */
export function buildRows(
  symbols: readonly PublicSymbol[],
  map: ExportMap,
  kindOf: (symbol: PublicSymbol) => Kind,
): Row[] {
  const unmapped = new Set<string>();
  const rows: Row[] = [];
  for (const symbol of symbols) {
    const entry = fileEntry(map, symbol.file);
    if (!entry) {
      unmapped.add(symbol.file);
      continue;
    }
    const override = map.symbols[`${symbol.file}#${symbol.name}`] ?? {};
    const skip = override.skip ?? entry.skip;
    if (skip) {
      rows.push({ specifier: symbol.specifier, name: symbol.name, rust: "", crate: "", feature: "", note: `Not ported: ${skip}` });
      continue;
    }
    const crate = override.crate ?? entry.crate;
    if (!crate) throw new Error(`${symbol.file} needs a crate or a skip reason`);
    const name = override.name ?? rustName(symbol.name, kindOf(symbol), entry.stripPrefix);
    const module = override.module ?? entry.module;
    const path = [crate.replaceAll("-", "_"), module, name].filter(Boolean).join("::");
    rows.push({
      specifier: symbol.specifier,
      name: symbol.name,
      rust: path,
      crate,
      feature: override.feature ?? entry.feature ?? "",
      note: override.note ?? entry.note ?? "",
    });
  }
  if (unmapped.size > 0) {
    throw new Error(
      `porting/export-map.json has no entry for: ${[...unmapped].sort().join(", ")}`,
    );
  }
  return rows;
}

/** Map keys that no public symbol uses, so stale entries are removed rather than left to mislead. */
export function unusedKeys(symbols: readonly PublicSymbol[], map: ExportMap): string[] {
  const files = new Set(symbols.map((s) => s.file));
  const ids = new Set(symbols.map((s) => `${s.file}#${s.name}`));
  return [
    ...Object.keys(map.files).filter((key) =>
      key.endsWith("/*") ? ![...files].some((f) => f.startsWith(key.slice(0, -1))) : !files.has(key),
    ),
    ...Object.keys(map.symbols).filter((key) => !ids.has(key)),
  ];
}

function cell(text: string): string {
  return text.replaceAll("|", "\\|");
}

/** Renders the rows as `EXPORTS.md`. */
export function render(rows: readonly Row[]): string {
  const lines = [
    "# TypeScript to Rust export map",
    "",
    "Generated by `node scripts/export-map.ts` from `porting/export-map.json`; edit that file, not this one.",
    "Each public export of `@udibo/oauth2`, grouped by the entrypoint it is imported from, and the Rust path that holds the same concept.",
    "Paths are planned until the module is ported; `PORTING.md` → _Export map_ gives the naming rules.",
  ];
  const bySpecifier = Map.groupBy(rows, (row) => row.specifier);
  for (const [specifier, group] of bySpecifier) {
    lines.push("", `## \`${specifier}\``, "", "| TypeScript | Rust | Feature | Note |", "| --- | --- | --- | --- |");
    for (const row of group) {
      const rust = row.rust ? `\`${row.rust}\`` : "";
      lines.push(`| \`${row.name}\` | ${rust} | ${cell(row.feature)} | ${cell(row.note)} |`);
    }
  }
  return lines.join("\n") + "\n";
}

const DECLARATION_KIND = /^export\s+(?:declare\s+)?(?:abstract\s+)?(?:async\s+)?(function\*?|const|let|class|interface|type|enum)\s+/;

function kindReader(typescriptRoot: string): (symbol: PublicSymbol) => Kind {
  const cache = new Map<string, string>();
  return (symbol) => {
    let text = cache.get(symbol.file);
    if (text === undefined) {
      text = readFileSync(join(typescriptRoot, "src", symbol.file), "utf8");
      cache.set(symbol.file, text);
    }
    for (const line of text.split("\n")) {
      const match = DECLARATION_KIND.exec(line);
      if (match && new RegExp(`^${match[0].replace(/[*]/g, "\\*")}${symbol.name}\\b`).test(line)) {
        const kind = match[1]!.replace("*", "");
        return (kind === "let" ? "const" : kind) as Kind;
      }
    }
    return "unknown";
  };
}

/** Generates or checks `EXPORTS.md` in `rustRoot` and returns the process exit code. */
export function main(rustRoot: string, check: boolean): number {
  const typescriptRoot = resolve(rustRoot, "..", "typescript");
  const map = JSON.parse(readFileSync(join(rustRoot, "porting", "export-map.json"), "utf8")) as ExportMap;
  const symbols = publicSymbols(typescriptRoot);
  const unused = unusedKeys(symbols, map);
  if (unused.length > 0) {
    console.error(`porting/export-map.json has entries no export uses: ${unused.join(", ")}`);
    return 1;
  }
  let text: string;
  try {
    text = render(buildRows(symbols, map, kindReader(typescriptRoot)));
  } catch (error) {
    console.error((error as Error).message);
    return 1;
  }
  const target = join(rustRoot, "EXPORTS.md");
  if (check) {
    let current = "";
    try {
      current = readFileSync(target, "utf8");
    } catch {}
    if (current !== text) {
      console.error("EXPORTS.md is stale; run `node scripts/export-map.ts` from rust/.");
      return 1;
    }
    return 0;
  }
  writeFileSync(target, text);
  return 0;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.cwd(), process.argv.includes("--check"));
}
