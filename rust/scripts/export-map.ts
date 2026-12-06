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
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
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
  /** Why the Rust item does not exist yet; the row keeps its planned path. */
  planned?: string;
}

export interface SymbolEntry {
  crate?: string;
  name?: string;
  module?: string;
  feature?: string;
  note?: string;
  skip?: string;
  planned?: string;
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
  planned: boolean;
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
      rows.push({ specifier: symbol.specifier, name: symbol.name, rust: "", crate: "", feature: "", note: `Not ported: ${skip}`, planned: false });
      continue;
    }
    const crate = override.crate ?? entry.crate;
    if (!crate) throw new Error(`${symbol.file} needs a crate or a skip reason`);
    const name = override.name ?? rustName(symbol.name, kindOf(symbol), entry.stripPrefix);
    const module = override.module ?? entry.module;
    const path = [crate.replaceAll("-", "_"), module, name].filter(Boolean).join("::");
    const planned = override.planned ?? entry.planned;
    const note = override.note ?? entry.note ?? "";
    rows.push({
      specifier: symbol.specifier,
      name: symbol.name,
      rust: path,
      crate,
      feature: override.feature ?? entry.feature ?? "",
      note: planned ? `Planned: ${planned}${note ? ` ${note}` : ""}` : note,
      planned: planned !== undefined,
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
    "A path marked _Planned_ names an item not written yet; every other path names an item the crate declares.",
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

const RUST_ITEM = /\b(?:struct|enum|trait|type|fn|const|static|mod|macro_rules!)\s+(?:r#)?(\w+)/g;
const RUST_VARIANT = /^\s*([A-Z]\w*)\s*[,({=]/gm;
const RUST_ALIAS = /\bas\s+(\w+)\s*[,;}]/g;

/** The item names declared in `source`: types, functions, constants, modules, macros, enum variants and `use … as` aliases. */
export function declaredItems(source: string): Set<string> {
  const names = new Set<string>();
  for (const pattern of [RUST_ITEM, RUST_VARIANT, RUST_ALIAS]) {
    for (const match of source.matchAll(pattern)) names.add(match[1]!);
  }
  return names;
}

/**
 * Rows whose Rust path names an item its crate does not declare, and planned
 * rows whose item now exists, so the map never points at missing code.
 * `itemsOf` answers the declared names of a crate.
 */
export function unresolvedRows(rows: readonly Row[], itemsOf: (crate: string) => Set<string>): string[] {
  const problems: string[] = [];
  for (const row of rows) {
    if (!row.rust) continue;
    const segments = row.rust.split("::").slice(1);
    const items = itemsOf(row.crate);
    const last = segments.slice(-2).filter((segment) => /^[A-Za-z_]/.test(segment));
    const exists = last.length > 0 && last.every((segment) => items.has(segment.replace(/!$/, "")));
    if (row.planned && exists) problems.push(`${row.name} → ${row.rust} exists; drop its "planned" entry`);
    if (!row.planned && !exists) problems.push(`${row.name} → ${row.rust} is not declared in ${row.crate}`);
  }
  return problems;
}

function crateItems(rustRoot: string): (crate: string) => Set<string> {
  const cache = new Map<string, Set<string>>();
  return (crate) => {
    let items = cache.get(crate);
    if (!items) {
      items = new Set();
      const src = join(rustRoot, "crates", crate, "src");
      for (const file of readdirSync(src, { recursive: true, encoding: "utf8" })) {
        if (file.endsWith(".rs")) for (const name of declaredItems(readFileSync(join(src, file), "utf8"))) items.add(name);
      }
      cache.set(crate, items);
    }
    return items;
  };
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
  let rows: Row[];
  try {
    rows = buildRows(symbols, map, kindReader(typescriptRoot));
  } catch (error) {
    console.error((error as Error).message);
    return 1;
  }
  const unresolved = unresolvedRows(rows, crateItems(rustRoot));
  if (unresolved.length > 0) {
    console.error(`porting/export-map.json points at Rust items that do not match the crates:\n${unresolved.join("\n")}`);
    return 1;
  }
  const text = render(rows);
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
