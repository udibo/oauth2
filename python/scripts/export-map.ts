// Build the Python export inventory from the public TypeScript declarations
// that the reference documentation and the Rust and Go export maps use.
//
// `implemented` maps a TypeScript export to its Python API. Write Python names
// in backticks, fully qualified (`udibo.oauth2.Scope`): tests/test_exports.py
// imports every backticked `udibo.` name in an Available row, so a renamed or
// removed Python name fails CI.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols, type PublicSymbol } from "../../typescript/scripts/_exports.ts";

const implemented: Record<string, string> = {};

// Exports Python does not port, with the reason.
const notPorted: Record<string, string> = {};

function issue(n: number): string {
  return `[#${n}](https://github.com/udibo/oauth2/issues/${n})`;
}

function disposition({ name, file, specifier }: PublicSymbol): [string, string] {
  if (specifier.includes("/react")) return ["Browser UI", "TypeScript"];
  if (Object.hasOwn(implemented, name)) return [implemented[name]!, "Available"];
  if (Object.hasOwn(notPorted, name)) return [notPorted[name]!, "Not ported"];
  if (/^(IndexedDB|SessionStorage|LocalStorage|Browser)/.test(name) && file.startsWith("client/")) {
    return ["Browser API", "TypeScript"];
  }
  if (specifier.includes("/hono/bff")) return ["Planned", issue(705)];
  if (specifier.includes("/express/") || specifier.includes("/hono/")) return ["Planned: ASGI, FastAPI, Django and Flask adapters", issue(706)];
  if (specifier.includes("/testing/contract")) return ["Planned", issue(696)];
  if (specifier.includes("/identity/passkeys")) return ["Planned", issue(704)];
  if (/identity\/(external|providers)/.test(file)) return ["Planned", issue(704)];
  if (specifier.includes("/identity")) return ["Planned", issue(703)];
  if (specifier.includes("/client")) return ["Planned", issue(699)];
  if (specifier.includes("/server/resource") || /jwks-token-reader|introspection-token-reader|resource-server/.test(file)) {
    return ["Planned", issue(698)];
  }
  if (file.includes("/grants/")) return ["Planned", issue(701)];
  if (/oidc|signing|userinfo|id-token/i.test(file)) return ["Planned", issue(702)];
  if (file.startsWith("server/services/")) return ["Planned", issue(696)];
  if (file.startsWith("server/")) return ["Planned", issue(700)];
  if (specifier.includes("/testing")) return ["Planned", issue(708)];
  if (/crypto|jwt|jws|jwk|seal|pbkdf2|totp/i.test(file)) return ["Planned", issue(695)];
  return ["Planned", issue(694)];
}

const root = fileURLToPath(new URL("../../typescript/", import.meta.url));
const symbols = publicSymbols(root);
const names = new Set(symbols.map((s) => s.name));
for (const name of [...Object.keys(implemented), ...Object.keys(notPorted)]) {
  if (!names.has(name)) throw new Error(`Python mapping refers to an unknown TypeScript export: ${name}`);
}
const rows = symbols.map((symbol) => ({ symbol, disposition: disposition(symbol) }));
const count = (status: string): number => rows.filter((row) => row.disposition[1] === status).length;
const lines = [
  "# TypeScript to Python export map", "",
  `This inventory covers ${symbols.length} public TypeScript exports, grouped by import path: ` +
    `${count("Available")} available in Python, ${count("Not ported")} not ported with a reason, ` +
    `${count("TypeScript")} browser-only, and the rest planned in the issue named. ` +
    "Python names are fully qualified; `from udibo import oauth2` is the usual import.", "",
  "Regenerate from the repository with `node python/scripts/export-map.ts`. CI checks this file against the " +
    "published TypeScript entrypoints, and `tests/test_exports.py` imports every Python name an Available row gives.", "",
];
for (const entry of new Set(symbols.map((s) => s.specifier))) {
  lines.push(`## \`${entry}\``, "", "| TypeScript export | Python API | Status |", "| --- | --- | --- |");
  for (const { symbol, disposition: [target, status] } of rows.filter((row) => row.symbol.specifier === entry)) {
    lines.push(`| \`${symbol.name}\` | ${target} | ${status} |`);
  }
  lines.push("");
}
const target = new URL("../EXPORTS.md", import.meta.url);
const output = lines.join("\n");
if (process.argv.includes("--check")) {
  if (readFileSync(target, "utf8") !== output) {
    process.stderr.write("Python export inventory is stale. Run node python/scripts/export-map.ts.\n");
    process.exitCode = 1;
  }
} else {
  writeFileSync(target, output);
}
