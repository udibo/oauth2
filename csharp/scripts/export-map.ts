import { readFileSync, writeFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { publicSymbols } from "../../typescript/scripts/_exports.ts";

const symbols = publicSymbols(fileURLToPath(new URL("../../typescript/", import.meta.url)));
const mapped = new Map([["Scope", "Scope"], ["ManualClock", "Testing.ManualClock"]]);
const api = readdirSync("src").filter(name => name.startsWith("Udibo.")).flatMap(pkg =>
  ["Shipped", "Unshipped"].flatMap(state =>
    readFileSync("src/" + pkg + "/PublicAPI." + state + ".txt", "utf8").split(/\r?\n/)));
for (const [name, target] of mapped) {
  if (!symbols.some(s => s.name === name) || !api.includes("Udibo.OAuth2." + target))
    throw Error("Stale export mapping for " + name);
}
const lines = ["# TypeScript to C# export map", "",
  "Regenerate with `node scripts/export-map.ts` in csharp/. Pending exports are tracked in [#691](https://github.com/udibo/oauth2/issues/691).", "",
  "| Import | TypeScript | C# |", "| --- | --- | --- |"];
for (const {specifier, name} of symbols) {
  const target = mapped.get(name) ?? (name === "ScopeSyntaxError" ? "System.FormatException" :
    specifier.includes("/react") ? "React UI stays in TypeScript" : "Pending");
  lines.push("| `" + specifier + "` | `" + name + "` | " + target + " |");
}
const output = lines.join("\n") + "\n";
if (process.argv.includes("--check")) {
  if (readFileSync("EXPORTS.md", "utf8") !== output) throw Error("Regenerate EXPORTS.md");
} else writeFileSync("EXPORTS.md", output);
