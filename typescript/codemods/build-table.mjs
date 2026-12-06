// Builds table.json, the generic-parameter table the migration codemod uses:
// for every exported generic declaration whose type parameters changed, its
// parameters in the last release before the standard and on this checkout.
//
//     node codemods/build-table.mjs --from 0.103.4
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { join, relative } from "node:path";
import { matching, next, splitArguments, tokenize } from "./_lex.mjs";

const root = new URL("..", import.meta.url).pathname;
const from = process.argv[process.argv.indexOf("--from") + 1];
if (!process.argv.includes("--from") || !from) {
  throw new Error("pass --from <git ref>");
}

function sourceFiles(dir) {
  return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) return sourceFiles(path);
    return entry.name.endsWith(".ts") && !entry.name.includes(".test.")
      ? [path]
      : [];
  });
}

const DECLARATIONS = new Set(["interface", "type", "class", "function"]);

function parameter(src, tokens, piece) {
  const inside = tokens.filter(
    (t) => t.start >= piece.start && t.end <= piece.end && t.type !== "comment",
  );
  const significant = inside.filter((t) => t.type !== "ws");
  const name = significant.find((t) => t.type === "id" && t.text !== "const");
  if (!name) return undefined;
  let depth = 0;
  let defaultStart;
  for (const t of significant) {
    if (t.type === "punct" && "<([{".includes(t.text)) depth++;
    else if (t.type === "punct" && ">)]}".includes(t.text)) depth--;
    else if (depth === 0 && t.type === "punct" && t.text === "=") {
      defaultStart = t.end;
      break;
    }
  }
  const result = { name: name.text };
  if (defaultStart !== undefined) {
    result.default = src
      .slice(defaultStart, piece.end)
      .replace(/\/\/[^\n]*|\/\*[\s\S]*?\*\//g, "")
      .replace(/\s+/g, " ")
      .trim();
  }
  return result;
}

function collect(src, table) {
  const tokens = tokenize(src);
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].type !== "id" || tokens[i].text !== "export") continue;
    let j = next(tokens, i);
    while (
      ["declare", "abstract", "async", "default"].includes(tokens[j]?.text)
    ) {
      j = next(tokens, j);
    }
    if (!DECLARATIONS.has(tokens[j]?.text)) continue;
    const nameIndex = next(tokens, j);
    const open = next(tokens, nameIndex);
    if (tokens[nameIndex]?.type !== "id" || tokens[open]?.text !== "<")
      continue;
    const close = matching(tokens, open);
    if (close === -1) continue;
    const params = splitArguments(tokens, open, close)
      .map((piece) => parameter(src, tokens, piece))
      .filter((param) => param !== undefined);
    const name = tokens[nameIndex].text.replace(/Class$/, "");
    if (!table.has(name)) table.set(name, params);
  }
}

const srcDir = join(root, "src");
const now = new Map();
const before = new Map();
for (const path of sourceFiles(srcDir)) {
  collect(readFileSync(path, "utf8"), now);
  try {
    collect(
      execFileSync(
        "git",
        ["show", `${from}:typescript/src/${relative(srcDir, path)}`],
        {
          cwd: root,
          encoding: "utf8",
          stdio: ["ignore", "pipe", "ignore"],
        },
      ),
      before,
    );
  } catch {
    // The file is new since `from`.
  }
}
for (const path of execFileSync(
  "git",
  ["ls-tree", "-r", "--name-only", from, "typescript/src"],
  {
    cwd: root,
    encoding: "utf8",
  },
).split("\n")) {
  if (!path.endsWith(".ts") || path.includes(".test.")) continue;
  try {
    collect(readFileSync(join(root, "..", path), "utf8"), now);
  } catch {
    collect(
      execFileSync("git", ["show", `${from}:${path}`], {
        cwd: root,
        encoding: "utf8",
      }),
      before,
    );
  }
}

const table = {};
for (const [name, params] of [...before].sort(([a], [b]) =>
  a.localeCompare(b),
)) {
  const current = now.get(name) ?? now.get(name.replace(/Interface$/, ""));
  if (!current || JSON.stringify(current) === JSON.stringify(params)) continue;
  table[name] = { before: params, now: current };
}
writeFileSync(
  join(root, "codemods", "table.json"),
  `${JSON.stringify(table, null, 2)}\n`,
);
console.log(`table.json: ${Object.keys(table).length} declarations`);
