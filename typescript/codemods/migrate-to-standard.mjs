#!/usr/bin/env node
// Migrates an application from @udibo/oauth2 0.103 to the cross-language
// standard release (0.104). Upgrade the package, then run it on your source:
//
//     node node_modules/@udibo/oauth2/codemods/migrate-to-standard.mjs [--dry-run] <file-or-directory>...
//
// It rewrites only .ts, .tsx, .mts, .cts, .js, .jsx, .mjs and .cjs files that
// import from "@udibo/oauth2", and running it twice changes nothing more:
// - renamed exports (ClientInterface -> Client, BasicScope -> Scope, ...),
//   keeping your local name with `as` where the new name is already taken;
//   object keys keep their old name;
// - type arguments: <Client, User, Scope> lists become one
//   `{ client: Client; user: User }` object and the scope argument is dropped;
// - BasicScope statics (`BasicScope.union(a, b)` -> `a.union(b)`) and
//   `scope.has(new BasicScope("one"))` -> `scope.has("one")`; a `has` of any
//   other BasicScope becomes `isSupersetOf`.
// It skips namespace imports (it prints a note), `import("@udibo/oauth2")`
// types, code inside template literals, and files that reach the library
// through your own re-exports. What it cannot rewrite safely, such as `add`,
// `remove` and `clear` on an immutable Scope, fails to compile against the
// new release; the type checker lists each one.
import {
  readdirSync,
  readFileSync,
  realpathSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { basename, extname, join } from "node:path";
import { pathToFileURL } from "node:url";
import { matching, next, previous, tokenize } from "./_lex.mjs";

const TABLE = JSON.parse(
  readFileSync(new URL("./table.json", import.meta.url), "utf8"),
);

export const RENAMES = {
  BasicScope: "Scope",
  ScopeInterface: "Scope",
  ClientInterface: "Client",
  UserInterface: "User",
  TokenReaderInterface: "TokenReader",
  ClientServiceInterface: "ClientService",
  UserServiceInterface: "UserService",
  AuthorizationCodeServiceInterface: "AuthorizationCodeService",
  DeviceAuthorizationServiceInterface: "DeviceAuthorizationService",
  OAuth2ClientInterface: "OAuth2Client",
};

const REMOVED = {
  ScopeConstructor: "the scope type is no longer pluggable; use Scope",
};

const DEFAULT_ENTRY = {
  Client: "@udibo/oauth2/server",
  User: "@udibo/oauth2/server",
  MemoryUserShape: "@udibo/oauth2/testing",
};

const CLIENT_NAMES = new Set(["Client", "C", "TClient"]);
const USER_NAMES = new Set(["User", "U", "TUser"]);
const SCOPE_NAMES = new Set(["Scope", "S", "TScope"]);

const isOAuth2Module = (specifier) =>
  specifier === "@udibo/oauth2" || specifier.startsWith("@udibo/oauth2/");

function significant(tokens, from, to) {
  const out = [];
  for (let i = from; i < to; i++) {
    if (tokens[i].type !== "ws" && tokens[i].type !== "comment") out.push(i);
  }
  return out;
}

/** Parses `import [type] { ... } from "@udibo/oauth2..."` declarations. */
function oauth2Imports(tokens) {
  const imports = [];
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].type !== "id" || tokens[i].text !== "import") continue;
    if (previous(tokens, i) >= 0 && tokens[previous(tokens, i)].text === ".") {
      continue;
    }
    let j = next(tokens, i);
    const typeOnly =
      tokens[j]?.text === "type" && tokens[next(tokens, j)]?.text === "{";
    if (typeOnly) j = next(tokens, j);
    if (tokens[j]?.text === "*") {
      const from = next(tokens, next(tokens, next(tokens, j)));
      const spec = tokens[next(tokens, from)];
      if (spec?.type === "str" && isOAuth2Module(spec.text.slice(1, -1))) {
        imports.push({ namespace: true, start: tokens[i].start });
      }
      continue;
    }
    if (tokens[j]?.text !== "{") continue;
    const close = matching(tokens, j);
    if (close === -1) continue;
    const fromIndex = next(tokens, close);
    const specIndex = next(tokens, fromIndex);
    if (
      tokens[fromIndex]?.text !== "from" ||
      tokens[specIndex]?.type !== "str"
    ) {
      continue;
    }
    const module = tokens[specIndex].text.slice(1, -1);
    if (!isOAuth2Module(module)) continue;
    const specifiers = [];
    const ids = significant(tokens, j + 1, close);
    let k = 0;
    while (k < ids.length) {
      const start = ids[k];
      let type = false;
      if (
        tokens[ids[k]].text === "type" &&
        tokens[ids[k + 1]]?.type === "id" &&
        tokens[ids[k + 1]].text !== "as"
      ) {
        type = true;
        k++;
      }
      const imported = tokens[ids[k]].text;
      let local = imported;
      let end = ids[k];
      if (tokens[ids[k + 1]]?.text === "as") {
        local = tokens[ids[k + 2]].text;
        end = ids[k + 2];
        k += 2;
      }
      specifiers.push({ type, imported, local, start, end });
      k++;
      if (tokens[ids[k]]?.text === ",") k++;
    }
    let semicolon = next(tokens, specIndex);
    const end =
      tokens[semicolon]?.text === ";"
        ? tokens[semicolon].end
        : tokens[specIndex].end;
    imports.push({
      typeOnly,
      module,
      specifiers,
      open: j,
      close,
      start: tokens[i].start,
      end,
      tokenEnd: tokens[semicolon]?.text === ";" ? semicolon : specIndex,
    });
  }
  return imports;
}

function role(name) {
  if (CLIENT_NAMES.has(name)) return "client";
  if (USER_NAMES.has(name)) return "user";
  if (SCOPE_NAMES.has(name)) return "scope";
  return undefined;
}

/**
 * Maps the old type arguments of `name` to the new ones. `args` are the
 * already-rewritten argument texts; returns the new list, or undefined to
 * keep the list as it is.
 */
export function mapArguments(
  name,
  args,
  rename = (text) => text,
  need = () => {},
) {
  const entry = TABLE[name];
  if (!entry) return undefined;
  if (isAppObject(args[0]) || (args.length === 1 && args[0] === "any")) {
    return undefined;
  }
  const given = {};
  const fallback = {};
  entry.before.forEach((param, index) => {
    const key = role(param.name) ?? param.name;
    if (index < args.length) given[key] = args[index];
    else if (param.default !== undefined) fallback[key] = rename(param.default);
  });
  const out = [];
  for (const param of entry.now) {
    if (param.name === "App") {
      if (given.client === undefined && given.user === undefined) {
        out.push(undefined);
        continue;
      }
      const filled = (text) =>
        text.replace(/\b\w+\b/g, (word) => need(word) ?? word);
      const client = given.client ?? filled(fallback.client ?? "Client");
      const user = given.user ?? filled(fallback.user ?? "unknown");
      out.push(
        client === "any" && user === "any"
          ? "any"
          : `{ client: ${client}; user: ${user} }`,
      );
    } else {
      const key = role(param.name) ?? param.name;
      out.push(given[key]);
    }
  }
  while (out.length > 0 && out.at(-1) === undefined) out.pop();
  if (out.includes(undefined)) {
    return out.map(
      (arg, index) => arg ?? entry.now[index].default ?? "unknown",
    );
  }
  return out;
}

function enclosingOpener(tokens, index) {
  let depth = 0;
  for (let i = index - 1; i >= 0; i--) {
    const { type, text } = tokens[i];
    if (type !== "punct") continue;
    if (text === ")" || text === "]" || text === "}") depth++;
    else if (text === "(" || text === "[" || text === "{") {
      if (depth === 0) return i;
      depth--;
    }
  }
  return -1;
}

function isAppObject(text) {
  return (
    typeof text === "string" &&
    /^\{[\s\S]*\b(client|user)\s*\??\s*:/.test(text.trim())
  );
}

function splitTop(tokens, open, close) {
  const pieces = [];
  let start = open + 1;
  for (let i = open + 1; i < close; i++) {
    const { type, text } = tokens[i];
    if (type === "punct" && "<([{".includes(text) && text.length === 1) {
      const end = matching(tokens, i);
      if (end === -1) return undefined;
      i = end;
    } else if (type === "punct" && text === ",") {
      pieces.push([start, i]);
      start = i + 1;
    }
  }
  pieces.push([start, close]);
  return pieces.filter(([a, b]) => significant(tokens, a, b).length > 0);
}

/**
 * Rewrites one file's source; returns { text, notes }. `options.renames` and
 * `options.removed` replace this release's tables; `options.renameUnimported`
 * false renames only names the file imports from the package. The 1.0
 * migration sets `namesOnly` to skip the older scope and generic changes.
 */
export function migrate(src, options = {}) {
  const namesOnly = options.namesOnly ?? false;
  const removed = options.removed ?? REMOVED;
  const renameUnimported = options.renameUnimported ?? true;
  const tokens = tokenize(src);
  const imports = oauth2Imports(tokens);
  const notes = [];
  if (imports.length === 0) return { text: src, notes };
  if (imports.some((i) => i.namespace)) {
    notes.push("namespace import of @udibo/oauth2: rename its members by hand");
  }
  const named = imports.filter((i) => !i.namespace);
  // The 1.0 migration resolves names that changed meaning from actual imports.
  const renames =
    typeof options.renames === "function"
      ? options.renames(named, tokens, notes)
      : (options.renames ?? RENAMES);

  const exportOf = new Map();
  for (const declaration of named) {
    for (const spec of declaration.specifiers)
      exportOf.set(spec.local, spec.imported);
  }

  const legacyExports = namesOnly ? new Map() : exportOf;
  const importedLocals = new Set(exportOf.keys());
  const mentioned = new Set();
  for (let i = 0; i < tokens.length; i++) {
    if (tokens[i].type !== "id") continue;
    const before = previous(tokens, i);
    if (before >= 0 && [".", "?."].includes(tokens[before].text)) continue;
    mentioned.add(tokens[i].text);
  }

  // A class can free its name for an interface only if it can itself move.
  // Resolve the 1.0 rename chain before editing, regardless of import order.
  function available(target) {
    if (!mentioned.has(target)) return true;
    const occupant = exportOf.get(target);
    if (namesOnly) {
      return (
        occupant === target && !!renames[target] && available(renames[target])
      );
    }
    return (
      importedLocals.has(target) && (occupant === target || renames[occupant])
    );
  }

  const localRename = new Map();
  const specifierText = new Map();
  const dropped = new Set();
  const takenScope = new Map();
  for (const declaration of named) {
    for (const spec of declaration.specifiers) {
      if (removed[spec.imported]) {
        notes.push(`${spec.imported} was removed: ${removed[spec.imported]}`);
        continue;
      }
      const target = renames[spec.imported];
      if (!target) continue;
      const key = `${declaration.module}\0${target}`;
      if (!namesOnly && takenScope.has(key)) {
        dropped.add(spec);
        localRename.set(spec.local, takenScope.get(key));
        continue;
      }
      let local = spec.local;
      if (spec.local === spec.imported && available(target)) local = target;
      takenScope.set(key, local);
      if (local !== spec.local) localRename.set(spec.local, local);
      const prefix = spec.type ? "type " : "";
      specifierText.set(
        spec,
        local === target
          ? `${prefix}${target}`
          : `${prefix}${target} as ${local}`,
      );
    }
  }

  const rename = (text) =>
    text.replace(/\b\w+\b/g, (word) => {
      if (localRename.has(word)) return localRename.get(word);
      if (renameUnimported && renames[word] && !exportOf.has(word)) {
        return renames[word];
      }
      return word;
    });

  const needed = new Map();
  const need = (word) => {
    if (!DEFAULT_ENTRY[word] || importedLocals.has(word)) return undefined;
    if ([...localRename.values()].includes(word)) return undefined;
    if (needed.has(word)) return needed.get(word);
    let local = word;
    if (mentioned.has(word)) {
      local = `OAuth2App${word}`;
      while (mentioned.has(local)) local = `_${local}`;
    }
    needed.set(word, local);
    return local;
  };

  const scopeLocals = new Set(
    [...legacyExports]
      .filter(([, imported]) => imported === "BasicScope")
      .map(([local]) => local),
  );

  const skip = new Set();
  for (const declaration of named) {
    for (let i = declaration.open; i <= declaration.tokenEnd; i++) skip.add(i);
  }

  function emit(from, to) {
    let out = "";
    for (let i = from; i < to; i++) {
      const token = tokens[i];
      if (token.type !== "id") {
        out += token.text;
        continue;
      }
      const before = previous(tokens, i);
      const isMember = before >= 0 && [".", "?."].includes(tokens[before].text);
      const name = token.text;

      if (!isMember && scopeLocals.has(name)) {
        const dot = next(tokens, i);
        const method = next(tokens, dot);
        const open = next(tokens, method);
        if (
          tokens[dot]?.text === "." &&
          ["union", "intersection", "from"].includes(tokens[method]?.text) &&
          tokens[open]?.text === "("
        ) {
          const close = matching(tokens, open);
          const pieces =
            close === -1 ? undefined : splitTop(tokens, open, close);
          if (tokens[method].text === "from" && pieces?.length === 1) {
            out += emit(pieces[0][0], pieces[0][1]).trim();
            i = close;
            continue;
          }
          if (tokens[method].text !== "from" && pieces?.length === 2) {
            const left = emit(pieces[0][0], pieces[0][1]).trim();
            const right = emit(pieces[1][0], pieces[1][1]).trim();
            const receiver = /^[\w$.]+(\(\))?$/.test(left) ? left : `(${left})`;
            out += `${receiver}.${tokens[method].text}(${right})`;
            i = close;
            continue;
          }
        }
      }

      if (isMember && name === "has") {
        const open = next(tokens, i);
        const newIndex = next(tokens, open);
        const ctor = next(tokens, newIndex);
        const ctorOpen = next(tokens, ctor);
        const ctorClose =
          tokens[ctorOpen]?.text === "(" ? matching(tokens, ctorOpen) : -1;
        const close = ctorClose === -1 ? -1 : next(tokens, ctorClose);
        if (
          tokens[open]?.text === "(" &&
          tokens[newIndex]?.text === "new" &&
          scopeLocals.has(tokens[ctor]?.text) &&
          ctorClose !== -1 &&
          tokens[close]?.text === ")"
        ) {
          const inner = significant(tokens, ctorOpen + 1, ctorClose);
          const literal = inner.length === 1 ? tokens[inner[0]] : undefined;
          const value =
            literal?.type === "str" ? literal.text.slice(1, -1) : "";
          if (/^[\x21\x23-\x5b\x5d-\x7e]+$/.test(value)) {
            out += `has(${literal.text})`;
          } else {
            const argument = emit(ctorOpen + 1, ctorClose);
            out += `isSupersetOf(new ${rename(tokens[ctor].text)}(${argument}))`;
          }
          i = close;
          continue;
        }
      }

      const renamed = isMember ? name : (localRename.get(name) ?? name);
      if (renamed !== name) {
        const after = tokens[next(tokens, i)]?.text;
        const opener = enclosingOpener(tokens, i);
        const inBraces =
          opener !== -1 &&
          tokens[opener].text === "{" &&
          ["{", ","].includes(tokens[before]?.text);
        if (inBraces && after === ":") {
          out += name;
          continue;
        }
        if (inBraces && (after === "}" || after === ",")) {
          const keyword = tokens[previous(tokens, opener)]?.text;
          out +=
            keyword === "export"
              ? `${renamed} as ${name}`
              : `${name}: ${renamed}`;
          continue;
        }
      }
      const imported = isMember ? undefined : legacyExports.get(name);
      out += renamed;
      if (imported && TABLE[imported]) {
        const lt = next(tokens, i);
        if (tokens[lt]?.text === "<") {
          const gt = matching(tokens, lt);
          const pieces = gt === -1 ? undefined : splitTop(tokens, lt, gt);
          if (pieces) {
            const args = pieces.map(([a, b]) => emit(a, b).trim());
            const mapped = mapArguments(imported, args, rename, need);
            if (mapped) {
              out += src.slice(token.end, tokens[lt].start);
              out += mapped.length > 0 ? `<${mapped.join(", ")}>` : "";
              i = gt;
              continue;
            }
          }
        }
      }
    }
    return out;
  }

  let text = "";
  let afterLastImport = 0;
  let importLineStart;
  const ordered = [...named].sort((a, b) => a.start - b.start);
  let tokenIndex = 0;
  for (const declaration of ordered) {
    const startIndex = tokens.findIndex((t) => t.start === declaration.start);
    text += emit(tokenIndex, startIndex);
    if (
      namesOnly &&
      !declaration.specifiers.some((spec) => specifierText.has(spec))
    ) {
      text += src.slice(declaration.start, declaration.end);
      tokenIndex = declaration.tokenEnd + 1;
      continue;
    }
    const kept = declaration.specifiers
      .filter((spec) => !dropped.has(spec))
      .map((spec) => {
        if (specifierText.has(spec)) return specifierText.get(spec);
        const prefix = spec.type ? "type " : "";
        return spec.local === spec.imported
          ? `${prefix}${spec.imported}`
          : `${prefix}${spec.imported} as ${spec.local}`;
      });
    if (kept.length === 0) {
      tokenIndex = declaration.tokenEnd + 1;
      if (
        tokens[tokenIndex]?.type === "ws" &&
        tokens[tokenIndex].text.startsWith("\n")
      ) {
        text = text.replace(/[ \t]*$/, "");
        importLineStart = text.length;
        const rest = tokens[tokenIndex].text.slice(1);
        text += rest;
        tokenIndex++;
      }
      continue;
    }
    const multiline = src
      .slice(tokens[declaration.open].start, tokens[declaration.close].end)
      .includes("\n");
    const list = multiline
      ? `{\n${kept.map((s) => `  ${s},`).join("\n")}\n}`
      : `{ ${kept.join(", ")} }`;
    text +=
      src.slice(declaration.start, tokens[declaration.open].start) +
      list +
      src.slice(tokens[declaration.close].end, declaration.end);
    tokenIndex = declaration.tokenEnd + 1;
    afterLastImport = text.length;
    importLineStart = undefined;
  }
  text += emit(tokenIndex, tokens.length);

  if (needed.size > 0) {
    const byModule = new Map();
    for (const [word, local] of needed) {
      const module = DEFAULT_ENTRY[word];
      const specifier = local === word ? word : `${word} as ${local}`;
      byModule.set(module, [...(byModule.get(module) ?? []), specifier]);
    }
    const newline = text.indexOf("\n", afterLastImport);
    const insertAt =
      importLineStart ?? (newline === -1 ? text.length : newline + 1);
    const lines = [...byModule]
      .map(
        ([module, words]) =>
          `import type { ${words.sort().join(", ")} } from "${module}";`,
      )
      .join("\n");
    const before = text.slice(0, insertAt);
    text = `${before}${before === "" || before.endsWith("\n") ? "" : "\n"}${lines}\n${text.slice(insertAt)}`;
  }

  for (const [local, imported] of legacyExports) {
    if (imported === "BasicScope" || imported === "ScopeInterface") {
      const pattern = new RegExp(`\\.(add|remove|clear)\\(`);
      if (pattern.test(src) && mentioned.has(local)) {
        notes.push(
          "Scope is immutable: replace add/remove/clear with union/difference or a new Scope",
        );
        break;
      }
    }
  }
  return { text, notes };
}

const SOURCE = new Set([
  ".ts",
  ".tsx",
  ".mts",
  ".cts",
  ".js",
  ".jsx",
  ".mjs",
  ".cjs",
]);
const SKIP_DIRS = new Set([
  "node_modules",
  "dist",
  ".git",
  "build",
  "coverage",
]);

function* walk(path) {
  const stat = statSync(path);
  if (stat.isDirectory()) {
    for (const entry of readdirSync(path)) {
      if (SKIP_DIRS.has(entry)) continue;
      yield* walk(join(path, entry));
    }
  } else if (SOURCE.has(extname(path)) && !path.endsWith(".d.ts")) {
    yield path;
  }
}

/**
 * Runs `migrateFile` over the paths on the command line when the module at
 * `url` is the program Node started; does nothing when it was imported.
 */
export function runCli(url, migrateFile) {
  if (process.argv[1] === undefined) return;
  const program = realpathSync(process.argv[1]);
  if (url !== pathToFileURL(program).href) return;
  process.exitCode = main(
    basename(program),
    migrateFile,
    process.argv.slice(2),
  );
}

function main(name, migrateFile, argv) {
  const dryRun = argv.includes("--dry-run");
  const paths = argv.filter((arg) => !arg.startsWith("--"));
  if (paths.length === 0) {
    console.error(`usage: ${name} [--dry-run] <file-or-directory>...`);
    return 2;
  }
  let changed = 0;
  for (const root of paths) {
    for (const file of walk(root)) {
      const src = readFileSync(file, "utf8");
      if (!src.includes("@udibo/oauth2")) continue;
      const { text, notes } = migrateFile(src);
      for (const note of notes) console.log(`${file}: ${note}`);
      if (text === src) continue;
      changed++;
      if (!dryRun) writeFileSync(file, text);
      console.log(`${dryRun ? "would rewrite" : "rewrote"} ${file}`);
    }
  }
  console.log(`${changed} file(s) ${dryRun ? "to rewrite" : "rewritten"}`);
  return 0;
}

runCli(import.meta.url, migrate);
