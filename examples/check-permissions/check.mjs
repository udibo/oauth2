import { readFileSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";

export const lesson = import.meta.dirname;
export const projects = {
  typescript: {
    name: "TypeScript",
    source: "main.ts",
    fence: "ts",
    pin: /"@udibo\/oauth2":\s*"([^"]+)"/,
    files: ["package.json", "package-lock.json", "tsconfig.json"],
  },
  python: {
    name: "Python",
    source: "main.py",
    fence: "python",
    pin: /^udibo-oauth2==(.+)$/m,
    files: ["requirements.txt"],
  },
  go: {
    name: "Go",
    source: "main.go",
    fence: "go",
    pin: /github\.com\/udibo\/oauth2\/go\s+v(\S+)/,
    files: ["go.mod", "go.sum", "fixture.go"],
  },
};

const marker = "<!-- sample: check-permissions -->";

export function read(file) {
  return readFileSync(file, "utf8").replaceAll("\r\n", "\n");
}

function lineAt(text, offset) {
  return text.slice(0, offset).split("\n").length;
}

export function checkVersion(slug, contents, expected) {
  const { name, files, pin } = projects[slug];
  const actual = pin.exec(contents);
  if (!actual || actual[1] !== expected) {
    const line = lineAt(contents, actual?.index ?? 0);
    throw new Error(`${name} ${files[0]}:${line}: expected ${expected}, got ${actual?.[1] ?? "no exact pin"}`);
  }
}

export function checkLock(contents, expected) {
  const { packages } = JSON.parse(contents);
  const root = packages[""].dependencies["@udibo/oauth2"];
  const installed = packages["node_modules/@udibo/oauth2"].version;
  for (const [value, key] of [[root, '"@udibo/oauth2"'], [installed, '"node_modules/@udibo/oauth2"']]) {
    if (value !== expected) {
      const position = contents.indexOf(JSON.stringify(value), contents.indexOf(key));
      throw new Error(`TypeScript package-lock.json:${lineAt(contents, position)}: expected ${expected}, got ${value}`);
    }
  }
}

export function region(source, file) {
  const parts = [...source.matchAll(/^(?:#|\/\/) region check-permissions\n+([\s\S]+?)\n+(?:#|\/\/) endregion$/dgm)];
  if (parts.length !== 1) throw new Error(`${file}: expected one check-permissions region`);
  const code = parts[0][1];
  return { code, line: lineAt(source, parts[0].indices[1][0]) };
}

export function checkGuide(slug, { write = false, root = lesson } = {}) {
  const { name, source, fence } = projects[slug];
  const file = join(root, slug, source);
  const guide = resolve(root, "../..", slug, "docs/guides/use-udibo.md");
  const markdown = read(guide);
  const sample = region(read(file), file);
  const parts = markdown.split(marker);
  if (parts.length !== 2) throw new Error(`${name} ${guide}: expected one ${marker}`);
  const block = /^(?:\n|<!--[^\n]*-->)*```(\w+)[^\n]*\n([\s\S]*?)\n```/d.exec(parts[1]);
  if (block?.index !== 0 || block[1] !== fence) {
    throw new Error(`${name} ${guide}:${lineAt(markdown, parts[0].length)}: expected a ${fence} fence`);
  }
  const actual = block[2];
  const start = parts[0].length + marker.length + block.indices[2][0];
  if (actual === sample.code) return;
  if (write) {
    writeFileSync(guide, markdown.slice(0, start) + sample.code + markdown.slice(start + actual.length));
    return;
  }
  const want = sample.code.split("\n");
  const got = actual.split("\n");
  let i = 0;
  while (want[i] === got[i]) i++;
  throw new Error(
    `${name} ${guide}:${lineAt(markdown, start) + i}: differs from ${file}:${sample.line + i}\n` +
    `expected ${want[i] ?? "<end>"}\nreceived ${got[i] ?? "<end>"}`,
  );
}

if (import.meta.main) {
  const { versions } = JSON.parse(read(join(lesson, "cases.json")));
  checkLock(read(join(lesson, "typescript/package-lock.json")), versions.typescript);
  for (const slug of Object.keys(projects)) {
    checkVersion(slug, read(join(lesson, slug, projects[slug].files[0])), versions[slug]);
    checkGuide(slug, { write: process.argv.includes("--write") });
  }
}
