import { readdirSync, readFileSync, writeFileSync } from "node:fs";

import { fileURLToPath } from "node:url";
import { render } from "./llms.ts";
import { isMain } from "./_main.ts";

/** Package-relative path shared by release preparation and the packed consumer check. */
export const SKILL_FILE = "skills/udibo-oauth2/SKILL.md";

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/** Update the skill's own version, exact npm pins and guide links for the release being packed. */
export function skillAtVersion(source: string, version: string): string {
  if (!/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    throw new Error("Expected a package release version");
  }
  const field = /^  version: "([^"]+)"$/m;
  const previous = source.match(field)?.[1];
  if (!previous) throw new Error("Missing skill version");
  return source
    .replace(field, `  version: "${version}"`)
    .replaceAll(`@udibo/oauth2@${previous}`, `@udibo/oauth2@${version}`)
    .replaceAll(
      new RegExp(
        `/udibo/oauth2/blob/${escapeRegExp(previous)}/(?:typescript/)?`,
        "g",
      ),
      `/udibo/oauth2/blob/${version}/typescript/`,
    );
}

/** Keep exact install examples current without narrowing ranges or changing dist-tags. */
export function docsAtVersion(source: string, version: string): string {
  return source.replace(
    /\b(?:npm (?:install|i)|pnpm add|yarn add) [^`\n]*/g,
    (command) =>
      command.replace(
        /(?<=\s)@udibo\/oauth2@\d+\.\d+\.\d+(?=\s|$)/g,
        `@udibo/oauth2@${version}`,
      ),
  );
}

/** Prepare the skill, consumer docs and derived corpus together. */
export function prepare(root: URL, version: string): void {
  const file = new URL(SKILL_FILE, root);
  writeFileSync(file, skillAtVersion(readFileSync(file, "utf8"), version));

  const docs = readdirSync(new URL("docs/", root), {
    recursive: true,
    encoding: "utf8",
  })
    .filter((name) => name.endsWith(".md"))
    .map((name) => "docs/" + name);
  for (const name of ["README.md", ...docs]) {
    const path = new URL(name, root);
    const original = readFileSync(path, "utf8");
    const updated = docsAtVersion(original, version);
    if (updated !== original) writeFileSync(path, updated);
  }
  const index = readFileSync(new URL("llms.txt", root), "utf8");
  writeFileSync(
    new URL("llms-full.txt", root),
    render(fileURLToPath(root), index),
  );
}

if (isMain(import.meta.url))
  prepare(new URL("../", import.meta.url), process.argv[2] ?? "");
