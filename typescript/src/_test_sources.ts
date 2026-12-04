import { readdir, readFile } from "node:fs/promises";
import { join, relative } from "node:path";

const SOURCE_ROOT = import.meta.dirname;

/** One non-comment line of published library source. */
export interface SourceLine {
  /** Path relative to `src/`, with forward slashes. */
  path: string;
  /** One-based line number. */
  line: number;
  text: string;
}

async function walk(dir: string): Promise<string[]> {
  const files: string[] = [];
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) files.push(...(await walk(path)));
    else if (
      /\.tsx?$/.test(entry.name) &&
      !/\.test\.tsx?$/.test(entry.name) &&
      !entry.name.startsWith("_test_")
    ) {
      files.push(path);
    }
  }
  return files;
}

function isComment(text: string): boolean {
  const trimmed = text.trimStart();
  return (
    trimmed.startsWith("*") ||
    trimmed.startsWith("/*") ||
    trimmed.startsWith("//")
  );
}

/**
 * The library source lines under `src/` that match `pattern`, skipping tests,
 * test helpers, comment lines and the paths `exempt` returns true for.
 */
export async function librarySourceMatches(
  pattern: RegExp,
  exempt: (path: string) => boolean,
): Promise<string[]> {
  const matches: string[] = [];
  for (const file of await walk(SOURCE_ROOT)) {
    const path = relative(SOURCE_ROOT, file).replaceAll("\\", "/");
    if (exempt(path)) continue;
    const lines = (await readFile(file, "utf8")).split("\n");
    lines.forEach((text, index) => {
      if (pattern.test(text) && !isComment(text)) {
        matches.push(`${path}:${index + 1}: ${text.trim()}`);
      }
    });
  }
  return matches;
}
