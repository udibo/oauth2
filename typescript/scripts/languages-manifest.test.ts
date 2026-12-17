import { existsSync, readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

interface Language {
  slug: string;
  name: string;
  status: string;
  directory: string;
  fences: string[];
  releaseTag: string | null;
  install: string | null;
  package: string | null;
  apiReference: string | null;
}

interface Manifest {
  guides: string[];
  languages: Language[];
}

const root = new URL("../../", import.meta.url);
const manifest = JSON.parse(
  readFileSync(new URL("docs/languages.json", root), "utf8"),
) as Manifest;
const exists = (path: string): boolean => existsSync(new URL(path, root));

const SAMPLE = /^<!-- sample: ([a-z0-9-]+) -->$/;

/** The `llms.txt` sections the documentation site turns into pages. */
const PUBLISHED_SECTIONS = ["Docs", "Examples", "Starter templates"];

/** The text of an `llms.txt` under the sections the site publishes. */
function publishedSections(index: string): string {
  return index
    .split(/^## /m)
    .slice(1)
    .filter((section) =>
      PUBLISHED_SECTIONS.includes(section.split("\n", 1)[0]!.trim()),
    )
    .join("\n");
}

/** Each named sample in a language's guides, with the fence language under it. */
function namedSamples(directory: string): Map<string, string[]> {
  const found = new Map<string, string[]>();
  for (const guide of manifest.guides) {
    const path = `${directory}/docs/${guide}.md`;
    if (!exists(path)) continue;
    const lines = readFileSync(new URL(path, root), "utf8").split("\n");
    lines.forEach((line, index) => {
      const name = SAMPLE.exec(line)?.[1];
      if (!name) return;
      let next = index + 1;
      while (lines[next]?.startsWith("<!--")) next += 1;
      const fence = /^```([^\s,]*)/.exec(lines[next] ?? "")?.[1] ?? "";
      found.set(name, [...(found.get(name) ?? []), fence]);
    });
  }
  return found;
}

describe("docs/languages.json", () => {
  it("gives every language a unique lowercase slug and its own fence names", () => {
    const slugs = manifest.languages.map(({ slug }) => slug);
    expect(new Set(slugs).size).toBe(slugs.length);
    for (const slug of slugs) expect(slug).toMatch(/^[a-z]+$/);
    const fences = manifest.languages.flatMap(({ fences }) => fences);
    expect(new Set(fences).size).toBe(fences.length);
  });

  it("uses only the statuses the documentation site understands", () => {
    for (const { status } of manifest.languages) {
      expect(["parity", "preview", "unreleased"]).toContain(status);
    }
  });

  it("points every language at a directory with a README and docs", () => {
    for (const { directory } of manifest.languages) {
      expect(exists(`${directory}/README.md`), directory).toBe(true);
      expect(exists(`${directory}/docs/`), directory).toBe(true);
    }
  });

  it("lists every guide a released language has in its llms.txt, which the documentation site publishes from", () => {
    for (const { slug, status, directory } of manifest.languages) {
      if (status === "unreleased") continue;
      const index = readFileSync(
        new URL(`${directory}/llms.txt`, root),
        "utf8",
      );
      const published = publishedSections(index);
      for (const guide of manifest.guides) {
        const path = `docs/${guide}.md`;
        if (!exists(`${directory}/${path}`)) continue;
        expect(
          published,
          `${slug} has ${path} but its llms.txt never links it under ${PUBLISHED_SECTIONS.join(", ")}`,
        ).toContain(`(${path})`);
      }
    }
  });

  it("gives every page a released language's llms.txt publishes a one-line summary, which the site uses as its description", () => {
    for (const { slug, status, directory } of manifest.languages) {
      if (status === "unreleased") continue;
      const index = readFileSync(
        new URL(`${directory}/llms.txt`, root),
        "utf8",
      );
      const bare = publishedSections(index)
        .split("\n")
        .filter((line) => /^- \[[^\]]+\]\([^)]+\)\s*$/.test(line));
      expect(bare, `${slug} lists pages without a summary`).toStrictEqual([]);
    }
  });

  it("gives every released language a release tag, install line and package", () => {
    for (const language of manifest.languages) {
      if (language.status === "unreleased") continue;
      expect(language.releaseTag, language.slug).toBeTruthy();
      expect(() => new RegExp(language.releaseTag!)).not.toThrow();
      expect(language.install, language.slug).toBeTruthy();
      expect(language.package, language.slug).toMatch(/^https:\/\//);
      expect(language.apiReference, language.slug).toMatch(/^https:\/\//);
    }
  });

  it("lists only shared guides that a language at parity has", () => {
    const atParity = manifest.languages.filter(
      ({ status }) => status === "parity",
    );
    for (const guide of manifest.guides) {
      const holders = atParity.filter(({ directory }) =>
        exists(`${directory}/docs/${guide}.md`),
      );
      expect(holders.length, guide).toBeGreaterThan(0);
    }
  });

  it("names each guide the same way in every language that has it", () => {
    const shared = new Set(manifest.guides);
    const renamed: Record<string, string> = {
      "become-an-oauth-provider": "guides/host-an-authorization-server",
      "trigger-points": "extension-points",
      "migrate-from-another-provider": "guides/migrate-passwords",
    };
    for (const { directory } of manifest.languages) {
      for (const [old, current] of Object.entries(renamed)) {
        expect(shared.has(current)).toBe(true);
        expect(exists(`${directory}/docs/${old}.md`), directory).toBe(false);
        expect(exists(`${directory}/docs/guides/${old}.md`), directory).toBe(
          false,
        );
      }
    }
  });

  it("names each shared sample once in every released language, right above that language's own fence", () => {
    const released = manifest.languages.filter(
      ({ status }) => status !== "unreleased",
    );
    const samples = released.map((language) => ({
      language,
      found: namedSamples(language.directory),
    }));
    const names = new Set(samples.flatMap(({ found }) => [...found.keys()]));
    expect(names.size).toBeGreaterThan(0);
    for (const { language, found } of samples) {
      for (const name of names) {
        const fences = found.get(name) ?? [];
        expect(fences, `${language.slug} sample ${name}`).toHaveLength(1);
        expect(language.fences, `${language.slug} sample ${name}`).toContain(
          fences[0],
        );
      }
    }
  });
});
