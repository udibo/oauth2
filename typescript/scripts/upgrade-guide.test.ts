import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";

const guide = readFileSync(
  new URL("../docs/upgrade-to-1.0.md", import.meta.url),
  "utf8",
);
const RELEASE = /^Released in (\d+\.\d+\.\d+|the next release)\.$/;

function anchor(heading: string): string {
  return heading
    .toLowerCase()
    .replaceAll("`", "")
    .replace(/[^a-z0-9 _-]/g, "")
    .replaceAll(" ", "-");
}

const sections = guide
  .split(/^## /m)
  .slice(1)
  .map((section) => {
    const [heading = "", ...rest] = section.split("\n");
    const release = rest.find((line) => line.trim() !== "") ?? "";
    return { heading, release };
  });

describe("docs/upgrade-to-1.0.md", () => {
  it("opens every section with the release that made the change", () => {
    for (const { heading, release } of sections) {
      expect(release, heading).toMatch(RELEASE);
    }
  });

  it("lists every section in the table, in release order", () => {
    const rows = [
      ...guide.matchAll(/^\| ([^|]+) \| \[(.+)\]\(#([^)]+)\) \|$/gm),
    ];
    expect(rows.map((row) => row[2])).toEqual(
      sections.map(({ heading }) => heading),
    );
    for (const [index, row] of rows.entries()) {
      const section = sections[index];
      expect(row[3]).toBe(anchor(section?.heading ?? ""));
      expect(`Released in ${row[1]?.trim()}.`).toBe(section?.release);
    }
  });
});
