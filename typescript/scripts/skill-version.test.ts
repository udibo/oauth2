import { tmpdir } from "node:os";
import { pathToFileURL } from "node:url";
import {
  mkdtempSync,
  mkdirSync,
  rmSync,
  writeFileSync,
  existsSync,
  readFileSync,
} from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import {
  SKILL_FILE,
  skillAtVersion,
  docsAtVersion,
  prepare,
} from "./skill-version.ts";

const root = new URL("../", import.meta.url);
const skill = readFileSync(new URL(SKILL_FILE, root), "utf8");
const manifest = JSON.parse(
  readFileSync(new URL("package.json", root), "utf8"),
) as {
  version: string;
  bin: Record<string, string>;
  exports: Record<string, { types?: string }>;
};

function checkPins(source: string, version: string, layout: string): void {
  const frontmatter = parse(source.split("---\n")[1]!) as {
    name: string;
    metadata: { version: string; targets: string };
  };
  expect(frontmatter.name).toBe("udibo-oauth2");
  expect(frontmatter.metadata).toMatchObject({
    version,
    targets: `@udibo/oauth2@${version}`,
  });
  expect(source).toContain(
    `npm install --save-exact @udibo/oauth2@${version}\n`,
  );
  const guides = [
    ...source.matchAll(
      /https:\/\/github\.com\/udibo\/oauth2\/blob\/([^/]+)\/(typescript\/)?(docs\/[^)\s]+)/g,
    ),
  ];
  expect(guides.length).toBeGreaterThan(0);
  for (const [, tag, folder, path] of guides) {
    expect(tag).toBe(version);
    expect(folder ?? "").toBe(layout);
    expect(existsSync(fileURLToPath(new URL(path!, root)))).toBe(true);
  }
}

describe("the package skill", () => {
  it("uses the package version, exported integration types and the installed CLI", () => {
    checkPins(skill, manifest.version, "typescript/");
    const subpaths = [...skill.matchAll(/`@udibo\/oauth2\/(.+?)`/g)].map(
      ([, subpath]) => `./${subpath}`,
    );
    expect(subpaths).toContain("./hono/resource-server");
    for (const subpath of subpaths)
      expect(manifest.exports[subpath]?.types).toBeDefined();
    expect(manifest.bin["udibo-oauth2"]).toBeDefined();
    expect(skill).toContain(
      '"auth:dev": "udibo-oauth2 idp dev --config idp.json"',
    );
    expect(skill).toContain("\n```sh\nnpm run auth:dev\n```\n");
  });

  it("updates the complete skill for a release and can safely repeat preparation", () => {
    const release = "1.2.3";
    const next = skillAtVersion(skill, release);
    checkPins(next, release, "typescript/");
    expect(skillAtVersion(next, release)).toBe(next);
    expect(() => skillAtVersion(skill, "")).toThrow(
      "Expected a package release version",
    );
  });
});

it("moves stale npm installs independently of the previous skill pin", () => {
  const sample =
    "npm i @udibo/oauth2@0.1.0 @udibo/oauth2@latest foo@0.1.0 @udibo/oauth2@0.1.0-rc.1";
  expect(docsAtVersion(sample, "1.2.3")).toBe(sample.replace("0.1.0", "1.2.3"));
});

it("prepares nested guides and the generated corpus in the same release", () => {
  const dir = mkdtempSync(tmpdir() + "/skill-");
  try {
    const base = pathToFileURL(dir + "/");
    for (const path of ["docs/guides", "skills/udibo-oauth2"])
      mkdirSync(new URL(path, base), { recursive: true });
    writeFileSync(new URL(SKILL_FILE, base), skill);
    writeFileSync(
      new URL("llms.txt", base),
      "# Example\n\n## Docs\n\n- [Test](docs/guides/example.md)\n",
    );
    const example =
      "Previously @udibo/oauth2@0.1.0\nnpm install @udibo/oauth2@0.1.0 jsr:@udibo/oauth2@0.1.0";
    for (const file of ["README.md", "docs/guides/example.md"])
      writeFileSync(new URL(file, base), example);
    prepare(base, "1.2.3");
    for (const file of ["README.md", "llms-full.txt"])
      expect(readFileSync(new URL(file, base), "utf8")).toContain(
        example.replace(
          "install @udibo/oauth2@0.1.0",
          "install @udibo/oauth2@1.2.3",
        ),
      );
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
