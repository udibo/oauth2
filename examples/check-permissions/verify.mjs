import assert from "node:assert/strict";
import { execFile } from "node:child_process";
import { mkdirSync, realpathSync, writeFileSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { promisify } from "node:util";

import { checkGuide, checkLock, checkVersion, lesson, projects, read, region } from "./check.mjs";

const execute = promisify(execFile);
const [, , phase, directory, site] = process.argv;
if (!["install", "run"].includes(phase) || !directory) {
  throw new Error("Usage: node verify.mjs <install|run> <clean-directory> [site-export]");
}

const root = resolve(directory);
if (phase === "install") mkdirSync(root);
assert(!realpathSync(root).startsWith(resolve(lesson, "../..") + sep), "Use a directory outside the checkout");

const env = {
  ...process.env,
  NODE_PATH: "",
  NODE_OPTIONS: "",
  PYTHONPATH: "",
  GOWORK: "off",
  GOFLAGS: "",
  GOTOOLCHAIN: "local",
  GOMODCACHE: join(root, "modules"),
  GOPROXY: phase === "install" ? "https://proxy.golang.org" : "off",
  GOTELEMETRY: "off",
};
const venv = ".venv/bin/python";
const cases = read(join(lesson, "cases.json"));
const fixture = JSON.parse(cases);
const expected = fixture.cases.flatMap(({ expected }) => expected).join("\n");

for (const [slug, { name, source, files }] of Object.entries(projects)) {
  checkGuide(slug);
  const cwd = join(root, slug);
  const run = async (cmd, ...args) => (await execute(cmd, args, { cwd, env })).stdout;
  if (phase === "install") mkdirSync(cwd);
  for (const path of [source, ...files, "README.md", "cases.json"]) {
    const canonical = path === "cases.json" ? cases : read(join(lesson, slug, path));
    const contents = site ? read(join(site, slug, path)) : canonical;
    if (path === files[0]) checkVersion(slug, contents, fixture.versions[slug]);
    if (path === "package-lock.json") checkLock(contents, fixture.versions.typescript);
    assert.equal(contents, canonical, `${name}: download differs from ${slug}/${path}`);
    if (phase === "install") writeFileSync(join(cwd, path), contents);
    else assert.equal(read(join(cwd, path)), contents, `${name}: reinstall after changing ${path}`);
  }

  if (phase === "install") {
    if (slug === "typescript") await run("npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund");
    if (slug === "python") {
      await run("python3", "-I", "-m", "venv", ".venv");
      await run(venv, "-I", "-m", "pip", "install", "--only-binary=:all:", "-r", "requirements.txt");
    }
    if (slug === "go") await run("go", "mod", "download");
    console.log(`${name} installed in ${cwd}`);
    continue;
  }

  if (slug === "typescript") await run("node_modules/.bin/tsc", "--noEmit");
  async function replay(label, want = expected) {
    let output;
    if (slug === "typescript") {
      output = await run(process.execPath, "--permission", "--allow-fs-read=.", source);
    }
    if (slug === "python") output = await run(venv, "-I", source);
    if (slug === "go") output = await run("go", "run", "-mod=readonly", ".");
    assert.equal(output.trimEnd(), want, `${name}: unexpected ${label} output`);
    if (want === expected) console.log(`${name} ${label}\n${output.trimEnd()}`);
  }

  await replay(site ? "download" : "project");
  if (site) {
    const file = join(cwd, source);
    const original = read(file);
    const tab = read(join(site, slug + ".tab"));
    const { code } = region(original, file);
    assert.equal(tab, code, `${name}: tab differs from download`);
    try {
      writeFileSync(file, original.replace(code, () => tab));
      await replay("tab");
    } finally {
      writeFileSync(file, original);
    }
  }

  // A misspelled result key can look exactly like a denial in Go and JavaScript.
  const reverse = {
    status: 200,
    results: { "posts:write": false, "posts:delete": true },
    expected: [`${fixture.post.id} write: denied`, `${fixture.post.id} delete: allowed`],
  };
  const input = join(cwd, "cases.json");
  try {
    writeFileSync(input, JSON.stringify({ ...fixture, cases: [reverse] }));
    await replay("reversed decisions", reverse.expected.join("\n"));
  } finally {
    writeFileSync(input, cases);
  }
}
