// Run from typescript/ after pnpm build. No registry or deployment credentials.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFile, readFile, readdir, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { project } from "./process.mjs";
import { installEnv, versions } from "./versions.mjs";

const tool = process.argv[2];
assert(Object.hasOwn(versions, tool));
const root = process.cwd();

await project(async (cwd, start) => {
  const run = (command, args, dir = cwd) =>
    execFileSync(command, args, {
      cwd: dir,
      env: command === "npm" ? installEnv : process.env,
      stdio: "inherit",
      timeout: 240000,
    });
  run("pnpm", ["pack", "--pack-destination", cwd], root);
  const [tarball] = (await readdir(cwd)).filter((file) =>
    file.endsWith(".tgz"),
  );
  await writeFile(
    join(cwd, "package.json"),
    '{"private":true,"type":"module"}',
  );
  const peers =
    tool === "wrangler" ? ["hono"] : ["hono", "react", "react-dom", "vitest"];
  peers.push("@simplewebauthn/server");
  const pins = await Promise.all(
    peers.map(async (name) => {
      const pkg = JSON.parse(
        await readFile("node_modules/" + name + "/package.json", "utf8"),
      );
      return name + "@" + pkg.version;
    }),
  );
  run("npm", [
    "install",
    "--ignore-scripts",
    "--no-audit",
    "--no-fund",
    (tool === "bun" ? "@oven/bun-linux-x64" : tool) + "@" + versions[tool],
    ...pins,
    join(cwd, tarball),
  ]);
  const binary =
    tool === "bun"
      ? join(cwd, "node_modules/@oven/bun-linux-x64/bin/bun")
      : join(cwd, "node_modules/.bin", tool);
  run(binary, ["--version"]);
  await copyFile("scripts/runtimes/probe.mjs", join(cwd, "probe.mjs"));
  if (tool === "wrangler") {
    for (const flags of [
      ["no_nodejs_compat", "no_nodejs_compat_v2"],
      ["nodejs_compat"],
    ]) {
      console.log("Testing", flags);
      const worker = start(binary, [
        "dev",
        "probe.mjs",
        "--local",
        "--port",
        "0",
        "--compatibility-date",
        "2026-12-17",
        "--show-interactive-dev-session=false",
        "--compatibility-flags=fetch_redirect_error",
        ...flags.map((flag) => "--compatibility-flags=" + flag),
      ]);
      const url = await worker.ready(/Ready on (http:\/\/[^\s]+)/);
      const response = await fetch(url, { signal: AbortSignal.timeout(30000) });
      assert.equal(response.status, 200);
      assert.equal(await response.text(), "passed");
    }
  } else {
    const args =
      tool === "deno" ? ["run", "-A", "--node-modules-dir=manual"] : [];
    await copyFile("scripts/npm-smoke/main.mjs", join(cwd, "imports.mjs"));
    await writeFile(
      join(cwd, "run.mjs"),
      'import "./imports.mjs"; import {probe} from "./probe.mjs"; await probe();',
    );
    run(binary, [...args, "run.mjs"]);
    const harness = start(binary, [...args, "conformance/harness.ts"], {
      cwd: root,
    });
    const target = await harness.ready(/Listening on (http:\/\/\S+)/);
    run(
      "pnpm",
      ["conformance", "--target", target, "--lang", "typescript"],
      resolve("../conformance/runner"),
    );
  }
  console.log("PASS", tool);
});
