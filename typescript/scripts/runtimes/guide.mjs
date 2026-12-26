// Run only on trusted guide text. The shell commands come directly from it.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "@playwright/test";
import { installEnv, versions } from "./versions.mjs";
import { project } from "./process.mjs";

const guide = process.argv[2];
assert(["deno", "bun", "cloudflare-workers"].includes(guide));
const markdown = await readFile(
  new URL("../../docs/guides/" + guide + ".md", import.meta.url),
  "utf8",
);
const blocks = [...markdown.matchAll(/^```(\w+)\n([\s\S]*?)\n```$/gm)];
assert.deepEqual(
  blocks.map((b) => b[1]),
  ["sh", "json", "sh", "js", "sh", "js", "sh"],
);
const [setup, config, idp, api, serveApi, app, serveApp] = blocks.map(
  (b) => b[2],
);
if (guide === "cloudflare-workers") {
  assert(setup.split(/\s+/).includes("wrangler@" + versions.wrangler));
}
const base = "http://127.0.0.1:";
async function waitFor(port, status) {
  for (let i = 0; i < 300; i++) {
    const r = await fetch(base + port, {
      signal: AbortSignal.timeout(2000),
    }).catch(() => null);
    if (r) {
      await r.body?.cancel();
      assert.equal(r.status, status, port);
      return;
    }
    await delay(100);
  }
  throw new Error("No server at " + port);
}
await project(async (cwd, start) => {
  execFileSync("sh", ["-ec", setup], {
    cwd,
    env: installEnv,
    stdio: "inherit",
  });
  const manifest = JSON.parse(
    await readFile(
      join(cwd, "node_modules/@udibo/oauth2/package.json"),
      "utf8",
    ),
  );
  console.log("Testing", guide, manifest.name, manifest.version);
  for (const [name, source] of [
    ["idp.json", config],
    ["api/index.mjs", api],
    ["app/index.mjs", app],
  ]) {
    assert(markdown.includes("Save as `" + name + "`"));
    await writeFile(join(cwd, name), source);
  }
  const servers = [];
  for (const [command, url, status] of [
    [idp, "9000/.well-known/openid-configuration", 200],
    [serveApi, "3200/orders", 401],
    [serveApp, "3100/", 200],
  ]) {
    const server = start("sh", ["-ec", command]);
    servers.push(server);
    const port = url.split("/")[0];
    // Require a banner from our child for the exact port before contacting it.
    await server.ready(
      new RegExp(
        "(?:Listening on|Started server:|Ready on) http://(?:127[.]0[.]0[.]1|localhost):" +
          port +
          "(?![0-9])",
      ),
    );
    await waitFor(url, status);
    server.running();
  }
  await using browser = await chromium.launch({
    executablePath: process.env.CHROMIUM_PATH,
  });
  const page = await browser.newPage();
  page.setDefaultTimeout(15000);
  await page.goto(base + "3100/");
  await page.getByText("Sign in").click();
  await page.getByLabel("Username").fill("alice@example.com");
  await page.getByLabel("Password").fill("password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL(base + "3100/account");
  // The initially issued access token must have expired before proxying.
  await delay((JSON.parse(config).accessTokenLifetime + 1) * 1000);
  const orders = page.waitForResponse(base + "3100/api/orders");
  await page.getByText("Orders").click();
  const response = await orders;
  assert.equal(response.status(), 200, await response.text());
  assert.deepEqual(await response.json(), {
    client: "web-app",
    user: "user-alice",
  });
  await page.getByText("Sign out").click();
  await page.waitForURL(base + "3100/");
  await page.goto(base + "3100/account");
  assert.equal(page.url(), base + "3100/");
  assert.equal(
    (
      await page.request.get(base + "3100/api/orders", {
        headers: { "X-CSRF": "1" },
      })
    ).status(),
    401,
  );
  for (const server of servers) server.running();
  console.log("PASS", guide);
});
