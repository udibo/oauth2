// Run only on trusted guide text. The shell commands come directly from it.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { copyFile, mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { chromium } from "@playwright/test";
import { installEnv, versions } from "./versions.mjs";
import { project } from "./process.mjs";

const guide = process.argv[2];
const next = guide === "nextjs";
const edge = next && process.argv[3] === "edge";
const workers = guide === "cloudflare-workers";
assert(["deno", "bun", "cloudflare-workers", "nextjs"].includes(guide));
const markdown = await readFile(
  new URL("../../docs/guides/" + guide + ".md", import.meta.url),
  "utf8",
);
const section = next
  ? markdown.split("## Run the full app in a browser\n")[1]
  : markdown;
const block = "^```\\w+\\n([\\s\\S]*?)\\n```$";
const saved = [
  ...section.matchAll(new RegExp("^Save as `(.+?)`[^]*?" + block, "gm")),
].map(([, name, source]) => [name, source]);
const commands = [...section.matchAll(/^```sh\n([\s\S]*?)\n```$/gm)];
// Every block is either a saved file or a command, so none goes untested.
assert.equal(
  [...section.matchAll(new RegExp(block, "gm"))].length,
  saved.length + commands.length,
);
assert.equal(commands.length, next ? 5 : 4);
const [setup, idp, serveApi, serveApp, serveEdge] = commands.map((b) => b[1]);
const config = saved.find(([name]) => name === "idp.json")[1];
if (workers) {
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
  for (const [name, source] of saved) await writeFile(join(cwd, name), source);
  if (next) {
    // Use the guide's real Next.js and OAuth2 declarations, with the repo's
    // compiler and React types outside the consumer project.
    const config = {
      compilerOptions: {
        allowJs: true,
        checkJs: true,
        strict: true,
        noEmit: true,
        skipLibCheck: true,
        module: "preserve",
        jsx: "react-jsx",
        typeRoots: [resolve("node_modules/@types")],
        types: ["node", "react", "react-dom"],
        paths: {
          react: [resolve("node_modules/@types/react/index.d.ts")],
          "react/*": [resolve("node_modules/@types/react/*")],
        },
      },
      include: ["app/**/*.js", "node_modules/next/types/global.d.ts"],
    };
    await writeFile(join(cwd, "tsconfig.guide.json"), JSON.stringify(config));
    execFileSync(
      process.execPath,
      [resolve("node_modules/typescript/bin/tsc"), "-p", "tsconfig.guide.json"],
      { cwd, stdio: "inherit" },
    );
  }
  if (workers) {
    for (const file of ["index.mjs", "sessions.mjs", "wrangler.json"]) {
      assert(markdown.includes("examples/cloudflare-workers/" + file));
      await copyFile(
        "examples/cloudflare-workers/" + file,
        join(cwd, "app", file),
      );
    }
    await testObjects(cwd, start);
  }
  if (edge) {
    assert(markdown.includes("examples/nextjs/middleware.js"));
    await copyFile("examples/nextjs/middleware.js", join(cwd, "middleware.js"));
    // Execute the route setup from the first run before adding middleware.
    execFileSync("sh", ["-ec", serveApp.slice(0, serveApp.lastIndexOf("\n"))], {
      cwd,
    });
  }
  const servers = [];
  for (const [command, url, status] of [
    [idp, "9000/.well-known/openid-configuration", 200],
    [serveApi, "3200/orders", 401],
    [edge ? serveEdge : serveApp, "3100/", 200],
  ]) {
    const server = start("sh", ["-ec", command]);
    servers.push(server);
    const port = url.split("/")[0];
    // Require a banner from our child for the exact port before contacting it.
    await server.ready(
      new RegExp(
        "(?:Listening on|Started server:|Ready on|Local:)\\s+http://(?:127[.]0[.]0[.]1|localhost):" +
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
  let pageRuntime;
  page.on("response", (response) => {
    if (response.url() === base + "3100/account" && response.status() === 200)
      pageRuntime = response.headers()["x-orders-runtime"];
  });
  await page.goto(base + "3100/");
  await page.getByText("Sign in").click();
  await page.getByLabel("Username").fill("alice@example.com");
  await page.getByLabel("Password").fill("password");
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await page.waitForURL(base + "3100/account");
  // The initially issued access token must have expired before proxying.
  await delay((JSON.parse(config).accessTokenLifetime + 1) * 1000);
  if (workers) {
    // Both requests need fresh credentials. The store test counts exchanges,
    // while this checks both callers get a response from the real local API.
    const statuses = await page.evaluate(async () => {
      const order = async () => {
        const response = await fetch("/api/orders", {
          headers: { "X-CSRF": "1" },
        });
        await response.text();
        return response.status;
      };
      return Promise.all([order(), order()]);
    });
    assert.deepEqual(statuses, [200, 200]);
  }
  if (next) {
    assert.equal(await page.locator("h1").textContent(), "Alice Example");
    await page.getByLabel("Note").fill("tea");
    const posted = page.waitForRequest(
      (request) => request.method() === "POST",
    );
    await page.getByRole("button", { name: "Save" }).click();
    await page.getByText("Saved for user-alice: tea").waitFor();
    // With the middleware, a signed-out visitor never reaches the action.
    if (!edge) await callSignedOut(await posted);
  }
  const orders = page.waitForResponse(base + "3100/api/orders");
  await page.getByText("Orders").click();
  const response = await orders;
  if (next) {
    assert.equal(pageRuntime, edge ? "edge-runtime" : undefined);
    assert.equal(response.headers()["x-orders-runtime"], pageRuntime);
  }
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
  console.log("PASS", guide, edge ? "edge" : "");
});

async function callSignedOut(action) {
  const headers = { ...action.headers(), origin: new URL(action.url()).origin };
  delete headers.cookie;
  const response = await fetch(action.url(), {
    method: "POST",
    headers,
    body: action.postDataBuffer(),
    redirect: "manual",
  });
  assert.match(response.headers.get("x-action-redirect") ?? "", /^\/;/);
  assert(!(await response.text()).includes("Saved for"));
}

async function testObjects(cwd, start) {
  const dir = join(cwd, "contract");
  await mkdir(dir);
  for (const file of ["sessions.mjs", "wrangler.json"])
    await copyFile(join(cwd, "app", file), join(dir, file));
  await copyFile("scripts/runtimes/objects.mjs", join(dir, "index.mjs"));
  await copyFile(
    "scripts/runtimes/objects.vitest.mjs",
    join(dir, "sessions.test.mjs"),
  );
  execFileSync(
    "npm",
    ["install", "--ignore-scripts", "--no-audit", "--save-dev", "vitest@5.1.2"],
    { cwd, env: installEnv },
  );
  const key = crypto.randomUUID();
  await writeFile(join(dir, ".dev.vars"), "TEST_KEY=" + key, { mode: 0o600 });
  const worker = start(
    join(cwd, "node_modules/.bin/wrangler"),
    ["dev", "--local", "--port", "0", "--show-interactive-dev-session=false"],
    { cwd: dir },
  );
  const url = await worker.ready(/Ready on (http:\/\/[^\s]+)/);
  execFileSync(join(cwd, "node_modules/.bin/vitest"), ["run"], {
    cwd: dir,
    env: { ...process.env, TEST_KEY: key, TEST_URL: url },
    stdio: "inherit",
  });
  worker.running();
}
