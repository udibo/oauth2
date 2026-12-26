import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";

// These checks run on Linux. Stop the entire process group, including
// npx, Wrangler's workerd child and any shell that launched them.
function stop(pid) {
  try {
    process.kill(-pid, "SIGTERM");
  } catch (error) {
    if (error.code !== "ESRCH") throw error;
  }
}

export async function project(test) {
  const cwd = await mkdtemp(join(tmpdir(), "oauth2-runtime-"));
  const children = [];
  function start(command, args, options = {}) {
    const child = spawn(command, args, {
      cwd,
      detached: true,
      stdio: ["ignore", "pipe", "pipe"],
      ...options,
    });
    children.push(child);
    let output = "";
    // The IdP prints a local administration token. Keep banners out of CI logs.
    for (const stream of [child.stdout, child.stderr]) {
      stream.on("data", (data) => {
        output = (output + data).slice(-8192);
      });
    }
    function running() {
      if (child.exitCode !== null || child.signalCode) {
        throw new Error(command + " exited before the check completed");
      }
    }
    async function ready(pattern) {
      for (let i = 0; i < 600; i++) {
        running();
        const match = pattern.exec(output);
        if (match) return match[1];
        await delay(100);
      }
      throw new Error(command + " did not report " + pattern);
    }
    return { ready, running };
  }
  try {
    await test(cwd, start);
  } finally {
    for (const child of children) stop(child.pid);
    await rm(cwd, { recursive: true, force: true });
  }
}
