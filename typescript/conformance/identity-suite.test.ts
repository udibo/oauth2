import { spawn } from "node:child_process";
import { expect, it } from "vitest";
import { startIdentityHarness } from "./identity-harness.ts";

const runner = new URL("../../conformance/runner/", import.meta.url);

it.skipIf(process.env.UDIBO_SHARED_SUITES !== "1")(
  "passes the shared identity suite served from this process",
  async () => {
    const harness = await startIdentityHarness();
    try {
      const code = await new Promise<number | null>((resolve, reject) => {
        const child = spawn(
          process.execPath,
          [
            "src/cli.ts",
            "--identity-target",
            harness.url,
            "--lang",
            "typescript",
          ],
          { cwd: runner, stdio: "inherit" },
        );
        child.on("error", reject);
        child.on("exit", resolve);
      });
      expect(code).toBe(0);
    } finally {
      await harness.close();
    }
  },
  300_000,
);
