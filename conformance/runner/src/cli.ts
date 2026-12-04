import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { parseArgs } from "node:util";

/** Parses `--target <url> --lang <name> [--junit <file>]`; throws on a missing or invalid value. */
export function parseCli(argv: string[]): { target: string; lang: string; junit?: string } {
  const { values } = parseArgs({
    args: argv,
    options: {
      target: { type: "string" },
      lang: { type: "string" },
      junit: { type: "string" },
    },
    strict: true,
  });
  if (!values.target || !URL.canParse(values.target)) {
    throw new Error("--target <url> is required: the harness URL from its `Listening on` line");
  }
  if (!values.lang) throw new Error("--lang <name> is required, such as typescript or rust");
  return {
    target: values.target,
    lang: values.lang,
    ...(values.junit ? { junit: values.junit } : {}),
  };
}

if (import.meta.main) {
  const options = parseCli(process.argv.slice(2));
  const vitest = join(import.meta.dirname, "..", "node_modules", "vitest", "vitest.mjs");
  const reporters = options.junit
    ? ["--reporter=default", "--reporter=junit", `--outputFile.junit=${options.junit}`]
    : [];
  const result = spawnSync(
    process.execPath,
    [vitest, "run", "--project", "suite", ...reporters],
    {
      cwd: join(import.meta.dirname, ".."),
      stdio: "inherit",
      env: { ...process.env, CONFORMANCE_TARGET: options.target, CONFORMANCE_LANG: options.lang },
    },
  );
  process.exit(result.status ?? 1);
}
