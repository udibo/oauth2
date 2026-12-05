import { spawnSync } from "node:child_process";
import { join } from "node:path";
import { parseArgs } from "node:util";

/**
 * Parses `--target <url>` (a server harness), `--client-target <url>` (a
 * client harness), both (the cross run: the client harness against the
 * server harness) or `--bff-target <url>` alone (a BFF harness), with
 * `--lang <name> [--junit <file>]`; throws on a missing or invalid value.
 */
export function parseCli(argv: string[]): {
  target?: string;
  clientTarget?: string;
  bffTarget?: string;
  mode: "server" | "client" | "cross" | "bff";
  lang: string;
  junit?: string;
} {
  const { values } = parseArgs({
    args: argv,
    options: {
      target: { type: "string" },
      "client-target": { type: "string" },
      "bff-target": { type: "string" },
      lang: { type: "string" },
      junit: { type: "string" },
    },
    strict: true,
  });
  const target = values.target;
  const clientTarget = values["client-target"];
  const bffTarget = values["bff-target"];
  if (!target && !clientTarget && !bffTarget) {
    throw new Error(
      "--target <url>, --client-target <url> or --bff-target <url> is required: the harness URL from its `Listening on` line",
    );
  }
  if (bffTarget && (target || clientTarget)) throw new Error("--bff-target runs alone");
  for (const [flag, value] of [
    ["--target", target],
    ["--client-target", clientTarget],
    ["--bff-target", bffTarget],
  ] as const) {
    if (value !== undefined && !URL.canParse(value)) throw new Error(`${flag} must be a URL`);
  }
  if (!values.lang) throw new Error("--lang <name> is required, such as typescript or rust");
  return {
    ...(target ? { target } : {}),
    ...(clientTarget ? { clientTarget } : {}),
    ...(bffTarget ? { bffTarget } : {}),
    mode: bffTarget ? "bff" : target && clientTarget ? "cross" : target ? "server" : "client",
    lang: values.lang,
    ...(values.junit ? { junit: values.junit } : {}),
  };
}

const PROJECTS = { server: "suite", client: "client", cross: "cross", bff: "bff" } as const;

if (import.meta.main) {
  const options = parseCli(process.argv.slice(2));
  const vitest = join(import.meta.dirname, "..", "node_modules", "vitest", "vitest.mjs");
  const reporters = options.junit
    ? ["--reporter=default", "--reporter=junit", `--outputFile.junit=${options.junit}`]
    : [];
  const result = spawnSync(
    process.execPath,
    [vitest, "run", "--project", PROJECTS[options.mode], ...reporters],
    {
      cwd: join(import.meta.dirname, ".."),
      stdio: "inherit",
      env: {
        ...process.env,
        ...(options.target ? { CONFORMANCE_TARGET: options.target } : {}),
        ...(options.clientTarget ? { CONFORMANCE_CLIENT_TARGET: options.clientTarget } : {}),
        ...(options.bffTarget ? { CONFORMANCE_BFF_TARGET: options.bffTarget } : {}),
        CONFORMANCE_LANG: options.lang,
      },
    },
  );
  process.exit(result.status ?? 1);
}
