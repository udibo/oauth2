import { writeFileSync } from "node:fs";
import { parseArgs } from "node:util";

import { newSide, planRun, runPlan, untriaged, type Diff } from "./differential.ts";
import { loadLedger } from "./ledger.ts";

/**
 * `node src/differential-cli.ts --left <url> --right <url> [--left-name typescript] [--right-name rust]
 * [--seed <n>] [--runs <n>] [--steps <n>] [--report <file>]`: runs generated request sequences against two
 * server harnesses and exits 1 when they answer differently in a way `expected-failures/differential.json`
 * does not list.
 */
export function parseDifferentialCli(argv: string[]): {
  left: string;
  right: string;
  leftName: string;
  rightName: string;
  seed: number;
  runs: number;
  steps: number;
  report?: string;
} {
  const { values } = parseArgs({
    args: argv,
    options: {
      left: { type: "string" },
      right: { type: "string" },
      "left-name": { type: "string", default: "typescript" },
      "right-name": { type: "string", default: "rust" },
      seed: { type: "string", default: "1" },
      runs: { type: "string", default: "50" },
      steps: { type: "string", default: "30" },
      report: { type: "string" },
    },
    strict: true,
  });
  if (!values.left || !URL.canParse(values.left)) throw new Error("--left <url> is required");
  if (!values.right || !URL.canParse(values.right)) throw new Error("--right <url> is required");
  const number = (name: string, value: string): number => {
    if (!/^\d+$/.test(value)) throw new Error(`--${name} must be a non-negative integer`);
    return Number(value);
  };
  return {
    left: values.left,
    right: values.right,
    leftName: values["left-name"],
    rightName: values["right-name"],
    seed: number("seed", values.seed),
    runs: number("runs", values.runs),
    steps: number("steps", values.steps),
    ...(values.report ? { report: values.report } : {}),
  };
}

if (import.meta.main) {
  const options = parseDifferentialCli(process.argv.slice(2));
  const ledger = loadLedger("differential");
  const left = newSide(options.leftName, options.left);
  const right = newSide(options.rightName, options.right);
  const diffs: Diff[] = [];
  for (let run = 0; run < options.runs; run++) {
    diffs.push(...(await runPlan(planRun(options.seed, run, options.steps), left, right)));
  }
  const open = untriaged(diffs, ledger);
  const counts = new Map<string, number>();
  for (const diff of diffs) counts.set(diff.id, (counts.get(diff.id) ?? 0) + 1);
  console.log(
    `differential: seed ${options.seed}, ${options.runs} runs of ${options.steps} steps, ${diffs.length} differing steps, ${open.length} untriaged`,
  );
  for (const [id, count] of [...counts].toSorted(([a], [b]) => (a < b ? -1 : 1))) {
    console.log(`  ${ledger.has(id) ? "listed  " : "OPEN    "} ${id} x${count}`);
  }
  if (options.report) writeFileSync(options.report, `${JSON.stringify({ ...options, diffs }, null, 2)}\n`);
  for (const diff of open.slice(0, 5)) console.log(JSON.stringify(diff, null, 2));
  process.exit(open.length === 0 ? 0 : 1);
}
