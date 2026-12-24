import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

interface Job {
  name?: string;
  needs?: string | string[];
  if?: string;
  environment?: unknown;
}
interface Workflow {
  on: { pull_request?: object | null };
  jobs: Record<string, Job>;
}

const readWorkflow = (file: string): Workflow =>
  parse(
    readFileSync(
      fileURLToPath(
        new URL(`../../.github/workflows/${file}`, import.meta.url),
      ),
      "utf8",
    ),
  ) as Workflow;

const LANGUAGE_GATES = [
  ["csharp.yml", "C# CI"],
  ["go.yml", "Go CI"],
  ["java.yml", "Java CI"],
  ["php.yml", "PHP CI"],
  ["python.yml", "Python CI"],
  ["ruby.yml", "Ruby CI"],
  ["rust.yml", "Rust CI"],
] as const;

describe("language workflows", () => {
  it.each(LANGUAGE_GATES)(
    "%s ends in one %s check that reports on every pull request and waits for every job",
    (file, name) => {
      const { on, jobs } = readWorkflow(file);
      expect(on).toHaveProperty("pull_request");
      expect(on.pull_request ?? {}).not.toHaveProperty("paths");
      expect(on.pull_request ?? {}).not.toHaveProperty("paths-ignore");
      const { gate, ...rest } = jobs;
      const checks = Object.entries(rest)
        .filter(([, job]) => job.environment === undefined)
        .map(([id]) => id);
      expect(gate?.name).toBe(name);
      expect(gate?.if).toBe("always()");
      expect(new Set(gate?.needs)).toEqual(new Set(checks));
    },
  );
});
