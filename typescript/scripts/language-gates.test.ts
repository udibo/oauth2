import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

interface Job {
  name?: string;
  needs?: string | string[];
  if?: string;
  environment?: unknown;
  defaults?: unknown;
  outputs?: Record<string, string>;
  strategy?: { matrix: { directory?: string[] } };
  steps?: {
    id?: string;
    name?: string;
    if?: string;
    run?: string;
    uses?: string;
    env?: Record<string, string>;
    with?: Record<string, unknown>;
  }[];
}
interface Workflow {
  on: { pull_request?: object | null; schedule?: { cron: string }[] };
  concurrency?: { group: string; "cancel-in-progress": boolean | string };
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

/** The outputs a job's `diff` step sets to true for a commit that changes `paths`. */
function trueOutputs(
  job: Job | undefined,
  event: string,
  paths: string[],
  base?: string,
): string[] {
  const repository = mkdtempSync(join(tmpdir(), "workflow-changes-"));
  const git = (...args: string[]): string =>
    execFileSync(
      "git",
      ["-c", "user.name=ci", "-c", "user.email=ci@example.test", ...args],
      {
        cwd: repository,
        encoding: "utf8",
      },
    );
  try {
    git("init", "-q");
    git("commit", "-qm", "base", "--allow-empty");
    const parent = git("rev-parse", "HEAD").trim();
    for (const path of paths) {
      mkdirSync(join(repository, dirname(path)), { recursive: true });
      writeFileSync(join(repository, path), "change\n");
    }
    git("add", "-A");
    git("commit", "-qm", "change", "--allow-empty");
    const output = join(repository, "github-output");
    const script =
      job?.steps?.find((step) => step.id === "diff")?.run ?? "exit 1";
    execFileSync("bash", ["-e", "-c", script], {
      cwd: repository,
      env: {
        PATH: process.env.PATH,
        EVENT: event,
        BASE: base ?? parent,
        GITHUB_OUTPUT: output,
        RUNNER_TEMP: repository,
      },
    });
    return readFileSync(output, "utf8")
      .split("\n")
      .filter((line) => line.endsWith("=true"))
      .map((line) => line.slice(0, -"=true".length));
  } finally {
    rmSync(repository, { recursive: true, force: true });
  }
}

const LANGUAGE_GATES = [
  ["ci-cd.yml", "TypeScript CI"],
  ["csharp.yml", "C# CI"],
  ["go.yml", "Go CI"],
  ["java.yml", "Java CI"],
  ["php.yml", "PHP CI"],
  ["python.yml", "Python CI"],
  ["ruby.yml", "Ruby CI"],
  ["rust.yml", "Rust CI"],
] as const;

describe("required checks track inputs outside their language", () => {
  it.each([
    ["ci-cd", "go/README.md", "guides"],
    ["ci-cd", "examples/check-permissions/cases.json", "lesson"],
    ["ci-cd", "examples/check-permissions/go/main.go", "typescript"],
    ["ci-cd", "typescript/docs/guides/use-udibo.md", "lesson"],
    [
      "ci-cd",
      "rust/crates/udibo-oauth2/src/public_suffix/rules.rs",
      "typescript",
    ],
    ["java", "docs/production-deployment.md", "java"],
    ["go", "docs/hardening-checklist.md", "go"],
    ["go", "typescript/docs/guides/migrate-passwords.md", "go"],
    ["python", "typescript/docs/guides/react.md", "python"],
    ["ruby", "rust/deny.toml", "ruby"],
    ["ruby", "typescript/jsr.json", "ruby"],
    ["ruby", "typescript/conformance/harness.ts", "ruby"],
    ["rust", "typescript/src/server/_test_ml-dsa-44.jose.json", "rust"],
    ...["python", "rust"].map((lang) => [
      lang,
      "typescript/scripts/_main.ts",
      lang,
    ]),
    ...["python", "ruby", "rust", "go"].flatMap((lang) =>
      [
        "typescript/package.json",
        "typescript/pnpm-lock.yaml",
        "typescript/pnpm-workspace.yaml",
        "typescript/templates/react-router/package.json",
        "codecov.yml",
      ].map((path) => [lang, path, lang]),
    ),
    ["ci-cd", "codecov.yml", "typescript"],
  ])("%s detects %s on its own", (language, path, output) => {
    const changes = readWorkflow(`${language}.yml`).jobs.changes;
    expect(trueOutputs(changes, "pull_request", [path])).toContain(output);
  });
});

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

  it.each(LANGUAGE_GATES)(
    "%s cancels the run a newer push to a pull request replaces, and never one on main",
    (file) => {
      const concurrency = readWorkflow(file).concurrency;
      const cancelsOffMain = [
        ["${{ github.ref }}", "${{ github.ref != 'refs/heads/main' }}"],
        [
          "${{ github.ref == 'refs/heads/main' && github.run_id || github.ref }}",
          true,
        ],
      ] as const;
      expect(
        cancelsOffMain.some(
          ([group, cancel]) =>
            concurrency?.group.endsWith(`-${group}`) &&
            concurrency["cancel-in-progress"] === cancel,
        ),
      ).toBe(true);
    },
  );

  it("gives each workflow a concurrency group of its own, so none cancels another's run", () => {
    const groups = LANGUAGE_GATES.map(([file]) =>
      readWorkflow(file).concurrency?.group.replace(
        "${{ github.workflow }}",
        file,
      ),
    );
    expect(new Set(groups).size).toBe(LANGUAGE_GATES.length);
  });
});

describe("what main checks beyond a pull request", () => {
  const runs = (file: string, job: string): string =>
    (readWorkflow(file).jobs[job]?.steps ?? [])
      .map((step) => step.run ?? "")
      .join("\n");

  it("fuzzes each Go target for 30 seconds, not 10", () => {
    expect(runs("go.yml", "fuzz")).toContain(
      "scripts/fuzz.sh ${{ github.event_name == 'pull_request' && '10' || '30' }}",
    );
  });

  it("checks the aws-lc-rs and fips feature combinations a pull request leaves out", () => {
    expect(runs("rust.yml", "features")).toContain(
      "${{ github.event_name == 'pull_request' && '--exclude-features aws-lc-rs,fips' || '' }}",
    );
  });
});

describe("dependency audit workflow", () => {
  const { on, jobs } = readWorkflow("dependency-audit.yml");

  it("runs daily and reports on every pull request", () => {
    expect(on.schedule).toEqual([{ cron: "40 7 * * *" }]);
    expect(on).toHaveProperty("pull_request", null);
  });

  it("fails on a high or critical advisory", () => {
    const steps = jobs.audit?.steps ?? [];
    expect(steps.map((step) => step.run)).toContain(
      "pnpm audit --audit-level high",
    );
    for (const part of [jobs.audit, ...steps]) {
      expect(part).not.toHaveProperty("continue-on-error");
    }
  });

  it("reads maintainers' own advisories for each lockfile, outside pull requests", () => {
    const step = jobs.audit?.steps?.find(({ run }) =>
      run?.includes("scripts/repository-advisories.ts"),
    );
    expect(step).toMatchObject({
      if: "github.event_name != 'pull_request' && !cancelled()",
      env: { DIRECTORY: "${{ matrix.directory }}" },
      run: 'node typescript/scripts/repository-advisories.ts "$DIRECTORY"',
    });
  });

  it("audits every pnpm lockfile in the repository", () => {
    const lockfiles = execFileSync(
      "git",
      ["ls-files", "--full-name", ":(top,glob)**/pnpm-lock.yaml"],
      { cwd: import.meta.dirname, encoding: "utf8" },
    )
      .split("\n")
      .filter(Boolean)
      .map((file) => dirname(file));
    expect(lockfiles.length).toBeGreaterThan(0);
    expect(new Set(jobs.audit?.strategy?.matrix.directory)).toEqual(
      new Set(lockfiles),
    );
  });

  const LANGUAGE_AUDITS = [
    ["rust", "deny", "cargo deny --locked check advisories"],
    ["go", "test", "go run golang.org/x/vuln/cmd/govulncheck@v1.10.0 ./..."],
    ["java", "supply-chain", "Scan the lockfiles for known vulnerabilities"],
    ["python", "check", "Audit the locked dependencies"],
    ["ruby", "test", "bundle exec bundle-audit check --update"],
    ["php", "test", "composer audit --locked"],
    ["csharp", "test", "dotnet restore --locked-mode"],
  ] as const;

  const stepCalled = (job: Job | undefined, nameOrCommand: string) =>
    job?.steps?.find(
      (step) => step.name === nameOrCommand || step.run === nameOrCommand,
    );

  it.each(LANGUAGE_AUDITS)(
    "runs the %s audit from its own directory, and fails when it does",
    (language, _source, audit) => {
      const job = jobs[language];
      const step = stepCalled(job, audit);
      expect(step).toBeDefined();
      expect(step).not.toHaveProperty("if");
      expect(job?.defaults).toEqual({
        run: { "working-directory": language },
      });
      for (const part of [job, ...(job?.steps ?? [])]) {
        expect(part).not.toHaveProperty("continue-on-error");
      }
    },
  );

  it.each([
    ["java", "supply-chain", "List the lockfiles"],
    ["java", "supply-chain", "Scan the lockfiles for known vulnerabilities"],
    ["python", "check", "Audit the locked dependencies"],
  ])(
    "runs the same %s step as the language's %s job: %s",
    (language, source, name) => {
      const own = stepCalled(
        readWorkflow(`${language}.yml`).jobs[source],
        name,
      );
      expect(own).toBeDefined();
      expect(stepCalled(jobs[language], name)).toEqual(own);
    },
  );

  it("audits with the tool versions each language's own workflow uses", () => {
    const pins = (job: Job | undefined): string[] =>
      (job?.steps ?? []).flatMap((step) => [
        ...(step.uses ? [step.uses] : []),
        ...(step.run?.match(/govulncheck@\S+/) ?? []),
        ...["tool", "tools", "version", "global-json-file"].flatMap((key) =>
          step.with?.[key] === undefined ? [] : [`${key} ${step.with[key]}`],
        ),
      ]);
    for (const [language, source] of LANGUAGE_AUDITS) {
      const own = pins(readWorkflow(`${language}.yml`).jobs[source]);
      expect(own, language).toEqual(
        expect.arrayContaining(pins(jobs[language])),
      );
    }
    for (const [language, tool] of [
      ["rust", "tool cargo-deny@"],
      ["python", "version "],
      ["php", "tools composer:"],
      ["csharp", "global-json-file "],
    ] as const) {
      expect(
        pins(jobs[language]).filter((pin) => pin.startsWith(tool)),
        language,
      ).toHaveLength(1);
    }
  });

  it("audits the lockfiles of the Rust and Ruby fuzz projects", () => {
    expect(
      stepCalled(
        jobs.rust,
        "cargo deny --manifest-path fuzz/Cargo.toml --config deny.toml check advisories",
      )?.if,
    ).toBe("always()");
    expect(
      stepCalled(jobs.ruby, "bundle exec bundle-audit check fuzz")?.if,
    ).toBe("always()");
  });

  it("audits every language daily, and on a pull request only when it changes this workflow", () => {
    for (const [language] of LANGUAGE_AUDITS) {
      expect(jobs[language], language).toMatchObject({
        needs: "changes",
        if: "needs.changes.outputs.workflow == 'true'",
      });
    }
    const workflow = ".github/workflows/dependency-audit.yml";
    expect(trueOutputs(jobs.changes, "schedule", [])).toEqual(["workflow"]);
    expect(trueOutputs(jobs.changes, "workflow_dispatch", [])).toEqual([
      "workflow",
    ]);
    expect(
      trueOutputs(jobs.changes, "pull_request", ["go/go.mod", workflow]),
    ).toEqual(["workflow"]);
    expect(
      trueOutputs(jobs.changes, "pull_request", [
        "go/go.mod",
        ".github/workflows/go.yml",
      ]),
    ).toEqual([]);
  });
});

describe("conformance workflow", () => {
  const LANGUAGES = [
    "typescript",
    "rust",
    "go",
    "java",
    "python",
    "php",
    "ruby",
    "csharp",
  ];
  const { changes, ...suites } = readWorkflow("conformance.yml").jobs;

  const languagesFor = (
    event: string,
    paths: string[],
    base?: string,
  ): string[] => trueOutputs(changes, event, paths, base);

  it.each([
    { what: "one language", paths: ["go/oauth2.go"], expected: ["go"] },
    {
      what: "two languages",
      paths: ["ruby/lib/a.rb", "rust/src/a.rs"],
      expected: ["rust", "ruby"],
    },
    {
      what: "a scenario",
      paths: ["conformance/scenarios/token.yaml"],
      expected: LANGUAGES,
    },
    {
      what: "the migration notes the runner's tests read",
      paths: ["conformance/identity-migration.md"],
      expected: LANGUAGES,
    },
    { what: "the spec", paths: ["spec/errors.yaml"], expected: LANGUAGES },
    {
      what: "the workflow",
      paths: [".github/workflows/conformance.yml"],
      expected: LANGUAGES,
    },
    {
      what: "the steps its jobs share",
      paths: [".github/conformance/setup/action.yml"],
      expected: LANGUAGES,
    },
    {
      what: "an export map the runner's tests read",
      paths: ["java/EXPORTS.md"],
      expected: ["java"],
    },
    {
      what: "guides, READMEs and changelogs",
      paths: [
        "docs/hardening.md",
        "php/docs/a.md",
        "go/README.md",
        "rust/crates/a/CHANGELOG.md",
        "conformance/README.md",
      ],
      expected: [],
    },
    {
      what: "another workflow",
      paths: [".github/workflows/go.yml"],
      expected: [],
    },
  ])(
    "tests the languages a pull request reaches when it changes $what",
    ({ paths, expected }) => {
      expect(languagesFor("pull_request", paths)).toEqual(expected);
    },
  );

  it.each(["push", "workflow_dispatch"])(
    "tests every language on a %s",
    (event) => {
      expect(languagesFor(event, ["docs/hardening.md"])).toEqual(LANGUAGES);
    },
  );

  it("reads the event and the pull request's base commit, and fails without one", () => {
    expect(changes?.steps?.find((step) => step.id === "diff")?.env).toEqual({
      EVENT: "${{ github.event_name }}",
      BASE: "${{ github.event.pull_request.base.sha }}",
    });
    expect(() => languagesFor("pull_request", ["go/a.go"], "")).toThrow(
      /Command failed/,
    );
  });

  it("reports every language the script decides", () => {
    expect(changes?.outputs).toEqual(
      Object.fromEntries(
        LANGUAGES.map((name) => [name, `\${{ steps.diff.outputs.${name} }}`]),
      ),
    );
  });

  it.each(Object.keys(suites).filter((id) => id !== "runner"))(
    "runs %s when any language whose files it reads changes",
    (id) => {
      const job = suites[id];
      const text = JSON.stringify([job?.defaults, job?.steps]);
      const read = LANGUAGES.filter((name) =>
        new RegExp(
          `"working-directory":"${name}"|(?<![\\w./-])(?:\\.\\./)?${name}/`,
        ).test(text),
      );
      expect(read.length).toBeGreaterThan(0);
      expect(job?.needs).toBe("changes");
      expect(job?.if).toBe(
        read
          .map((name) => `needs.changes.outputs.${name} == 'true'`)
          .join(" || "),
      );
    },
  );

  it.each(Object.keys(suites))(
    "reads only the harness URLs %s waits for",
    (id) => {
      const steps = suites[id]?.steps ?? [];
      const start = steps.find((step) => step.id === "harness")?.run ?? "";
      const waited = [...start.matchAll(/ (\w+)=[\w-]+\.log\b/g)].map(
        ([, output]) => output,
      );
      const read = [
        ...JSON.stringify(steps).matchAll(/steps\.harness\.outputs\.(\w+)/g),
      ].map(([, output]) => output);
      expect(new Set(read)).toEqual(new Set(waited));
    },
  );

  it("runs the runner's own tests, which read every language's harness, when any language changes", () => {
    expect(suites.runner?.needs).toBe("changes");
    expect(suites.runner?.if).toBe(
      LANGUAGES.map((name) => `needs.changes.outputs.${name} == 'true'`).join(
        " || ",
      ),
    );
  });
});
