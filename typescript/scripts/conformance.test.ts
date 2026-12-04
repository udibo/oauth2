import { readFileSync } from "node:fs";

import { describe, expect, it } from "vitest";
import { parse } from "yaml";

import { parseDevIdpConfig } from "../src/cli/idp/config.ts";

interface Step {
  run?: string;
  uses?: string;
}
interface Job {
  permissions?: Record<string, string>;
  strategy?: { matrix: { profile: string[] } };
  if?: string;
  steps: Step[];
}
interface Service {
  image: string;
}

const read = (path: string): string =>
  readFileSync(new URL(`../../${path}`, import.meta.url), "utf8");

const compose = parse(read("conformance/oidf/compose.yml")) as {
  services: Record<string, Service>;
};
const workflow = parse(read(".github/workflows/oidc-conformance.yml")) as {
  on: Record<string, unknown>;
  permissions: Record<string, string>;
  jobs: Record<string, Job>;
};
const idp = parseDevIdpConfig(JSON.parse(read("conformance/oidf/idp.json")));
const suite = JSON.parse(read("conformance/oidf/suite-config.json")) as {
  alias: string;
  server: { discoveryUrl: string };
  client: { client_id: string; client_secret: string };
  client2: { client_id: string; client_secret: string };
};

describe("the conformance stack", () => {
  it("pins every image by digest", () => {
    const unpinned = Object.entries(compose.services)
      .filter(([, service]) => !/@sha256:[0-9a-f]{64}\}$/.test(service.image))
      .map(([name]) => name);
    expect(unpinned).toEqual([]);
  });

  it("pins the suite scripts to the commit of the suite image's release", () => {
    const run = read("conformance/oidf/run.sh");
    expect(run).toMatch(/^SUITE_REVISION=[0-9a-f]{40} # release-v5\.3\.5$/m);
    expect(compose.services.server!.image).toContain(":release-v5.3.5@");
    expect(compose.services.nginx!.image).toContain(":release-v5.3.5@");
  });

  it("installs the suite runner's Python dependencies by hash", () => {
    const requirements = read("conformance/oidf/requirements.txt");
    const pins = requirements.match(/^\S+==\S+/gm) ?? [];
    expect(pins.length).toBeGreaterThan(0);
    expect(requirements.split(/^(?=\S)/m)).toHaveLength(pins.length);
    for (const entry of requirements.split(/^(?=\S)/m)) {
      expect(entry).toMatch(/--hash=sha256:[0-9a-f]{64}/);
    }
  });

  it("points the suite at the issuer idp dev serves", () => {
    expect(suite.server.discoveryUrl).toBe(
      `${idp.issuer}/.well-known/openid-configuration`,
    );
  });

  it("registers both suite clients with the suite's exact callback", () => {
    const callback = `https://localhost.emobix.co.uk:8443/test/a/${suite.alias}/callback`;
    for (const { client_id, client_secret } of [suite.client, suite.client2]) {
      const client = idp.clients.find(({ id }) => id === client_id);
      expect(client?.secret).toBe(client_secret);
      expect(client?.redirectUris).toEqual([callback]);
    }
    expect(suite.client.client_id).not.toBe(suite.client2.client_id);
  });
});

describe("the conformance workflow", () => {
  const jobs = Object.entries(workflow.jobs);
  const runsCode = (job: Job): boolean =>
    job.steps.some(
      (step) =>
        /\b(pnpm|npm|npx|node|python3?|docker)\b|conformance\/run\.sh/.test(
          step.run ?? "",
        ) || (step.uses ?? "").startsWith("./"),
    );
  const canWrite = (job: Job): boolean =>
    Object.values(job.permissions ?? {}).includes("write");

  it("runs on a schedule and on demand, never on pull requests", () => {
    expect(Object.keys(workflow.on).sort()).toEqual([
      "schedule",
      "workflow_dispatch",
    ]);
  });

  it("grants no write permission by default", () => {
    expect(workflow.permissions).toEqual({ contents: "read" });
  });

  it("never runs package or suite code in a job that holds a write permission", () => {
    const offenders = jobs
      .filter(([, job]) => runsCode(job) && canWrite(job))
      .map(([name]) => name);
    expect(offenders).toEqual([]);
    expect(runsCode(workflow.jobs.conformance!)).toBe(true);
  });

  it("runs each profile run.sh knows, each with its own expected failures", () => {
    const run = read("conformance/oidf/run.sh");
    const profiles = workflow.jobs.conformance!.strategy!.matrix.profile;
    expect(profiles).toEqual(["default", "pkce-optional"]);
    const files = profiles.map(
      (profile) =>
        new RegExp(
          String.raw`^  ${profile}\) EXPECTED_FAILURES="\$HERE/([^"]+)" ;;$`,
          "m",
        ).exec(run)?.[1],
    );
    expect(files).toEqual([
      "expected-failures.json",
      "expected-failures-pkce-optional.json",
    ]);
    for (const file of files) {
      expect(JSON.parse(read(`conformance/oidf/${file!}`))).toBeInstanceOf(
        Array,
      );
    }
  });

  it("pins every action by commit SHA", () => {
    const unpinned = jobs
      .flatMap(([, job]) => job.steps)
      .map((step) => step.uses)
      .filter((uses) => uses && !/@[0-9a-f]{40}$/.test(uses));
    expect(unpinned).toEqual([]);
  });

  it("reports a failed run on an issue only from main", () => {
    const report = workflow.jobs.report!;
    expect(report.permissions).toEqual({ issues: "write" });
    expect(report.if).toContain("needs.conformance.result == 'failure'");
    expect(report.if).toContain("github.ref == 'refs/heads/main'");
  });
});
