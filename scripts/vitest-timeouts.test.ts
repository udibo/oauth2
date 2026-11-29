import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createVitest, type Vitest } from "vitest/node";

describe("the root Vitest run", () => {
  let vitest: Vitest;

  beforeAll(async () => {
    vitest = await createVitest("test", {
      watch: false,
      config: "vitest.config.ts",
    });
  });

  afterAll(async () => {
    await vitest.close();
  });

  it("covers the package, the examples and the templates", () => {
    expect(vitest.projects.map((project) => project.name).sort()).toEqual([
      "dom",
      "example-api-service",
      "example-app-with-external-auth",
      "example-app-with-own-auth",
      "node",
      "scripts",
      "template-app",
      "template-server",
    ]);
  });

  it("gives every project the same 30 second test and hook timeouts", () => {
    expect(
      vitest.projects.map((project) => ({
        name: project.name,
        testTimeout: project.config.testTimeout,
        hookTimeout: project.config.hookTimeout,
      })),
    ).toEqual(
      vitest.projects.map((project) => ({
        name: project.name,
        testTimeout: 30_000,
        hookTimeout: 30_000,
      })),
    );
  });
});
