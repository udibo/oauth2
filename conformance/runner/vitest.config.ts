import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    projects: [
      {
        test: {
          name: "unit",
          include: ["src/**/*.test.ts"],
        },
      },
      {
        test: {
          name: "suite",
          include: ["src/suite.conformance.ts"],
          testTimeout: 30_000,
        },
      },
      {
        test: {
          name: "client",
          include: ["src/client.conformance.ts"],
          testTimeout: 30_000,
        },
      },
      {
        test: {
          name: "bff",
          include: ["src/bff.conformance.ts"],
          testTimeout: 30_000,
        },
      },
      {
        test: {
          name: "identity",
          include: ["src/identity.conformance.ts"],
          testTimeout: 120_000,
        },
      },
      {
        test: {
          name: "cross",
          include: ["src/cross.conformance.ts"],
          testTimeout: 30_000,
        },
      },
    ],
  },
});
