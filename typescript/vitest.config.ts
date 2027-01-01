import { defineConfig, type ViteUserConfig } from "vitest/config";

const config: ViteUserConfig = defineConfig({
  test: {
    testTimeout: 30_000,
    hookTimeout: 30_000,
    globalSetup: ["vitest.global-setup.ts"],
    setupFiles: ["src/testing/_secret-equality.ts"],
    coverage: {
      provider: "v8",
      reporter: ["text-summary", "lcov"],
      include: ["src/**/*.ts", "src/**/*.tsx"],
      exclude: ["**/*.test.ts", "**/*.test.tsx", "**/_test_*", "**/*.e2e.ts"],
      thresholds: {
        statements: 97.5,
        branches: 94.1,
        functions: 97.2,
        lines: 98.3,
      },
    },
    projects: [
      "examples/hono/*",
      "templates/*/vitest.*.config.ts",
      {
        extends: true,
        test: {
          name: "node",
          include: ["src/**/*.test.ts"],
          exclude: ["node_modules"],
        },
      },
      {
        extends: true,
        test: {
          name: "scripts",
          include: [
            "scripts/**/*.test.ts",
            "examples/*.test.ts",
            "conformance/**/*.test.ts",
            "codemods/**/*.test.ts",
          ],
          exclude: ["node_modules"],
        },
      },
      {
        extends: true,
        test: {
          name: "dom",
          environment: "jsdom",
          include: ["src/**/*.test.tsx"],
          exclude: ["node_modules"],
          setupFiles: ["src/react/_test_dom_setup.ts"],
        },
      },
    ],
  },
});

export default config;
