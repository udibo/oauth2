import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { expect, it } from "vitest";
import { extractJsDocExamples, extractMarkdownSnippets } from "./doc-check.ts";

function checkProgram(
  cwd: string,
  code: string,
  output: string,
  inputType: "module" | "module-typescript" = "module-typescript",
): void {
  const result = spawnSync(process.execPath, [`--input-type=${inputType}`], {
    cwd,
    input: code,
    encoding: "utf8",
    timeout: 20_000,
  });
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
  expect(result.stdout.trim()).toBe(output);
}

// These two module examples on JSR are complete programs for Node.js.
it.each([
  {
    source: "src/server/authorization-server.ts",
    output: "200 https://login.example/connect/token",
  },
  {
    source: "src/adapters/hono/authorization-server.ts",
    output: "401 200 reports",
  },
])("runs the module example in $source", ({ source, output }) => {
  const path = resolve(import.meta.dirname, "..", source);
  const header = readFileSync(path, "utf8").split("*/", 1)[0]!;
  expect(header).toContain("@module");
  const { snippets } = extractJsDocExamples(source, header);
  expect(snippets).toHaveLength(1);
  checkProgram(dirname(path), snippets[0]!.code, output);
});

// Run each program with imports resolved as if saved alongside the page.
// The second README program sets up API middleware without logging anything.
it.each([
  { source: "README.md", outputs: ["200 Bearer", ""] },
  { source: "docs/guides/express.md", javascript: true, outputs: ["200 200"] },
  {
    source: "docs/guides/nestjs.md",
    heading: "Test discovery, keys and the token endpoint",
    javascript: true,
    outputs: ["404 200 200 200"],
  },
  {
    source: "docs/guides/fastify.md",
    javascript: true,
    outputs: ["401 403 200"],
  },
  {
    source: "docs/guides/use-udibo.md",
    heading: "Test server-side PKCE in TypeScript",
    javascript: true,
    outputs: ["S256 exchange complete"],
  },
  {
    source: "docs/guides/testing.md",
    heading: "Control time",
    outputs: ["Expired token rejected"],
  },
  {
    source: "docs/guides/angular.md",
    heading: "Test a new injector after the redirect",
    outputs: ["Missing state refused, S256 exchange complete"],
  },
  {
    source: "docs/guides/vue.md",
    heading: "Render two requests together",
    outputs: ["<span>Ada</span> <span>Sign in</span>"],
  },
  {
    source: "docs/guides/nextjs.md",
    heading: "Check the two routes locally",
    javascript: true,
    outputs: ["404 400 302 302 42"],
  },
  {
    source: "docs/guides/react.md",
    heading: "Test the first server render",
    outputs: ["<span>Avery</span>\n<span>Sign in</span>"],
  },
  {
    source: "docs/guides/host-an-authorization-server.md",
    heading: "Test OIDC discovery and key rotation in Node.js",
    outputs: ["200 200 2"],
  },
  {
    source: "docs/guides/protect-an-api.md",
    heading: "Where does a Node.js API get the public key for a JWT?",
    outputs: [
      "https://login.example/.well-known/oauth-authorization-server\nhttps://login.example/api/oauth2/jwks",
    ],
  },
  {
    source: "docs/guides/protect-an-api.md",
    heading: "Test opaque and JWT access tokens together",
    outputs: ["Three tokens, one introspection"],
  },
  {
    source: "docs/quickstart.md",
    heading: "Call an API from a Node.js worker",
    javascript: true,
    outputs: ["403 200"],
  },
  {
    source: "docs/guides/passport.md",
    outputs: ["Missing state refused, reports grant accepted"],
  },
  {
    source: "docs/guides/react.md",
    heading: "Choose the callback route in React",
    outputs: ["React received the subject and the return path"],
  },
  {
    source: "docs/guides/vue.md",
    heading: "Start OpenID Connect sign-in from a Vue page",
    outputs: ["Vue rendered the signed-in subject after the callback"],
  },
  {
    source: "docs/guides/adopt-with-your-current-provider.md",
    heading: "Choose between two OpenID Connect providers",
    outputs: ["Same subject, two accounts"],
  },
  {
    source: "docs/guides/angular.md",
    heading: "Load OpenID Connect metadata at startup",
    outputs: ["Issuer corrected, two callers shared discovery"],
  },
  {
    source: "docs/guides/angular.md",
    heading: "Choose the Angular client for each API",
    outputs: ["Two clients reached their own APIs"],
  },
  {
    source: "docs/guides/nestjs.md",
    heading: "Verify a JWT before a NestJS controller runs",
    javascript: true,
    outputs: ["401 403 200 1"],
  },
  {
    source: "docs/guides/protect-an-api.md",
    heading: "Test Hono JWT scopes and permissions",
    outputs: ["403 403 200"],
  },
])(
  "runs the examples in $source",
  ({ source, heading, outputs, javascript }) => {
    const path = resolve(import.meta.dirname, "..", source);
    const markdown = readFileSync(path, "utf8");
    // Other sections of these guides require application configuration.
    const section = heading
      ? (markdown.split(`## ${heading}\n`)[1]?.split("\n## ")[0] ?? "")
      : markdown;
    const { snippets } = extractMarkdownSnippets(source, section);
    expect(snippets).toHaveLength(outputs.length);
    for (const [index, snippet] of snippets.entries()) {
      if (javascript) {
        expect(snippet.lang).toBe("js");
        // Run the same program as TypeScript, including the one signature
        // the Next.js guide asks a strict TypeScript project to change.
        let typed = snippet.code;
        if (source === "docs/guides/nextjs.md") {
          const signature = section.match(
            /`(export function GET\([^`\n]+\{)`/,
          )?.[1];
          expect(signature).toBe(
            "export function GET(request: Request): Response | Promise<Response> {",
          );
          const declaration = "export function GET(request) {";
          expect(typed).toContain(declaration);
          typed = typed.replace(declaration, signature!);
        }
        checkProgram(dirname(path), typed, outputs[index]!);
      }
      checkProgram(
        dirname(path),
        snippet.code,
        outputs[index]!,
        snippet.lang === "js" ? "module" : "module-typescript",
      );
    }
  },
);

// Imports relative to an example app need that app's TypeScript project.
it.each([
  {
    directory: "examples/hono/app-with-own-auth",
    file: "check-routes.ts",
    output: "200 401",
  },
  {
    directory: "templates/react-router",
    file: "check-loader.ts",
    output: "302 /auth/login /dashboard?tab=billing",
  },
])("runs $file from $directory", ({ directory, file, output }) => {
  const cwd = resolve(import.meta.dirname, "..", directory);
  const readme = readFileSync(resolve(cwd, "README.md"), "utf8");
  expect(readme).toContain(`](${file})`);
  expect(readme).toContain(`node ${file}`);
  const result = spawnSync(process.execPath, [file], {
    cwd,
    encoding: "utf8",
    timeout: 20_000,
  });
  expect(result.error).toBeUndefined();
  expect(result.status, result.stderr).toBe(0);
  expect(result.stdout.trim()).toBe(output);
});

it("keeps the React Router template's Node minimum in step with its server", () => {
  const template = resolve(import.meta.dirname, "../templates/react-router");
  const engine = (directory: string): string => {
    const manifest = JSON.parse(
      readFileSync(resolve(directory, "package.json"), "utf8"),
    ) as { engines: { node: string } };
    return manifest.engines.node;
  };
  const minimum = engine(
    resolve(template, "node_modules/react-router-hono-server"),
  ).replace(/^>=/, "");
  expect(engine(template)).toContain(`^${minimum}`);
  expect(readFileSync(resolve(template, "README.md"), "utf8")).toContain(
    `Node.js ${minimum}`,
  );
});

it("refuses a Microsoft email collision in the social sign-in guide", () => {
  const source = "docs/guides/social-sign-in.md";
  const root = resolve(import.meta.dirname, "..");
  const guide = readFileSync(resolve(root, source), "utf8");
  const { snippets } = extractMarkdownSnippets(source, guide);
  const resolver = snippets.find(({ code }) =>
    code.includes("function resolveProfile("),
  );
  expect(resolver).toBeDefined();
  checkProgram(
    root,
    resolver!.code +
      `
    import assert from "node:assert/strict";
    const profile = {
      provider: "microsoft",
      subject: "72f988bf-86f1-41af-91ab-2d7cd011db47:aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
      email: "owner@example.org",
      emailVerified: false,
      raw: { xms_edov: true, email_verified: true },
    };
    const store = {
      async findIdentity() { return null; },
      async findUserByEmail(email) {
        assert.equal(email, profile.email);
        return { id: "owner", emailVerified: true };
      },
    };
    assert.deepEqual(await resolveProfile(profile, store), { action: "verify_first" });
    assert.deepEqual(await resolveProfile(profile, {
      ...store,
      async findIdentity(provider, subject) {
        assert.equal(provider, profile.provider);
        assert.equal(subject, profile.subject);
        return { userId: "linked-user" };
      },
    }), { action: "sign_in", userId: "linked-user" });
    `,
    "",
  );
});
