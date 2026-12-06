import { execFileSync } from "node:child_process";
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { mapArguments, migrate } from "./migrate-to-standard.mjs";

const run = (src: string): string => {
  const once = migrate(src).text;
  expect(migrate(once).text, "a second run changes nothing").toBe(once);
  return once;
};

describe("migrate-to-standard", () => {
  it("leaves a file that does not import @udibo/oauth2 alone", () => {
    const src =
      'import { BasicScope } from "./scope.ts";\nnew BasicScope("a");\n';
    expect(run(src)).toBe(src);
  });

  it("renames the Interface exports and their uses", () => {
    expect(
      run(
        'import type { ClientInterface, UserServiceInterface } from "@udibo/oauth2/server";\n' +
          "interface App extends ClientInterface {}\n" +
          "let users: UserServiceInterface<AppUser>;\n",
      ),
    ).toBe(
      'import type { Client, UserService } from "@udibo/oauth2/server";\n' +
        "interface App extends Client {}\n" +
        "let users: UserService<AppUser>;\n",
    );
  });

  it("keeps the local name with `as` when the new name is taken", () => {
    expect(
      run(
        'import type { ClientInterface } from "@udibo/oauth2/server";\n' +
          'import type { Client } from "./db.ts";\n' +
          "interface App extends ClientInterface, Client {}\n",
      ),
    ).toBe(
      'import type { Client as ClientInterface } from "@udibo/oauth2/server";\n' +
        'import type { Client } from "./db.ts";\n' +
        "interface App extends ClientInterface, Client {}\n",
    );
  });

  it("merges BasicScope and ScopeInterface into one Scope import", () => {
    expect(
      run(
        'import { BasicScope, type ScopeInterface } from "@udibo/oauth2/server";\n' +
          "const s: ScopeInterface = new BasicScope();\n",
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        "const s: Scope = new Scope();\n",
    );
  });

  it("drops an import declaration left empty", () => {
    expect(
      run(
        'import { BasicScope } from "@udibo/oauth2/server";\n' +
          'import type { ScopeInterface } from "@udibo/oauth2/server";\n' +
          "let s: ScopeInterface = new BasicScope();\n",
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        "let s: Scope = new Scope();\n",
    );
  });

  it("collapses client, user and scope type arguments into one object", () => {
    expect(
      run(
        'import { type Token, MemoryTokenStore } from "@udibo/oauth2/server";\n' +
          "let t: Token<AppClient, AppUser, BasicScope>;\n" +
          "new MemoryTokenStore<AppClient, AppUser>({});\n",
      ),
    ).toBe(
      'import { type Token, MemoryTokenStore } from "@udibo/oauth2/server";\n' +
        "let t: Token<{ client: AppClient; user: AppUser }>;\n" +
        "new MemoryTokenStore<{ client: AppClient; user: AppUser }>({});\n",
    );
  });

  it("rewrites nested type arguments", () => {
    expect(
      run(
        'import type { Token, TokenStore } from "@udibo/oauth2/server";\n' +
          'let s: TokenStore<Token<A, B>["client"], B>;\n',
      ),
    ).toBe(
      'import type { Token, TokenStore } from "@udibo/oauth2/server";\n' +
        'let s: TokenStore<{ client: Token<{ client: A; user: B }>["client"]; user: B }>;\n',
    );
  });

  it("fills a defaulted client and imports it", () => {
    expect(
      run(
        'import type { AuthenticateUserFn } from "@udibo/oauth2/server/authorization";\n' +
          "let f: AuthenticateUserFn<AppUser>;\n",
      ),
    ).toBe(
      'import type { AuthenticateUserFn } from "@udibo/oauth2/server/authorization";\n' +
        'import type { Client } from "@udibo/oauth2/server";\n' +
        "let f: AuthenticateUserFn<{ client: Client; user: AppUser }>;\n",
    );
  });

  it("keeps a client-only parameter as a single argument", () => {
    expect(
      mapArguments("HandleConsentFn", ["AppClient", "BasicScope"]),
    ).toEqual(["AppClient"]);
    expect(mapArguments("AuthenticatedClient", ["AppClient"])).toEqual([
      "AppClient",
    ]);
  });

  it("keeps arguments after the App object by name", () => {
    expect(
      mapArguments("AuthorizationServer", ["C", "U", "S", "typeof services"]),
    ).toEqual(["{ client: C; user: U }", "typeof services"]);
  });

  it("removes a type argument list that only named the scope", () => {
    expect(mapArguments("AuthorizationCodeGrant", [])).toEqual([]);
  });

  it("rewrites BasicScope statics into instance calls", () => {
    expect(
      run(
        'import { BasicScope } from "@udibo/oauth2/server";\n' +
          "BasicScope.union(a, b);\nBasicScope.intersection(x.scope, y);\nBasicScope.from(a);\n",
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        "a.union(b);\nx.scope.intersection(y);\na;\n",
    );
  });

  it("turns has of a one-token scope into has of the token", () => {
    expect(
      run(
        'import { BasicScope } from "@udibo/oauth2/server";\n' +
          's.has(new BasicScope("read"));\ns.has(new BasicScope("read write"));\n',
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        's.has("read");\ns.isSupersetOf(new Scope("read write"));\n',
    );
  });

  it("leaves strings, comments and member names untouched", () => {
    expect(
      run(
        'import { BasicScope } from "@udibo/oauth2/server";\n' +
          '// BasicScope here\nconst text = "BasicScope";\nfoo.BasicScope;\n',
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        '// BasicScope here\nconst text = "BasicScope";\nfoo.BasicScope;\n',
    );
  });

  it("notes what it cannot rewrite", () => {
    expect(
      migrate('import type { ScopeConstructor } from "@udibo/oauth2/server";\n')
        .notes,
    ).toEqual([
      "ScopeConstructor was removed: the scope type is no longer pluggable; use Scope",
    ]);
  });

  it("rewrites has of any BasicScope expression to isSupersetOf", () => {
    expect(
      run(
        'import { BasicScope } from "@udibo/oauth2/server";\n' +
          "if (supported.has(new BasicScope(declared.scope))) {}\n",
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        "if (supported.isSupersetOf(new Scope(declared.scope))) {}\n",
    );
  });

  it("keeps object keys and shorthand properties as they were", () => {
    expect(
      run(
        'import { BasicScope } from "@udibo/oauth2/server";\n' +
          "const keys = { BasicScope: 1, other: BasicScope };\n" +
          "const short = { BasicScope };\n" +
          "call(a, BasicScope, b);\n" +
          "export { BasicScope };\n",
      ),
    ).toBe(
      'import { Scope } from "@udibo/oauth2/server";\n' +
        "const keys = { BasicScope: 1, other: Scope };\n" +
        "const short = { BasicScope: Scope };\n" +
        "call(a, Scope, b);\n" +
        "export { Scope as BasicScope };\n",
    );
  });

  it("aliases a filled-in Client when the file already uses that name", () => {
    expect(
      run(
        'import type { AuthenticateUserFn } from "@udibo/oauth2/server/authorization";\n' +
          'import { Client } from "pg";\n' +
          "let f: AuthenticateUserFn<AppUser>;\n" +
          "declare const db: Client;\n",
      ),
    ).toBe(
      'import type { AuthenticateUserFn } from "@udibo/oauth2/server/authorization";\n' +
        'import type { Client as OAuth2AppClient } from "@udibo/oauth2/server";\n' +
        'import { Client } from "pg";\n' +
        "let f: AuthenticateUserFn<{ client: OAuth2AppClient; user: AppUser }>;\n" +
        "declare const db: Client;\n",
    );
  });

  it("runs from the command line through a symlinked install", () => {
    const root = mkdtempSync(join(tmpdir(), "migrate-"));
    try {
      const real = fileURLToPath(new URL(".", import.meta.url));
      mkdirSync(join(root, "node_modules"));
      symlinkSync(real, join(root, "node_modules", "codemods"), "junction");
      const file = join(root, "app.ts");
      writeFileSync(
        file,
        'import type { ClientInterface } from "@udibo/oauth2/server";\n' +
          "let client: ClientInterface;\n",
      );
      const output = execFileSync(process.execPath, [
        join(root, "node_modules", "codemods", "migrate-to-standard.mjs"),
        file,
      ]).toString();
      expect(output).toContain("1 file(s) rewritten");
      expect(readFileSync(file, "utf8")).toContain("let client: Client;");
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it("keeps an application's own User passed as a type argument (#538)", () => {
    const src =
      'import type { Token } from "@udibo/oauth2/server";\n' +
      "import {\n" +
      "  foo,\n" +
      "  bar,\n" +
      '} from "@udibo/oauth2/testing/contract";\n' +
      'import type { User } from "./user.ts";\n' +
      'import type { Application } from "./app.ts";\n' +
      "export type T = Token<Application, User>;\n";
    expect(run(src)).toBe(
      src.replace(
        "Token<Application, User>",
        "Token<{ client: Application; user: User }>",
      ),
    );
  });

  it("keeps an application-declared type that shares a library name", () => {
    const src =
      'import type { Token } from "@udibo/oauth2/server";\n' +
      "interface User { id: string; plan: string }\n" +
      "interface Client { id: string }\n" +
      "let token: Token<Client, User>;\n";
    expect(run(src)).toBe(
      src.replace(
        "Token<Client, User>",
        "Token<{ client: Client; user: User }>",
      ),
    );
  });

  it("adds an import after a multi-line import, never inside it (#538)", () => {
    expect(
      run(
        "import {\n" +
          "  type AuthenticateUserFn,\n" +
          "  AuthorizationServer,\n" +
          '} from "@udibo/oauth2/server/authorization";\n' +
          "let f: AuthenticateUserFn<AppUser>;\n",
      ),
    ).toBe(
      "import {\n" +
        "  type AuthenticateUserFn,\n" +
        "  AuthorizationServer,\n" +
        '} from "@udibo/oauth2/server/authorization";\n' +
        'import type { Client } from "@udibo/oauth2/server";\n' +
        "let f: AuthenticateUserFn<{ client: Client; user: AppUser }>;\n",
    );
  });

  it("adds an import where a dropped last import was", () => {
    const src = readFileSync(
      new URL("./fixtures/dropped-last-import.ts.txt", import.meta.url),
      "utf8",
    );
    expect(run(src)).toBe(
      'import type { AuthenticateUserFn } from "@udibo/oauth2/server/authorization";\n' +
        'import { Scope } from "@udibo/oauth2/server";\n' +
        'import type { Client } from "@udibo/oauth2/server";\n' +
        'import type { Other } from "./other.ts";\n' +
        "let f: AuthenticateUserFn<{ client: Client; user: AppUser }>;\n" +
        'let s: Scope = new Scope("a");\n',
    );
  });
});
