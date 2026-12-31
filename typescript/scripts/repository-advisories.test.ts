import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";

import {
  acceptedIds,
  covers,
  githubRepository,
  lockedPackages,
  main,
  readRepositoryAdvisories,
  report,
  type RepositoryAdvisories,
  type RepositoryAdvisoryOptions,
} from "./repository-advisories.ts";

type Fetch = NonNullable<RepositoryAdvisoryOptions["fetch"]>;

const LOCKFILE = `---
lockfileVersion: '9.0'
packages:
  pnpm@12.10.1: {}
---
lockfileVersion: '9.0'
packages:
  '@scope/server@2.1.11': {}
  hono@4.13.27: {}
  undici@6.21.0: {}
  undici@7.10.0: {}
`;

const ID = "GHSA-mw99-gmf7-9h45";

interface Vulnerability {
  package?: { ecosystem: string; name: string | null };
  vulnerable_version_range?: string | null;
  patched_versions?: string | null;
}

function advisory(
  vulnerability: Vulnerability = {},
  fields: Record<string, unknown> = {},
): Record<string, unknown> {
  return {
    ghsa_id: ID,
    severity: "high",
    summary: "Published by the maintainer",
    html_url: `https://github.com/honojs/hono/security/advisories/${ID}`,
    vulnerabilities: [
      {
        package: { ecosystem: "npm", name: "hono" },
        vulnerable_version_range: "< 4.13.28",
        patched_versions: "4.13.28",
        ...vulnerability,
      },
    ],
    ...fields,
  };
}

type Answer = {
  status?: number;
  headers?: Record<string, string>;
  body?: unknown;
};

const MANIFESTS: Record<string, Answer> = {
  "https://registry.npmjs.org/hono/latest": {
    body: { repository: { url: "git+https://github.com/honojs/hono.git" } },
  },
  "https://registry.npmjs.org/@scope%2fserver/latest": {
    body: {
      repository: {
        url: "git+https://github.com/HonoJS/hono.git",
        directory: "server",
      },
    },
  },
  "https://registry.npmjs.org/undici/latest": {
    body: { repository: "nodejs/undici" },
  },
  "https://registry.npmjs.org/pnpm/latest": { body: {} },
};

const advisoriesUrl = (repository: string): string =>
  `https://api.github.com/repos/${repository}/security-advisories?state=published&per_page=100`;
const HONO = advisoriesUrl("honojs/hono");
const UNDICI = advisoriesUrl("nodejs/undici");
const REVIEW = `https://api.github.com/advisories/${ID}`;

/** Answers from `answers` in turn, the last one repeating; GitHub addresses not named have nothing. */
function service(answers: Record<string, Answer | Answer[]>) {
  const all: Record<string, Answer | Answer[]> = {
    ...MANIFESTS,
    [HONO]: { body: [] },
    [UNDICI]: { body: [] },
    ...answers,
  };
  const queues = new Map(
    Object.entries(all).map(([url, answer]) => [url, [answer].flat()]),
  );
  return vi.fn<Fetch>((url) => {
    const queue = queues.get(url) ?? [{ status: 404 }];
    const {
      status = 200,
      headers,
      body,
    } = queue.length > 1 ? queue.shift()! : queue[0];
    return Promise.resolve(
      new Response(JSON.stringify(body ?? {}), { status, headers }),
    );
  });
}

function read(
  fetch: Fetch,
  signal: AbortSignal = new AbortController().signal,
): Promise<RepositoryAdvisories> {
  return readRepositoryAdvisories({
    lockfile: LOCKFILE,
    token: "token",
    signal,
    fetch,
    retryDelays: [0, 0],
  });
}

const requested = (fetch: ReturnType<typeof service>, url: string): number =>
  fetch.mock.calls.filter(([asked]) => asked === url).length;

describe("locked packages", () => {
  it("reads every document of the lockfile, scoped names and each resolved version", () => {
    expect(lockedPackages(LOCKFILE)).toEqual(
      new Map([
        ["pnpm", new Set(["12.10.1"])],
        ["@scope/server", new Set(["2.1.11"])],
        ["hono", new Set(["4.13.27"])],
        ["undici", new Set(["6.21.0", "7.10.0"])],
      ]),
    );
  });

  it("refuses a lockfile that names no package, rather than finding nothing wrong with it", () => {
    expect(() => lockedPackages("lockfileVersion: '10.0'\n")).toThrow(
      "names no package",
    );
  });
});

describe("package repositories", () => {
  it.each([
    [{ url: "git+https://github.com/Owner/repo.js.git" }, "owner/repo.js"],
    [{ url: "git+ssh://git@github.com/owner/repo.git" }, "owner/repo"],
    [{ url: "git@github.com:owner/repo.git" }, "owner/repo"],
    ["https://github.com/owner/repo/tree/main/packages/x", "owner/repo"],
    ["github:owner/repo", "owner/repo"],
    ["owner/repo", "owner/repo"],
    [{ url: "https://gitlab.com/owner/repo.git" }, undefined],
    [{ url: "https://notgithub.com/owner/repo.git" }, undefined],
    [undefined, undefined],
  ])("reads %j as %s", (field, expected) => {
    expect(githubRepository(field)).toBe(expected);
  });
});

describe("maintainers' version ranges", () => {
  it.each([
    [">= 4.0.0, < 4.13.28", "4.13.27", true],
    [">= 4.0.0, < 4.13.28", "4.13.28", false],
    ["< 4.13.28", "4.13.28-rc.1", true],
    ["<6.21.1 || >=7.0.0 <7.11.0", "7.10.0", true],
    ["4.0.0 - 4.13.27", "4.13.5", true],
    ["= 4.13.27", "4.13.27", true],
    ["", "1.0.0", undefined],
    ["4.0.0-4.13.27", "4.13.5", true],
    ["4.0.0-4.13.27", "4.13.28", false],
    ["4.0.0-4.13.27 - 5.0.0", "4.13.5", undefined],
    ["8.0.0-alpha.0 - 8.1.2", "8.0.0-beta.1", true],
    ["8.0.0-alpha.0 - 8.1.2", "7.29.21", false],
    ["8.0.0-alpha.0 - 8.1.2", "8.1.9", false],
    ["1.0.0 - 2.0.0-beta", "2.0.0-beta.5", undefined],
    ["<= 2.7.2, 3.0.0-3.1.4", "3.1.2", true],
    ["<= 2.7.2, 3.0.0-3.1.4", "2.7.2", true],
    ["<= 2.7.2, 3.0.0-3.1.4", "3.2.3", false],
    ["< 1.1.22, >= 2.0.0 < 2.1.8, >= 4.0.0 < 5.0.13", "2.1.7", true],
    ["< 1.1.22, >= 2.0.0 < 2.1.8, >= 4.0.0 < 5.0.13", "2.1.8", false],
    ["< 1.1.22, >= 2.0.0 < 2.1.8, >= 4.0.0 < 5.0.13", "5.0.12", true],
    ["4.0.0-4.x", "4.13.5", undefined],
    ["4.0.0-latest", "4.13.5", undefined],
    ["<= 4.13.27, 4.12.1", "4.13.5", undefined],
    ["4.13.x, 4.13.27", "4.13.5", undefined],
    ["< 4.0.0 || 5.0.0, 5.1.0", "5.1.0", undefined],
    ["< 6.21.2; 7.0.0 < 7.5.0", "7.4.0", true],
    ["< 6.21.2; 7.0.0 < 7.5.0", "7.30.5", false],
    ["7.0.0, < 7.5.0", "7.4.0", undefined],
    ["< 6.21.2; 7.0.0", "7.4.0", undefined],
    ["all versions", "1.0.0", undefined],
    ["< 6.21.1, >= 7.0.0, < 7.11.0", "7.10.0", undefined],
    ["< 6.21.1, >= 7.0.0", "7.10.0", undefined],
  ])("reads %j against %s as %s", (range, version, expected) => {
    expect(covers(range, version)).toBe(expected);
  });
});

describe("repository advisories", () => {
  it("finds an advisory that covers one of several locked versions", async () => {
    const { advisories, failures } = await read(
      service({
        [UNDICI]: {
          body: [
            advisory({
              package: { ecosystem: "npm", name: "undici" },
              vulnerable_version_range: ">= 7.0.0, < 7.11.0",
            }),
          ],
        },
      }),
    );
    expect(failures).toEqual([]);
    expect(advisories).toMatchObject([
      { id: ID, severity: "high", packageName: "undici" },
    ]);
  });

  it("asks a repository two packages share once, and counts what it read", async () => {
    const fetch = service({
      [HONO]: { body: [advisory({ vulnerable_version_range: "< 4.0.0" })] },
    });
    const result = await read(fetch);
    expect(requested(fetch, HONO)).toBe(1);
    expect(result.advisories).toEqual([]);
    expect(result.read).toEqual([
      { repository: "honojs/hono", published: 1 },
      { repository: "nodejs/undici", published: 0 },
    ]);
  });

  it("follows every page of a repository's advisories", async () => {
    const second =
      "https://api.github.com/repositories/1/security-advisories?after=x";
    const { advisories } = await read(
      service({
        [HONO]: { body: [], headers: { link: `<${second}>; rel="next"` } },
        [second]: { body: [advisory()] },
      }),
    );
    expect(advisories.map(({ id }) => id)).toEqual([ID]);
  });

  it("leaves out an advisory its maintainer withdrew", async () => {
    const withdrawn = advisory(
      {},
      { ghsa_id: "GHSA-w", withdrawn_at: "2026-12-01T00:00:00Z" },
    );
    const fetch = service({ [HONO]: { body: [withdrawn] } });
    expect((await read(fetch)).advisories).toEqual([]);
  });

  it("holds an advisory that names no package against every package of its repository", async () => {
    const { advisories } = await read(
      service({
        [HONO]: {
          body: [
            advisory({
              package: { ecosystem: "npm", name: null },
              vulnerable_version_range: "<= 2.1.11",
            }),
          ],
        },
      }),
    );
    expect(advisories.map(({ packageName }) => packageName)).toEqual([
      "@scope/server",
    ]);
  });

  it("ignores a package of the same name in another language's registry", async () => {
    const { advisories } = await read(
      service({
        [HONO]: {
          body: [advisory({ package: { ecosystem: "pip", name: "hono" } })],
        },
      }),
    );
    expect(advisories).toEqual([]);
  });

  it.each([
    ["another case", { package: { ecosystem: "npm", name: "Hono" } }],
    [
      "its repository's name as an npm package",
      { package: { ecosystem: "npm", name: "honojs/hono" } },
    ],
    [
      "its repository's name",
      { package: { ecosystem: "other", name: "honojs/hono" } },
    ],
  ])(
    "matches a package the maintainer named by %s",
    async (_name, vulnerability) => {
      const { advisories } = await read(
        service({ [HONO]: { body: [advisory(vulnerability)] } }),
      );
      expect(
        advisories.flatMap(({ packageName }) => packageName.split("; ")),
      ).toContain("hono");
    },
  );

  it("holds an advisory that lists nothing affected against its repository's packages", async () => {
    const { advisories } = await read(
      service({ [HONO]: { body: [advisory({}, { vulnerabilities: [] })] } }),
    );
    expect(advisories).toHaveLength(1);
  });

  it("names the packages an advisory covers that we do not lock", async () => {
    const body = [advisory({ package: { ecosystem: "npm", name: "hnoo" } })];
    const { advisories, unlocked } = await read(service({ [HONO]: { body } }));
    expect(advisories).toEqual([]);
    expect(unlocked).toEqual(["hnoo"]);
  });

  it.each([
    ["4.13.27", true],
    [">= 4.13.0", true],
    ["4.13.28", false],
    ["3.9.9", false],
    ["3.9.9, 4.13.27", false],
  ])(
    "with an unreadable range and a fix in %j, clears the locked 4.13.27: %s",
    async (patched, cleared) => {
      const body = [
        advisory({ vulnerable_version_range: null, patched_versions: patched }),
      ];
      const { advisories } = await read(service({ [HONO]: { body } }));
      expect(advisories).toHaveLength(cleared ? 0 : 1);
    },
  );

  it("keeps an advisory whose one fix is older than a release its range names", async () => {
    const body = [
      advisory({
        vulnerable_version_range: "< 4.5.2, >= 4.10.0",
        patched_versions: "4.5.2",
      }),
    ];
    expect((await read(service({ [HONO]: { body } }))).advisories).toHaveLength(
      1,
    );
  });

  it("clears an advisory on every version once the locked one has its fix", async () => {
    const body = [
      advisory({ vulnerable_version_range: "*", patched_versions: "4.13.27" }),
    ];
    expect((await read(service({ [HONO]: { body } }))).advisories).toEqual([]);
  });

  it.each([
    ["critical", "critical"],
    ["low", "low"],
  ])(
    "takes the severity GitHub's review gives an advisory without one: %s",
    async (given, expected) => {
      const review = { ...advisory({}, { severity: given }), type: "reviewed" };
      const { advisories } = await read(
        service({
          [HONO]: { body: [advisory({}, { severity: null })] },
          [REVIEW]: { body: review },
        }),
      );
      expect(advisories.map(({ severity }) => severity)).toEqual([expected]);
    },
  );

  it("drops an advisory GitHub's review withdrew", async () => {
    const review = {
      ...advisory(),
      type: "reviewed",
      withdrawn_at: "2026-12-01T00:00:00Z",
    };
    const { advisories } = await read(
      service({ [HONO]: { body: [advisory()] }, [REVIEW]: { body: review } }),
    );
    expect(advisories).toEqual([]);
  });

  it("fails on an advisory without an id, rather than leaving it out", async () => {
    const body = [advisory({}, { ghsa_id: null })];
    const { failures } = await read(service({ [HONO]: { body } }));
    expect(failures.join("\n")).toContain("no ghsa_id");
  });

  it("fails on an answer that is not a list of advisories", async () => {
    const { failures } = await read(
      service({ [HONO]: { body: { message: "changed" } } }),
    );
    expect(failures.join("\n")).toContain("did not answer with a list");
  });

  it("keeps a high advisory whose range it cannot read, unless GitHub's review rules us out", async () => {
    const body = [advisory({ vulnerable_version_range: "all before the fix" })];
    expect((await read(service({ [HONO]: { body } }))).advisories).toHaveLength(
      1,
    );

    const review = {
      ...advisory({ vulnerable_version_range: "< 4.0.0" }),
      type: "reviewed",
    };
    const reviewed = service({ [HONO]: { body }, [REVIEW]: { body: review } });
    expect((await read(reviewed)).advisories).toEqual([]);
  });

  it("does not let an unreviewed global entry overrule the maintainer", async () => {
    const entry = {
      ...advisory({ vulnerable_version_range: "< 4.0.0" }),
      type: "unreviewed",
    };
    const { advisories } = await read(
      service({ [HONO]: { body: [advisory()] }, [REVIEW]: { body: entry } }),
    );
    expect(advisories).toHaveLength(1);
  });

  it("lists and skips a package without a GitHub repository and a repository that is gone", async () => {
    const { skipped, failures } = await read(
      service({ [UNDICI]: { status: 404 } }),
    );
    expect(failures).toEqual([]);
    expect(skipped).toEqual([
      "pnpm: npm names no GitHub repository",
      "nodejs/undici: gone, or its advisories are turned off",
    ]);
  });

  it("fails when every repository looks gone, as a token that can read none would make it", async () => {
    const { failures } = await read(
      service({ [HONO]: { status: 404 }, [UNDICI]: { status: 404 } }),
    );
    expect(failures).toEqual(["no repository's advisories could be read"]);
  });

  it("retries a server error, and reports one that lasts without losing the other repositories", async () => {
    const flaky = service({
      [HONO]: [{ status: 502 }, { body: [advisory()] }],
    });
    expect(await read(flaky)).toMatchObject({
      advisories: [{ id: ID }],
      failures: [],
    });

    const down = await read(
      service({ [UNDICI]: { status: 502 }, [HONO]: { body: [advisory()] } }),
    );
    expect(down.advisories).toHaveLength(1);
    expect(down.failures).toEqual([`nodejs/undici: ${UNDICI} answered 502`]);
  });

  it("reports npm refusing a package's metadata as a failure", async () => {
    const { failures } = await read(
      service({ "https://registry.npmjs.org/undici/latest": { status: 429 } }),
    );
    expect(failures).toEqual([
      "undici: https://registry.npmjs.org/undici/latest answered 429",
    ]);
  });

  it.each([
    [{ status: 429 }, "rate limited"],
    [
      { status: 403, headers: { "x-ratelimit-remaining": "0" } },
      "rate limited",
    ],
    [{ status: 403, headers: { "retry-after": "60" } }, "rate limited"],
    [
      { status: 403, body: { message: "Secondary rate limit" } },
      "rate limited",
    ],
  ])(
    "fails without retrying when GitHub answers %j",
    async (answer, reason) => {
      const fetch = service({ [HONO]: answer });
      const { failures } = await read(fetch);
      expect(failures.join("\n")).toContain(reason);
      expect(requested(fetch, HONO)).toBe(1);
    },
  );

  it("keeps the maintainer's advisory when GitHub refuses to show a review", async () => {
    const { advisories, failures } = await read(
      service({ [HONO]: { body: [advisory()] }, [REVIEW]: { status: 403 } }),
    );
    expect(failures).toEqual([]);
    expect(advisories).toMatchObject([{ id: ID, severity: "high" }]);
  });

  it("reads a public repository without the token when its owner refuses the token", async () => {
    const fetch = service({
      [HONO]: [{ status: 403 }, { body: [advisory()] }],
    });
    const { advisories, failures } = await read(fetch);
    expect(failures).toEqual([]);
    expect(advisories).toHaveLength(1);
    const sent = fetch.mock.calls
      .filter(([url]) => url === HONO)
      .map(([, init]) => new Headers(init.headers).has("authorization"));
    expect(sent).toEqual([true, false]);
  });

  it("fails when a repository that refused the token looks gone without it", async () => {
    const { failures } = await read(
      service({ [HONO]: [{ status: 403 }, { status: 404 }] }),
    );
    expect(failures.join("\n")).toContain("refused");
  });

  it("fails with GitHub's reason when a repository refuses both reads", async () => {
    const { failures } = await read(
      service({
        [HONO]: { status: 403, body: { message: "Repository access blocked" } },
      }),
    );
    expect(failures.join("\n")).toContain("Repository access blocked");
  });

  it("reports a run cut off at the deadline as incomplete", async () => {
    const { failures } = await read(
      service({}),
      AbortSignal.abort("the deadline"),
    );
    expect(failures).toContain("stopped at the deadline");
  });

  it("sends the GitHub token to GitHub alone", async () => {
    const fetch = service({});
    await read(fetch);
    const holders = fetch.mock.calls
      .filter(([, init]) => new Headers(init?.headers).has("authorization"))
      .map(([url]) => new URL(url).host);
    expect(new Set(holders)).toEqual(new Set(["api.github.com"]));
  });
});

describe("audit result", () => {
  async function gate(
    answers: Parameters<typeof service>[0],
    accepted = new Set<string>(),
  ): Promise<{ ok: boolean; output: string }> {
    const { ok, lines } = report(await read(service(answers)), accepted);
    return { ok, output: lines.join("\n") };
  }

  it("fails on a high advisory and names where to read it", async () => {
    const { ok, output } = await gate({ [HONO]: { body: [advisory()] } });
    expect(ok).toBe(false);
    expect(output).toContain(
      `https://github.com/honojs/hono/security/advisories/${ID}`,
    );
  });

  it("fails on an advisory with no severity", async () => {
    const { ok } = await gate({
      [HONO]: { body: [advisory({}, { severity: null })] },
    });
    expect(ok).toBe(false);
  });

  it("prints a moderate advisory and passes", async () => {
    const { ok, output } = await gate({
      [HONO]: { body: [advisory({}, { severity: "medium" })] },
    });
    expect(ok).toBe(true);
    expect(output).toContain("tolerated: moderate in hono");
  });

  it("passes an advisory the workspace accepts, and only that one", async () => {
    const accepted = acceptedIds(`auditConfig:\n  ignoreGhsas:\n    - ${ID}\n`);
    const other = advisory({}, { ghsa_id: "GHSA-other" });
    expect((await gate({ [HONO]: { body: [advisory()] } }, accepted)).ok).toBe(
      true,
    );
    expect((await gate({ [HONO]: { body: [other] } }, accepted)).ok).toBe(
      false,
    );
    expect(acceptedIds("packages:\n  - .\n")).toEqual(new Set());
  });

  it("fails when a repository could not be read", async () => {
    const { ok, output } = await gate({ [HONO]: { status: 500 } });
    expect(ok).toBe(false);
    expect(output).toContain("The result is incomplete");
  });

  it("exits 1 for a blocking advisory and 0 once the project accepts it", async () => {
    using _log = vi.spyOn(console, "log").mockImplementation(() => {});
    const directory = await mkdtemp(join(tmpdir(), "advisories-"));
    try {
      await writeFile(join(directory, "pnpm-lock.yaml"), LOCKFILE);
      const workspace = join(directory, "pnpm-workspace.yaml");
      const run = () =>
        main(directory, {
          token: "token",
          signal: new AbortController().signal,
          fetch: service({ [HONO]: { body: [advisory()] } }),
          retryDelays: [],
        });
      await writeFile(workspace, "packages:\n  - .\n");
      expect(await run()).toBe(1);
      await writeFile(workspace, `auditConfig:\n  ignoreGhsas: [${ID}]\n`);
      expect(await run()).toBe(0);
    } finally {
      await rm(directory, { recursive: true });
    }
  });

  it("uses the installed copies' repositories once npm stops answering, asking about uninstalled packages first", async () => {
    using log = vi.spyOn(console, "log").mockImplementation(() => {});
    const directory = await mkdtemp(join(tmpdir(), "advisories-"));
    const install = async (path: string, manifest: unknown) => {
      await mkdir(join(directory, path), { recursive: true });
      await writeFile(
        join(directory, path, "package.json"),
        JSON.stringify(manifest),
      );
    };
    try {
      await writeFile(join(directory, "pnpm-lock.yaml"), LOCKFILE);
      await writeFile(join(directory, "pnpm-workspace.yaml"), "");
      await install("node_modules/hono", { repository: "honojs/hono" });
      await install("node_modules/.pnpm/node_modules/@scope/server", {
        repository: "github:honojs/hono",
      });
      const npm = "https://registry.npmjs.org";
      const fetch = service({
        [`${npm}/hono/latest`]: { status: 429 },
        [`${npm}/@scope%2fserver/latest`]: { status: 429 },
        [HONO]: { body: [advisory()] },
      });
      const code = await main(directory, {
        token: "token",
        signal: new AbortController().signal,
        fetch,
        retryDelays: [],
      });
      const asked = fetch.mock.calls
        .map(([url]) => url)
        .filter((url) => url.startsWith(npm));
      expect(asked.slice(0, 2).toSorted()).toEqual([
        `${npm}/pnpm/latest`,
        `${npm}/undici/latest`,
      ]);
      expect(code).toBe(1);
      const output = log.mock.calls.flat().join("\n");
      expect(output).toContain("BLOCKING: high in hono");
      expect(output).toContain("npm left 2 packages unanswered");
      expect(output).not.toContain("FAILED TO READ");
    } finally {
      await rm(directory, { recursive: true });
    }
  });

  it("reads the repository npm names when the installed copy names an older one", async () => {
    const fetch = service({ [HONO]: { body: [advisory()] } });
    const { advisories } = await readRepositoryAdvisories({
      lockfile: LOCKFILE,
      token: "token",
      signal: new AbortController().signal,
      installedRepository: () => Promise.resolve("old/hono"),
      fetch,
      retryDelays: [],
    });
    expect(advisories.map(({ id }) => id)).toEqual([ID]);
  });

  it("keeps asking npm about every package after one brief error", async () => {
    const npm = "https://registry.npmjs.org";
    const fetch = service({
      [`${npm}/@scope%2fserver/latest`]: [
        { status: 500 },
        { body: { repository: "honojs/hono" } },
      ],
      [HONO]: { body: [advisory()] },
    });
    const { advisories, skipped } = await readRepositoryAdvisories({
      lockfile: LOCKFILE,
      token: "token",
      signal: new AbortController().signal,
      installedRepository: () => Promise.resolve("old/hono"),
      fetch,
      retryDelays: [0],
    });
    expect(advisories.map(({ id }) => id)).toEqual([ID]);
    expect(skipped.join()).not.toContain("npm left");
  });
});
