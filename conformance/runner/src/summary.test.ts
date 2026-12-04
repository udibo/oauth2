import { describe, expect, it } from "vitest";

import { summarize, toMarkdown } from "./summary.ts";

const junit = `<?xml version="1.0"?>
<testsuites><testsuite name="src/suite.conformance.ts">
<testcase classname="src/suite.conformance.ts" name="discovery &gt; discovery.jwks.a: keys" time="0.1"></testcase>
<testcase classname="src/suite.conformance.ts" name="token &gt; token.refresh.b: rotation [expected failure: https://github.com/udibo/oauth2/issues/1]" time="0.1"></testcase>
<testcase classname="src/suite.conformance.ts" name="token &gt; token.refresh.c: replay" time="0.1"><failure message="x">boom</failure></testcase>
<testcase classname="src/suite.conformance.ts" name="the expected-failures ledger &gt; lists only scenarios that exist (typescript)" time="0"/>
</testsuite></testsuites>`;

describe("summarize", () => {
  it("counts passes, expected failures and failures by area", () => {
    expect(summarize(junit)).toEqual([
      { area: "discovery", passed: 1, ledgered: 0, failed: 0 },
      { area: "ledger", passed: 1, ledgered: 0, failed: 0 },
      { area: "token", passed: 0, ledgered: 1, failed: 1 },
    ]);
  });

  it("renders the totals and a row per area", () => {
    const markdown = toMarkdown("typescript", summarize(junit));
    expect(markdown).toContain("2 passed, 1 expected failures, 1 failed");
    expect(markdown).toContain("| token | 0 | 1 | 1 |");
  });
});
