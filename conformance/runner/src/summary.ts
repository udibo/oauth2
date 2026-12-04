import { readFileSync } from "node:fs";

/** Passing and ledgered scenario counts for one area. */
export interface AreaSummary {
  area: string;
  passed: number;
  ledgered: number;
  failed: number;
}

const CASE = /<testcase\b[^>]*\bname="([^"]*)"[^>]*?(\/>|>([\s\S]*?)<\/testcase>)/g;

function unescape(text: string): string {
  return text
    .replaceAll("&quot;", '"')
    .replaceAll("&apos;", "'")
    .replaceAll("&lt;", "<")
    .replaceAll("&gt;", ">")
    .replaceAll("&amp;", "&");
}

/**
 * Counts scenario outcomes by area from Vitest's JUnit report. A ledgered
 * scenario that still fails counts as `ledgered`; any failing case counts as
 * `failed`, including a ledgered scenario that started passing.
 */
export function summarize(junit: string): AreaSummary[] {
  const areas = new Map<string, AreaSummary>();
  for (const [, rawName, , body] of junit.matchAll(CASE)) {
    const name = unescape(rawName ?? "");
    const id = name.split(":")[0]!.split(" > ").at(-1)!;
    const area = id.includes(".") ? id.split(".")[0]! : "ledger";
    const summary = areas.get(area) ?? { area, passed: 0, ledgered: 0, failed: 0 };
    if (/<failure\b|<error\b/.test(body ?? "")) summary.failed++;
    else if (name.includes("[expected failure:")) summary.ledgered++;
    else summary.passed++;
    areas.set(area, summary);
  }
  return [...areas.values()].sort((a, b) => a.area.localeCompare(b.area));
}

/** Renders a Markdown table for a CI job summary. */
export function toMarkdown(language: string, areas: AreaSummary[]): string {
  const total = areas.reduce(
    (sum, area) => ({
      passed: sum.passed + area.passed,
      ledgered: sum.ledgered + area.ledgered,
      failed: sum.failed + area.failed,
    }),
    { passed: 0, ledgered: 0, failed: 0 },
  );
  return [
    `### Conformance: ${language}`,
    "",
    `${total.passed} passed, ${total.ledgered} expected failures, ${total.failed} failed`,
    "",
    "| Area | Passed | Expected failures | Failed |",
    "| --- | --: | --: | --: |",
    ...areas.map((a) => `| ${a.area} | ${a.passed} | ${a.ledgered} | ${a.failed} |`),
    "",
  ].join("\n");
}

if (import.meta.main) {
  const [file, language] = process.argv.slice(2);
  if (!file || !language) throw new Error("usage: summary.ts <junit.xml> <language>");
  process.stdout.write(toMarkdown(language, summarize(readFileSync(file, "utf8"))));
}
