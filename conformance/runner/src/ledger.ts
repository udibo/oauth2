import { readFileSync } from "node:fs";
import { join } from "node:path";

import { SUITE_ROOT } from "./scenario.ts";

/** One scenario a language does not pass yet. */
export interface LedgerEntry {
  id: string;
  reason: string;
  issue: string;
}

const ISSUE = /^https:\/\/github\.com\/[\w.-]+\/[\w.-]+\/issues\/\d+$/;

/**
 * Reads `expected-failures/<language>.json` and checks every entry has an id,
 * a reason and an issue URL, and that no id repeats. A missing file is an
 * error: every language keeps a ledger, empty at parity.
 */
export function loadLedger(language: string, root: string = SUITE_ROOT): Map<string, LedgerEntry> {
  if (!/^[a-z][a-z0-9-]*$/.test(language)) throw new Error(`invalid language name ${language}`);
  const path = join(root, "expected-failures", `${language}.json`);
  const data: unknown = JSON.parse(readFileSync(path, "utf8"));
  if (!Array.isArray(data)) throw new Error(`${path}: the ledger must be a list`);
  const entries = new Map<string, LedgerEntry>();
  for (const [index, entry] of data.entries()) {
    const where = `${path} [${index}]`;
    if (typeof entry !== "object" || entry === null) throw new Error(`${where}: not an object`);
    const { id, reason, issue } = entry as Record<string, unknown>;
    if (typeof id !== "string" || !id) throw new Error(`${where}: id must be a string`);
    if (typeof reason !== "string" || !reason) throw new Error(`${where}: reason must say why`);
    if (typeof issue !== "string" || !ISSUE.test(issue)) {
      throw new Error(`${where}: issue must be a GitHub issue URL`);
    }
    if (entries.has(id)) throw new Error(`${where}: ${id} is listed twice`);
    entries.set(id, { id, reason, issue });
  }
  return entries;
}

/** Ledger ids that name no scenario, which a removed or renamed scenario leaves behind. */
export function staleEntries(ledger: Map<string, LedgerEntry>, ids: Set<string>): string[] {
  return [...ledger.keys()].filter((id) => !ids.has(id));
}

/** The entries for client scenarios, whose ids start with `client.`. */
export function clientEntries(ledger: Map<string, LedgerEntry>): Map<string, LedgerEntry> {
  return new Map([...ledger].filter(([id]) => id.startsWith("client.")));
}

/** The entries for cross scenarios (client harness against server harness), whose ids start with `cross.`. */
export function crossEntries(ledger: Map<string, LedgerEntry>): Map<string, LedgerEntry> {
  return new Map([...ledger].filter(([id]) => id.startsWith("cross.")));
}

/** The entries for BFF scenarios, whose ids start with `bff.`. */
export function bffEntries(ledger: Map<string, LedgerEntry>): Map<string, LedgerEntry> {
  return new Map([...ledger].filter(([id]) => id.startsWith("bff.")));
}

/** The entries for server scenarios: every id that starts with none of `client.`, `cross.` or `bff.`. */
export function serverEntries(ledger: Map<string, LedgerEntry>): Map<string, LedgerEntry> {
  return new Map(
    [...ledger].filter(([id]) => !id.startsWith("client.") && !id.startsWith("cross.") && !id.startsWith("bff.")),
  );
}
