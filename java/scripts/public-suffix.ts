// Copy the TypeScript port's Public Suffix List snapshot into the Java core
// resources, so every port classifies hosts from the same list. The core test
// PublicSuffixListTest fails when the copy drifts from the TypeScript snapshot.
// Run from java/: node scripts/public-suffix.ts
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import {
  PUBLIC_SUFFIX_RULES,
  publicSuffixListInfo,
} from "../../typescript/src/server/public-suffix/rules.ts";

const target = fileURLToPath(
  new URL(
    "../core/src/main/resources/com/udibo/oauth2/public-suffix-list.txt",
    import.meta.url,
  ),
);
const header = [
  "# The ICANN + private Public Suffix List, copied from the TypeScript snapshot by",
  "# java/scripts/public-suffix.ts. Do not edit by hand.",
  `# source: ${publicSuffixListInfo.source}`,
  `# retrieved: ${publicSuffixListInfo.retrieved}`,
  `# sha256: ${publicSuffixListInfo.sha256}`,
  `# ruleCount: ${publicSuffixListInfo.ruleCount}`,
];
writeFileSync(target, `${header.join("\n")}\n${PUBLIC_SUFFIX_RULES}\n`);
