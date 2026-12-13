// Generate the Composer package data from the same snapshot as TypeScript.
import {readFileSync, writeFileSync} from "node:fs";
import {publicSuffixListInfo, PUBLIC_SUFFIX_RULES} from "../../typescript/src/server/public-suffix/rules.ts";

const rules = PUBLIC_SUFFIX_RULES.split("\n");
if (rules.length !== publicSuffixListInfo.ruleCount ||
  rules.some(rule => !/^!?(?:\*\.)?[a-z0-9-]+(?:\.[a-z0-9-]+)*$/.test(rule))) {
  throw new Error("Invalid public suffix snapshot");
}
const output = JSON.stringify({license: "Mozilla Public License 2.0 https://mozilla.org/MPL/2.0/", ...publicSuffixListInfo, rules}, null, 2) + "\n";
const target = "resources/public-suffix.json";
if (process.argv.includes("--write")) {
  writeFileSync(target, output);
} else if (readFileSync(target, "utf8") !== output) {
  throw new Error("Run node scripts/public-suffix.ts --write after a TypeScript PSL refresh");
}
