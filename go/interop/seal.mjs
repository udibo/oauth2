import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deriveSealKey, seal, unseal } from "../../typescript/src/utils/crypto.ts";

const vectors = JSON.parse(
  readFileSync(new URL("../../conformance/vectors/seal.json", import.meta.url), "utf8"),
);
const key = await deriveSealKey(vectors.secret, vectors.info);
const fromGo = await unseal(key, readFileSync(0, "utf8"));
assert.deepEqual(fromGo, new TextEncoder().encode("from Go 🔐"));
process.stdout.write(await seal(key, new TextEncoder().encode("from TypeScript 🔐")));
