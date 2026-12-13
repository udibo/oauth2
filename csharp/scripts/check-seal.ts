import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { deriveSealKey, unseal } from "../../typescript/src/utils/crypto.ts";

const vectors = JSON.parse(readFileSync("../conformance/vectors/seal.json", "utf8"));
const key = await deriveSealKey(vectors.secret, vectors.info);
const envelopes = readFileSync("tests/bin/Release/net10.0/sealed.txt", "utf8").trim().split(/\r?\n/);
const valid = vectors.open.filter(row => row.plaintext !== null);
assert.equal(envelopes.length, valid.length);
for (const [index, envelope] of envelopes.entries()) {
  assert.deepEqual(await unseal(key, envelope), new TextEncoder().encode(valid[index].plaintext));
}
