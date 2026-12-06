import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { generateSigningKey, signJwt, verifyJwt } from "../../typescript/src/server/signing-keys.ts";

const { key, compact, claims } = JSON.parse(readFileSync(0, "utf8"));
assert.deepEqual(await verifyJwt(compact, key, { clock: { now: () => 1_000_000 } }), claims);
const generated = await generateSigningKey({ alg: key.alg });
process.stdout.write(JSON.stringify({
  key: generated.publicJwk,
  compact: await signJwt(generated, claims, { typ: "at+jwt" }),
}));
