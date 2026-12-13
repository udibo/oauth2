import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { deepStrictEqual } from "node:assert";
import { importSigningKeyJwk, signJwt, verifyJwt } from "../../typescript/src/server/signing-keys.ts";

const data = JSON.parse(readFileSync("../conformance/vectors/jws.json", "utf8"));
const now = data.now;
const clock = { now: () => now * 1000 };
const claims = data.sign[0].payload;
const keys = Object.values(data.keys);
const native = execFileSync("php", ["-r", "echo (int)(PHP_VERSION_ID >= 80400 && OPENSSL_VERSION_NUMBER >= 0x30500000);"], {encoding: "utf8"});
if (native === "1") {
  for (const alg of ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"]) {
    const pair = await crypto.subtle.generateKey(alg, true, ["sign", "verify"]);
    keys.push(await crypto.subtle.exportKey("jwk", pair.privateKey));
  }
}
for (const jwk of keys) {
  const key = await importSigningKeyJwk(jwk);
  const token = await signJwt(key, claims);
  const access = await signJwt(key, claims, { typ: "at+jwt" });
  const input = JSON.stringify({now, token, access, private:jwk, public:key.publicJwk, claims});
  const signed = execFileSync("php", ["scripts/jws-interop.php"], {input, encoding:"utf8"});
  deepStrictEqual(await verifyJwt(signed, key.publicJwk, {clock}), claims);
  console.log(key.kid, "verified in both directions");
}
