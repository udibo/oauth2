import { readFileSync } from "node:fs";
import { Scope } from "../../typescript/src/models/scope.ts";
import { validateCodeVerifier, generateCodeChallenge } from "../../typescript/src/utils/pkce.ts";
import { encodeBasicAuth } from "../../typescript/src/utils/basic-auth.ts";

const inputs = JSON.parse(readFileSync(0, "utf8"));
const results = await Promise.all(inputs.map(async ([id, secret]) => {
  let scope = null;
  try { scope = new Scope(id).toString(); } catch { /* invalid wire syntax */ }
  return { scope, verifier: validateCodeVerifier(id), challenge: await generateCodeChallenge(id), basic: encodeBasicAuth(id, secret) };
}));
process.stdout.write(JSON.stringify(results));
