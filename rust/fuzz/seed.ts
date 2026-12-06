// Seeds each fuzz target's corpus with the strings from the shared vectors
// that exercise it, so the fuzzer starts from inputs that reach deep checks.
// Usage: node seed.ts (from rust/fuzz). Writes corpus/<target>/.
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const vectors = new URL("../../conformance/vectors/", import.meta.url);

const SEEDS: Record<string, string[]> = {
  jwt: ["jws.json"],
  dpop: ["jws.json"],
  form: ["scope.json", "resource-indicator.json", "pkce.json"],
  basic_auth: ["basic-auth.json"],
  redirect_uri: ["redirect-uri.json"],
  phc: ["phc.json", "legacy-password-hashes.json"],
  scope: ["scope.json"],
  passkey: ["passkey-authenticator-data.json"],
};

function strings(value: unknown, out: Set<string>): void {
  if (typeof value === "string") {
    if (value.length <= 4096) out.add(value);
  } else if (Array.isArray(value)) {
    for (const item of value) strings(item, out);
  } else if (value && typeof value === "object") {
    for (const item of Object.values(value)) strings(item, out);
  }
}

for (const [target, files] of Object.entries(SEEDS)) {
  const found = new Set<string>();
  for (const file of files) {
    strings(JSON.parse(readFileSync(new URL(file, vectors), "utf8")), found);
  }
  const dir = new URL(`corpus/${target}/`, import.meta.url);
  mkdirSync(dir, { recursive: true });
  for (const seed of found) {
    const name = createHash("sha1").update(seed).digest("hex");
    writeFileSync(new URL(name, dir), seed);
  }
  console.log(`${target}: ${found.size} seeds`);
}
