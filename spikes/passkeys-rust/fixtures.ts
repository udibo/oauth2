/**
 * Writes `fixtures/typescript-passkeys.json`: passkeys registered by the
 * TypeScript `PasskeyService` (as its store holds them), each with a fresh
 * authentication ceremony the TypeScript service started and the test
 * authenticator answered. The Rust spike verifies these assertions against the
 * stored rows.
 *
 * @module
 */
import { writeFile } from "node:fs/promises";

import {
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  PasskeyService,
  type PasskeyAlgorithm,
} from "../../src/identity/passkeys/service.ts";
import {
  TestPasskeyAuthenticator,
  type TestPasskeyAlgorithm,
} from "../../src/testing/passkey-authenticator.ts";
import { base64urlEncode } from "../../src/utils/crypto.ts";

const relyingParty = {
  id: "login.example.com",
  name: "Example",
  origins: ["https://login.example.com"],
};

interface Case {
  label: string;
  algorithm: TestPasskeyAlgorithm;
  synced: boolean;
  countSignatures: boolean;
  userVerified: boolean;
}

const cases: Case[] = [
  {
    label: "es256-synced",
    algorithm: "ES256",
    synced: true,
    countSignatures: false,
    userVerified: true,
  },
  {
    label: "es256-security-key",
    algorithm: "ES256",
    synced: false,
    countSignatures: true,
    userVerified: false,
  },
  {
    label: "eddsa-synced",
    algorithm: "EdDSA",
    synced: true,
    countSignatures: false,
    userVerified: true,
  },
  {
    label: "ml-dsa-44-synced",
    algorithm: "ML-DSA-44",
    synced: true,
    countSignatures: false,
    userVerified: true,
  },
];

const out = [];
for (const c of cases) {
  const algorithms: PasskeyAlgorithm[] = [c.algorithm, "ES256", "RS256"].filter(
    (a, i, all) => all.indexOf(a) === i,
  ) as PasskeyAlgorithm[];
  const service = new PasskeyService({
    store: new MemoryPasskeyStore(),
    challenges: new MemoryPasskeyChallengeStore(),
    algorithms,
  });
  const authenticator = new TestPasskeyAuthenticator({
    origin: relyingParty.origins[0]!,
    algorithms: [c.algorithm],
    synced: c.synced,
    countSignatures: c.countSignatures,
    userVerified: c.userVerified,
  });
  const user = { id: `user-${c.label}`, name: `${c.label}@example.com` };
  const registration = await service.startRegistration({ relyingParty, user });
  const created = await service.finishRegistration({
    relyingParty,
    ceremonyId: registration.ceremonyId,
    userId: user.id,
    response: await authenticator.register(registration.options),
  });
  if (!created.registered) throw new Error(`${c.label}: ${created.reason}`);
  const signIn = await service.startAuthentication({ relyingParty });
  const response = await authenticator.authenticate(signIn.options);
  const passkey = created.passkey;
  out.push({
    label: c.label,
    algorithm: c.algorithm,
    rpId: relyingParty.id,
    origin: relyingParty.origins[0],
    passkey: {
      ...passkey,
      publicKey: base64urlEncode(passkey.publicKey),
      createdAt: passkey.createdAt.toISOString(),
      lastUsedAt: null,
    },
    authentication: { challenge: signIn.options.challenge, response },
  });
}
await writeFile(
  new URL("./fixtures/typescript-passkeys.json", import.meta.url),
  JSON.stringify(out, null, 2) + "\n",
);
console.log(`wrote ${out.length} fixtures`);
