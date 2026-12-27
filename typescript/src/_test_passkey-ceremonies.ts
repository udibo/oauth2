import { readFileSync } from "node:fs";
import {
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  type PasskeyAuthenticationResponse,
  type PasskeyRegistrationResponse,
  PasskeyService,
} from "./identity/passkeys/mod.ts";

export interface PasskeyCeremonyVector {
  name: string;
  ceremony: "registration" | "authentication";
  relying_party: { id: string; origins: string[] };
  user_verification: "preferred" | "required";
  challenge: {
    challenge: string;
    ceremony: "registration" | "authentication";
    user_id?: string;
  };
  user_id?: string;
  stored?: {
    credential_id: string;
    user_id: string;
    rp_id: string;
    public_key: string;
    sign_count: number;
    multi_device: boolean;
  };
  response: unknown;
  expected: Record<string, unknown>;
}

export function passkeyCeremonyVectors(): PasskeyCeremonyVector[] {
  const url = new URL(
    "../../conformance/vectors/passkey-ceremonies.json",
    import.meta.url,
  );
  return (
    JSON.parse(readFileSync(url, "utf8")) as { cases: PasskeyCeremonyVector[] }
  ).cases;
}

const farFuture = Date.UTC(2100, 0, 1);
const refused = { configuration_refused: true } as const;
async function configured<T>(
  finish: () => Promise<T>,
): Promise<T | typeof refused> {
  try {
    return await finish();
  } catch (error) {
    if (
      error instanceof TypeError &&
      error.message.startsWith("relyingParty.")
    ) {
      return refused;
    }
    throw error;
  }
}

export async function replayPasskeyCeremony(
  c: PasskeyCeremonyVector,
): Promise<Record<string, unknown>> {
  const store = new MemoryPasskeyStore();
  const challenges = new MemoryPasskeyChallengeStore();
  const service = new PasskeyService({
    store,
    challenges,
    userVerification: c.user_verification,
  });
  await challenges.put("vector-ceremony", {
    challenge: c.challenge.challenge,
    ceremony: c.challenge.ceremony,
    rpId: c.relying_party.id,
    ...(c.challenge.user_id === undefined
      ? {}
      : { userId: c.challenge.user_id }),
    expiresAtMs: farFuture,
  });
  if (c.ceremony === "registration") {
    const result = await configured(() =>
      service.finishRegistration({
        relyingParty: { ...c.relying_party, name: "Vectors" },
        ceremonyId: "vector-ceremony",
        userId: c.user_id!,
        response: c.response as PasskeyRegistrationResponse,
      }),
    );
    const answer =
      "configuration_refused" in result
        ? refused
        : result.registered
          ? {
              registered: true,
              credential_id: result.passkey.credentialId,
              public_key: Buffer.from(result.passkey.publicKey).toString(
                "base64url",
              ),
              sign_count: result.passkey.signCount,
              multi_device: result.passkey.multiDevice,
              backed_up: result.passkey.backedUp,
              user_verified: result.userVerified,
              transports: result.passkey.transports,
            }
          : { registered: false, reason: result.reason };
    return answer;
  }
  const stored = c.stored!;
  await store.addPasskey(
    {
      credentialId: stored.credential_id,
      userId: stored.user_id,
      rpId: stored.rp_id,
      publicKey: Uint8Array.from(Buffer.from(stored.public_key, "base64url")),
      signCount: stored.sign_count,
      transports: [],
      aaguid: "00000000-0000-0000-0000-000000000000",
      multiDevice: stored.multi_device,
      backedUp: false,
      name: "Passkey",
      createdAt: new Date(0),
      lastUsedAt: null,
    },
    25,
  );
  const result = await configured(() =>
    service.finishAuthentication({
      relyingParty: { ...c.relying_party, name: "Vectors" },
      ceremonyId: "vector-ceremony",
      response: c.response as PasskeyAuthenticationResponse,
    }),
  );
  const answer =
    "configuration_refused" in result
      ? refused
      : result.valid
        ? {
            valid: true,
            user_id: result.userId,
            sign_count: result.passkey.signCount,
            user_verified: result.userVerified,
            backed_up: result.passkey.backedUp,
          }
        : { valid: false, reason: result.reason };
  return answer;
}
