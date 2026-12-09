import { decodeCredentialPublicKey } from "@simplewebauthn/server/helpers";
import { assert, describe, expect, it, vi } from "vitest";
import { FakeTime } from "../../_test_fake-time.ts";
import { rejection, thrown } from "../../_test_assert.ts";
import { TestPasskeyAuthenticator } from "../../testing/passkey-authenticator.ts";
import { base64urlDecode, base64urlEncode } from "../../utils/crypto.ts";
import { IdentityError } from "../errors.ts";
import type { IdentityEvent } from "../events.ts";
import { MemoryRateLimitStore, DefaultRateLimiter } from "../rate-limit.ts";
import {
  DEFAULT_PASSKEY_ALGORITHMS,
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  PASSKEY_AMR,
  type Passkey,
  type PasskeyAlgorithm,
  type PasskeyRelyingParty,
  PasskeyService,
  type PasskeyServiceOptions,
} from "./service.ts";

const ORIGIN = "https://login.example.com";
const RP: PasskeyRelyingParty = {
  id: "login.example.com",
  name: "Example",
  origins: [ORIGIN],
};
const ADA = { id: "user-ada", name: "ada@example.com", displayName: "Ada" };
const BOB = { id: "user-bob", name: "bob@example.com", displayName: "Bob" };

function setup(options: Partial<PasskeyServiceOptions> = {}) {
  const events: IdentityEvent[] = [];
  const store = new MemoryPasskeyStore();
  const passkeys = new PasskeyService({
    store,
    challenges: new MemoryPasskeyChallengeStore(),
    onEvent: (event) => {
      events.push(event);
    },
    ...options,
  });
  return { passkeys, store, events };
}

async function register(
  passkeys: PasskeyService,
  authenticator: TestPasskeyAuthenticator,
  user = ADA,
  relyingParty = RP,
) {
  const { ceremonyId, options } = await passkeys.startRegistration({
    relyingParty,
    user,
  });
  const result = await passkeys.finishRegistration({
    relyingParty,
    ceremonyId,
    userId: user.id,
    response: await authenticator.register(options),
    name: "Laptop",
  });
  assert(result.registered, "registration should succeed");
  return result.passkey;
}

async function signIn(
  passkeys: PasskeyService,
  authenticator: TestPasskeyAuthenticator,
  overrides: Parameters<TestPasskeyAuthenticator["authenticate"]>[1] = {},
  userId?: string,
) {
  const { ceremonyId, options } = await passkeys.startAuthentication({
    relyingParty: RP,
    ...(userId !== undefined ? { userId } : {}),
  });
  return await passkeys.finishAuthentication({
    relyingParty: RP,
    ceremonyId,
    response: await authenticator.authenticate(options, overrides),
  });
}

describe("PasskeyService registration", () => {
  it("asks for a discoverable credential without attestation and stores it", async () => {
    const { passkeys, store, events } = setup();
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    expect(options.attestation).toBe("none");
    expect(options.rp).toStrictEqual({ id: RP.id, name: RP.name });
    expect(options.authenticatorSelection?.residentKey).toBe("required");
    expect(options.authenticatorSelection?.userVerification).toBe("preferred");
    expect(options.pubKeyCredParams.map((param) => param.alg)).toStrictEqual([
      -8, -7, -257,
    ]);
    expect(options.user.name).toBe(ADA.name);
    expect(options.user.displayName).toBe("Ada");

    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options),
    });
    assert(result.registered);
    expect(result.userVerified).toBe(true);
    expect(result.passkey).toMatchObject({
      userId: ADA.id,
      rpId: RP.id,
      signCount: 0,
      multiDevice: true,
      backedUp: true,
      name: "Passkey",
      lastUsedAt: null,
    });
    expect(await store.findPasskey(result.passkey.credentialId)).toStrictEqual(
      result.passkey,
    );
    expect(events).toContainEqual({
      type: "passkey.registered",
      userId: ADA.id,
      credentialId: result.passkey.credentialId,
      multiDevice: true,
    });
  });

  it("ignores an attestation statement the authenticator volunteers", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options, {
        attestation: {
          format: "packed",
          statement: new Map<string, unknown>([
            ["alg", -7],
            ["sig", new Uint8Array([1, 2, 3])],
          ]),
        },
      }),
    });
    assert(result.registered);
  });

  it("ignores an attestation statement in a format it does not know", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options, {
        attestation: {
          format: "made-up",
          statement: new Map<string, unknown>([["x", "y"]]),
        },
      }),
    });
    expect(result.registered).toBe(true);
  });

  it("refuses an attestation object that is not well-formed", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const response = await authenticator.register(options, {
      attestation: {
        format: "packed",
        statement: "not a map" as unknown as Map<string, unknown>,
      },
    });
    expect(
      await passkeys.finishRegistration({
        relyingParty: RP,
        ceremonyId,
        userId: ADA.id,
        response,
      }),
    ).toStrictEqual({ registered: false, reason: "invalid" });
  });

  it("cuts a long name at 64 code points without splitting one", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options),
      name: "🔑".repeat(70),
    });
    assert(result.registered);
    expect(result.passkey.name).toBe("🔑".repeat(64));
  });

  it("records a security key as bound to one device", async () => {
    const { passkeys } = setup();
    const key = new TestPasskeyAuthenticator({ origin: ORIGIN, synced: false });
    const passkey = await register(passkeys, key);
    expect(passkey.multiDevice).toBe(false);
    expect(passkey.backedUp).toBe(false);
  });

  it("excludes the user's existing passkeys under the same relying party", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const first = await register(passkeys, authenticator);
    await register(
      passkeys,
      new TestPasskeyAuthenticator({ origin: "https://other.example.com" }),
      ADA,
      {
        id: "other.example.com",
        name: "Other",
        origins: ["https://other.example.com"],
      },
    );
    const { options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    expect(
      options.excludeCredentials?.map((credential) => credential.id),
    ).toStrictEqual([first.credentialId]);
  });

  it("spends the challenge so a ceremony cannot be finished twice", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const response = await authenticator.register(options);
    const first = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response,
    });
    expect(first.registered).toBe(true);
    expect(
      await passkeys.finishRegistration({
        relyingParty: RP,
        ceremonyId,
        userId: ADA.id,
        response,
      }),
    ).toStrictEqual({ registered: false, reason: "expired_challenge" });
  });

  it("refuses a ceremony finished for a different user", async () => {
    const { passkeys, events } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: BOB.id,
      response: await authenticator.register(options),
    });
    expect(result).toStrictEqual({ registered: false, reason: "invalid" });
    expect(events).toContainEqual({
      type: "passkey.registration.failed",
      userId: BOB.id,
      reason: "invalid",
    });
  });

  it("refuses a response created on another origin", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options, {
        origin: "https://login.examp1e.com",
      }),
    });
    expect(result).toStrictEqual({ registered: false, reason: "invalid" });
  });

  it("refuses a challenge that has expired", async () => {
    using time = new FakeTime("2026-11-01T00:00:00.000Z");
    const { passkeys } = setup({ challengeTtlMs: 60_000 });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    time.tick(60_000);
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options),
    });
    expect(result).toStrictEqual({
      registered: false,
      reason: "expired_challenge",
    });
  });

  it("stops at the per-user limit before and after the browser step", async () => {
    const { passkeys } = setup({ maxPasskeysPerUser: 1 });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const pending = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    await register(passkeys, authenticator);

    const error = await rejection(
      () => passkeys.startRegistration({ relyingParty: RP, user: ADA }),
      IdentityError,
    );
    expect(error.code).toBe("passkey_limit_reached");

    const late = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId: pending.ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(pending.options),
    });
    expect(late).toStrictEqual({ registered: false, reason: "limit_reached" });
  });

  it("refuses an authentication ceremony's challenge", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const registration = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const authentication = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId: authentication.ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(registration.options),
    });
    expect(result).toStrictEqual({ registered: false, reason: "invalid" });
  });

  it("rejects a relying party with no origins", async () => {
    const { passkeys } = setup();
    await rejection(
      () =>
        passkeys.startRegistration({
          relyingParty: { ...RP, origins: [] },
          user: ADA,
        }),
      TypeError,
    );
    await rejection(
      () => passkeys.startAuthentication({ relyingParty: { ...RP, id: "" } }),
      TypeError,
    );
  });

  it("rejects user ids that cannot be a user handle", async () => {
    const { passkeys } = setup();
    const error = await rejection(
      () =>
        passkeys.startRegistration({
          relyingParty: RP,
          user: { id: "x".repeat(65), name: "long" },
        }),
      TypeError,
    );
    expect(error.message).toContain("64");
  });
});

describe("PasskeyService authentication", () => {
  it("signs in without an identifier and reports user verification", async () => {
    const { passkeys, events } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const passkey = await register(passkeys, authenticator);

    const { options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    expect(options.allowCredentials).toBe(undefined);
    expect(options.userVerification).toBe("preferred");
    expect(options.rpId).toBe(RP.id);

    const result = await signIn(passkeys, authenticator);
    assert(result.valid);
    expect(result.userId).toBe(ADA.id);
    expect(result.userVerified).toBe(true);
    expect(result.passkey.credentialId).toBe(passkey.credentialId);
    expect(result.passkey.lastUsedAt).toBeInstanceOf(Date);
    expect(events).toContainEqual({
      type: "passkey.verify.succeeded",
      userId: ADA.id,
      credentialId: passkey.credentialId,
      userVerified: true,
    });
  });

  it("reports a passkey used without user verification", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const result = await signIn(passkeys, authenticator, {
      userVerified: false,
    });
    assert(result.valid);
    expect(result.userVerified).toBe(false);
  });

  it("refuses an assertion made for a lookalike origin", async () => {
    const { passkeys, events } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const passkey = await register(passkeys, authenticator);
    const result = await signIn(passkeys, authenticator, {
      origin: "https://login.examp1e.com",
    });
    expect(result).toStrictEqual({ valid: false, reason: "invalid" });
    expect(events).toContainEqual({
      type: "passkey.verify.failed",
      reason: "invalid",
      credentialId: passkey.credentialId,
      userId: ADA.id,
    });
  });

  it("refuses a passkey registered under another relying party", async () => {
    const { passkeys } = setup();
    const other = { id: "example.com", name: "Parent", origins: [ORIGIN] };
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const passkey = await register(passkeys, authenticator, ADA, other);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const response = await authenticator.authenticate(
      { ...options, rpId: other.id },
      { credentialId: passkey.credentialId },
    );
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "unknown_passkey" });
  });

  it("refuses an unknown credential", async () => {
    const { passkeys } = setup();
    const stranger = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const { options: registrationOptions } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    await stranger.register(registrationOptions);
    expect(await signIn(passkeys, stranger)).toStrictEqual({
      valid: false,
      reason: "unknown_passkey",
    });
  });

  it("spends the challenge so an assertion cannot be replayed", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const response = await authenticator.authenticate(options);
    const first = await passkeys.finishAuthentication({
      relyingParty: RP,
      ceremonyId,
      response,
    });
    expect(first.valid).toBe(true);
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "expired_challenge" });
  });

  it("refuses an assertion whose signature does not verify", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const response = await authenticator.authenticate(options);
    const signature = base64urlDecode(response.response.signature);
    signature[signature.length - 1] =
      (signature[signature.length - 1] ?? 0) ^ 0xff;
    response.response.signature = base64urlEncode(signature);
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "invalid" });
  });

  it("still signs in when resetting the rate-limit window fails", async () => {
    const limiter = new DefaultRateLimiter({
      limit: 5,
      windowMs: 60_000,
      store: new MemoryRateLimitStore(),
    });
    using reset = vi
      .spyOn(limiter, "reset")
      .mockRejectedValue(new Error("down"));
    using logged = vi.spyOn(console, "error").mockImplementation(() => {});
    const { passkeys } = setup({ rateLimiter: limiter });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    expect((await signIn(passkeys, authenticator, {}, ADA.id)).valid).toBe(
      true,
    );
    expect(reset).toHaveBeenCalledOnce();
    expect(String(logged.mock.calls[0]?.[0])).toContain(
      "rate-limit reset failed",
    );
  });

  it("refuses an assertion signed over a different challenge", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const first = await passkeys.startAuthentication({ relyingParty: RP });
    const second = await passkeys.startAuthentication({ relyingParty: RP });
    const response = await authenticator.authenticate(first.options);
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId: second.ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "invalid" });
  });

  it("refuses a registration ceremony's challenge for sign-in", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const registration = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const response = await authenticator.authenticate({
      challenge: registration.options.challenge,
      rpId: RP.id,
    });
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId: registration.ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "invalid" });
  });

  it("lists only the bound user's passkeys for a second factor", async () => {
    const { passkeys } = setup();
    const adaKey = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const bobKey = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const adaPasskey = await register(passkeys, adaKey);
    const bobPasskey = await register(passkeys, bobKey, BOB);

    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
      userId: ADA.id,
    });
    expect(
      options.allowCredentials?.map((credential) => credential.id),
    ).toStrictEqual([adaPasskey.credentialId]);
    const response = await bobKey.authenticate(options, {
      credentialId: bobPasskey.credentialId,
    });
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "invalid" });
  });

  it("refuses another account's passkey on an unbound ceremony when a user is expected", async () => {
    const { passkeys, events } = setup();
    const adaKey = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const bobKey = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, adaKey);
    await register(passkeys, bobKey, BOB);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const response = await bobKey.authenticate(options);
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
        userId: ADA.id,
      }),
    ).toStrictEqual({ valid: false, reason: "invalid" });
    expect(events.at(-1)).toMatchObject({
      type: "passkey.verify.failed",
      reason: "invalid",
      userId: ADA.id,
    });
  });

  it("accepts the expected user's own passkey on a ceremony bound to them", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
      userId: ADA.id,
    });
    const result = await passkeys.finishAuthentication({
      relyingParty: RP,
      ceremonyId,
      response: await authenticator.authenticate(options),
      userId: ADA.id,
    });
    expect(result.valid).toBe(true);
  });

  it("names the bound user, not the credential's owner, when the wrong passkey answers", async () => {
    const { passkeys, events } = setup();
    const adaKey = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const bobKey = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, adaKey);
    const bobPasskey = await register(passkeys, bobKey, BOB);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
      userId: ADA.id,
    });
    await passkeys.finishAuthentication({
      relyingParty: RP,
      ceremonyId,
      response: await bobKey.authenticate(options, {
        credentialId: bobPasskey.credentialId,
      }),
    });
    expect(events.at(-1)).toMatchObject({
      type: "passkey.verify.failed",
      reason: "invalid",
      userId: ADA.id,
    });
  });

  it("throttles finishes without a live ceremony by the caller's key, not the passkey's", async () => {
    const { passkeys, events } = setup({
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const { options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const forged = await authenticator.authenticate(options);
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId: "forged-0",
        response: forged,
        rateLimitKey: "203.0.113.9",
      }),
    ).toStrictEqual({ valid: false, reason: "expired_challenge" });
    const error = await rejection(
      () =>
        passkeys.finishAuthentication({
          relyingParty: RP,
          ceremonyId: "forged-1",
          response: forged,
          rateLimitKey: "203.0.113.9",
        }),
      IdentityError,
    );
    expect(error.code).toBe("rate_limited");
    expect(
      events.filter((event) => event.type === "passkey.verify.failed"),
    ).toHaveLength(1);

    const signInFromElsewhere = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const result = await passkeys.finishAuthentication({
      relyingParty: RP,
      ceremonyId: signInFromElsewhere.ceremonyId,
      response: await authenticator.authenticate(signInFromElsewhere.options),
      rateLimitKey: "198.51.100.7",
    });
    expect(result.valid).toBe(true);
  });

  it("throttles passkey sign-in by the caller's key", async () => {
    const { passkeys } = setup({
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const attempt = async (origin: string) => {
      const { ceremonyId, options } = await passkeys.startAuthentication({
        relyingParty: RP,
      });
      return await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response: await authenticator.authenticate(options, { origin }),
        rateLimitKey: "203.0.113.9",
      });
    };
    expect((await attempt("https://evil.test")).valid).toBe(false);
    const error = await rejection(() => attempt(ORIGIN), IdentityError);
    expect(error.code).toBe("rate_limited");
  });

  it("ignores a credential id that is not short base64url", async () => {
    const { passkeys, events } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const response = await authenticator.authenticate(options);
    response.id = "A".repeat(100_000);
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "unknown_passkey" });
    const failed = events.at(-1);
    assert(failed?.type === "passkey.verify.failed");
    expect(failed.credentialId).toBe(undefined);
  });

  it("refuses a second-factor ceremony for a user with no passkey", async () => {
    const { passkeys } = setup();
    const error = await rejection(
      () => passkeys.startAuthentication({ relyingParty: RP, userId: BOB.id }),
      IdentityError,
    );
    expect(error.code).toBe("passkey_not_registered");
  });

  it("refuses a user handle that does not match the passkey's account", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    const { ceremonyId, options } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    const response = await authenticator.authenticate(options);
    response.response.userHandle = "dXNlci1ib2I";
    expect(
      await passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId,
        response,
      }),
    ).toStrictEqual({ valid: false, reason: "invalid" });
  });

  it("refuses an assertion whose backup eligibility changed since registration", async () => {
    const { passkeys, events } = setup();
    const synced = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, synced);
    expect(await signIn(passkeys, synced, { synced: false })).toStrictEqual({
      valid: false,
      reason: "invalid",
    });

    const key = new TestPasskeyAuthenticator({ origin: ORIGIN, synced: false });
    await register(passkeys, key, BOB);
    expect(await signIn(passkeys, key, { synced: true })).toStrictEqual({
      valid: false,
      reason: "invalid",
    });
    expect(events.at(-1)).toMatchObject({
      type: "passkey.verify.failed",
      reason: "invalid",
    });
    expect((await signIn(passkeys, key)).valid).toBe(true);
  });

  it("accepts an increasing counter and refuses one that goes backwards", async () => {
    const { passkeys, events } = setup();
    const key = new TestPasskeyAuthenticator({
      origin: ORIGIN,
      synced: false,
      countSignatures: true,
    });
    await register(passkeys, key);
    const used = await signIn(passkeys, key);
    assert(used.valid);
    expect(used.passkey.signCount).toBe(2);

    expect(await signIn(passkeys, key, { signCount: 2 })).toStrictEqual({
      valid: false,
      reason: "sign_count",
    });
    expect(events.at(-1)).toMatchObject({
      type: "passkey.verify.failed",
      reason: "sign_count",
    });
  });

  it("lets only one of two concurrent uses of a counting key through", async () => {
    const { passkeys } = setup();
    const key = new TestPasskeyAuthenticator({
      origin: ORIGIN,
      synced: false,
      countSignatures: true,
    });
    await register(passkeys, key);
    const first = await passkeys.startAuthentication({ relyingParty: RP });
    const second = await passkeys.startAuthentication({ relyingParty: RP });
    const responses = [
      await key.authenticate(first.options, { signCount: 5 }),
      await key.authenticate(second.options, { signCount: 6 }),
    ];
    const results = await Promise.all([
      passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId: first.ceremonyId,
        response: responses[0]!,
      }),
      passkeys.finishAuthentication({
        relyingParty: RP,
        ceremonyId: second.ceremonyId,
        response: responses[1]!,
      }),
    ]);
    expect(results.filter((result) => result.valid)).toHaveLength(1);
    expect(results.find((result) => !result.valid)).toStrictEqual({
      valid: false,
      reason: "replayed",
    });
  });

  it("throws rate_limited per user when enforcing", async () => {
    const { passkeys } = setup({
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    expect(
      (
        await signIn(
          passkeys,
          authenticator,
          { origin: "https://evil.test" },
          ADA.id,
        )
      ).valid,
    ).toBe(false);
    const error = await rejection(
      () => signIn(passkeys, authenticator, {}, ADA.id),
      IdentityError,
    );
    expect(error.code).toBe("rate_limited");
  });

  it("lets attempts through in log-only protection mode", async () => {
    const { passkeys, events } = setup({
      protectionMode: "log-only",
      rateLimiter: new DefaultRateLimiter({
        limit: 1,
        windowMs: 60_000,
        store: new MemoryRateLimitStore(),
      }),
    });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    await register(passkeys, authenticator);
    await signIn(
      passkeys,
      authenticator,
      { origin: "https://evil.test" },
      ADA.id,
    );
    expect((await signIn(passkeys, authenticator, {}, ADA.id)).valid).toBe(
      true,
    );
    const limited = events.find(
      (event) => event.type === "passkey.verify.rate_limited",
    );
    assert(limited?.type === "passkey.verify.rate_limited");
    expect(limited.enforced).toBe(false);
  });
});

const RUNTIME_HAS_ML_DSA = await crypto.subtle
  .generateKey({ name: "ML-DSA-44" }, false, ["sign", "verify"])
  .then(
    () => true,
    () => false,
  );

function coseAlgorithmOf(passkey: Passkey): unknown {
  return decodeCredentialPublicKey(new Uint8Array(passkey.publicKey)).get(3);
}

describe("PasskeyService algorithms", () => {
  it("offers EdDSA, ES256 and RS256 by default", async () => {
    const { passkeys } = setup();
    const { options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    expect(options.pubKeyCredParams).toStrictEqual([
      { alg: -8, type: "public-key" },
      { alg: -7, type: "public-key" },
      { alg: -257, type: "public-key" },
    ]);
    expect(DEFAULT_PASSKEY_ALGORITHMS).toStrictEqual([
      "EdDSA",
      "ES256",
      "RS256",
    ]);
  });

  it("offers the configured algorithms in preference order", async () => {
    using _importKey = vi
      .spyOn(crypto.subtle, "importKey")
      .mockResolvedValue({} as CryptoKey);
    const { passkeys } = setup({
      algorithms: ["ML-DSA-65", "ML-DSA-44", "ES256"],
    });
    const { options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    expect(options.pubKeyCredParams.map((param) => param.alg)).toStrictEqual([
      -49, -48, -7,
    ]);
  });

  it.runIf(RUNTIME_HAS_ML_DSA).each([
    ["ML-DSA-44", -48, 1312],
    ["ML-DSA-65", -49, 1952],
    ["ML-DSA-87", -50, 2592],
  ] as const)(
    "registers and signs in with an %s passkey",
    async (algorithm, coseAlgorithm, publicKeyBytes) => {
      const { passkeys } = setup({ algorithms: [algorithm, "ES256"] });
      const authenticator = new TestPasskeyAuthenticator({
        origin: ORIGIN,
        algorithms: ["ES256", algorithm],
      });
      const passkey = await register(passkeys, authenticator);
      expect(coseAlgorithmOf(passkey)).toBe(coseAlgorithm);
      expect(passkey.publicKey.byteLength).toBeGreaterThan(publicKeyBytes);

      const result = await signIn(passkeys, authenticator);
      assert(result.valid, "an ML-DSA passkey should sign in");
      expect(result.userId).toBe(ADA.id);
    },
  );

  it.runIf(RUNTIME_HAS_ML_DSA)(
    "refuses an ML-DSA assertion whose signature does not verify",
    async () => {
      const { passkeys } = setup({ algorithms: ["ML-DSA-44"] });
      const authenticator = new TestPasskeyAuthenticator({
        origin: ORIGIN,
        algorithms: ["ML-DSA-44"],
      });
      await register(passkeys, authenticator);
      const { ceremonyId, options } = await passkeys.startAuthentication({
        relyingParty: RP,
      });
      const response = await authenticator.authenticate(options);
      const signature = base64urlDecode(response.response.signature);
      signature[0] = (signature[0] ?? 0) ^ 0xff;
      response.response.signature = base64urlEncode(signature);
      expect(
        await passkeys.finishAuthentication({
          relyingParty: RP,
          ceremonyId,
          response,
        }),
      ).toStrictEqual({ valid: false, reason: "invalid" });
    },
  );

  it.skipIf(RUNTIME_HAS_ML_DSA)(
    "refuses ML-DSA registration on a runtime without WebCrypto ML-DSA",
    async () => {
      const { passkeys } = setup({ algorithms: ["ML-DSA-44", "ES256"] });
      await rejection(
        () => passkeys.startRegistration({ relyingParty: RP, user: ADA }),
        TypeError,
        "ML-DSA-44",
      );
    },
  );

  it("refuses a new passkey made with an algorithm it did not offer", async () => {
    const { passkeys, events } = setup({ algorithms: ["EdDSA"] });
    const { ceremonyId, options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const result = await passkeys.finishRegistration({
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response: await authenticator.register(options, { algorithm: "ES256" }),
    });
    expect(result).toStrictEqual({ registered: false, reason: "invalid" });
    expect(events).toContainEqual({
      type: "passkey.registration.failed",
      userId: ADA.id,
      reason: "invalid",
    });
  });

  it.each([
    ["an Ed25519 key", "EdDSA", -48, ["ML-DSA-44"]],
    ["a P-256 key", "ES256", -48, ["ML-DSA-44"]],
    ["an Ed25519 key", "EdDSA", -7, ["ES256"]],
    ["a P-256 key", "ES256", -8, ["EdDSA"]],
    ["a P-256 key", "ES256", -257, ["RS256"]],
  ] as const)(
    "refuses %s (%s) that declares the offered COSE algorithm %i",
    async (_label, algorithm, coseAlgorithm, offered) => {
      using _importKey = vi
        .spyOn(crypto.subtle, "importKey")
        .mockResolvedValue({} as CryptoKey);
      const { passkeys, store } = setup({ algorithms: offered });
      const { ceremonyId, options } = await passkeys.startRegistration({
        relyingParty: RP,
        user: ADA,
      });
      const response = await new TestPasskeyAuthenticator({
        origin: ORIGIN,
        algorithms: [algorithm],
      }).register(options, { algorithm, coseAlgorithm });
      expect(
        await passkeys.finishRegistration({
          relyingParty: RP,
          ceremonyId,
          userId: ADA.id,
          response,
        }),
      ).toStrictEqual({ registered: false, reason: "invalid" });
      expect(await store.listPasskeys(ADA.id)).toStrictEqual([]);
    },
  );

  it.runIf(RUNTIME_HAS_ML_DSA)(
    "refuses an ML-DSA key whose size does not match the declared variant",
    async () => {
      const { passkeys, store } = setup({ algorithms: ["ML-DSA-65"] });
      const { ceremonyId, options } = await passkeys.startRegistration({
        relyingParty: RP,
        user: ADA,
      });
      const response = await new TestPasskeyAuthenticator({
        origin: ORIGIN,
      }).register(options, { algorithm: "ML-DSA-44", coseAlgorithm: -49 });
      expect(
        await passkeys.finishRegistration({
          relyingParty: RP,
          ceremonyId,
          userId: ADA.id,
          response,
        }),
      ).toStrictEqual({ registered: false, reason: "invalid" });
      expect(await store.listPasskeys(ADA.id)).toStrictEqual([]);
    },
  );

  it("keeps signing in passkeys whose algorithm is no longer offered", async () => {
    const store = new MemoryPasskeyStore();
    const challenges = new MemoryPasskeyChallengeStore();
    const before = new PasskeyService({ store, challenges });
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const passkey = await register(before, authenticator);
    expect(coseAlgorithmOf(passkey)).toBe(-7);

    const after = new PasskeyService({
      store,
      challenges,
      algorithms: ["ML-DSA-44"],
    });
    const result = await signIn(after, authenticator);
    assert(result.valid, "an existing ES256 passkey should still sign in");
    expect(result.userId).toBe(ADA.id);
  });

  it("rejects an unusable algorithm list at construction", () => {
    const base = {
      store: new MemoryPasskeyStore(),
      challenges: new MemoryPasskeyChallengeStore(),
    };
    thrown(
      () => new PasskeyService({ ...base, algorithms: [] }),
      TypeError,
      "algorithms",
    );
    thrown(
      () =>
        new PasskeyService({
          ...base,
          algorithms: ["ES256", "RS1" as PasskeyAlgorithm],
        }),
      TypeError,
      "RS1",
    );
    thrown(
      () =>
        new PasskeyService({
          ...base,
          algorithms: ["constructor" as PasskeyAlgorithm],
        }),
      TypeError,
      "constructor",
    );
    thrown(
      () => new PasskeyService({ ...base, algorithms: ["ES256", "ES256"] }),
      TypeError,
      "ES256",
    );
  });

  it("refuses to offer ML-DSA on a runtime that cannot verify it", async () => {
    using importKey = vi
      .spyOn(crypto.subtle, "importKey")
      .mockRejectedValue(
        new DOMException("Unrecognized algorithm name", "NotSupportedError"),
      );
    const { passkeys } = setup({ algorithms: ["ML-DSA-65", "ES256"] });
    const error = await rejection(
      () => passkeys.startRegistration({ relyingParty: RP, user: ADA }),
      TypeError,
      "ML-DSA-65",
    );
    expect(error.message).toContain("Node 24.7");
    expect(importKey).toHaveBeenCalled();
  });

  it("refuses to finish a registration on a runtime that cannot verify a configured ML-DSA algorithm, leaving the challenge unspent", async () => {
    const store = new MemoryPasskeyStore();
    const challenges = new MemoryPasskeyChallengeStore();
    const starter = new PasskeyService({ store, challenges });
    const { ceremonyId, options } = await starter.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    const response = await new TestPasskeyAuthenticator({
      origin: ORIGIN,
    }).register(options);
    const finish = {
      relyingParty: RP,
      ceremonyId,
      userId: ADA.id,
      response,
    };

    {
      using _importKey = vi
        .spyOn(crypto.subtle, "importKey")
        .mockRejectedValue(
          new DOMException("Unrecognized algorithm name", "NotSupportedError"),
        );
      const finisher = new PasskeyService({
        store,
        challenges,
        algorithms: ["ML-DSA-44", "ES256"],
      });
      await rejection(
        () => finisher.finishRegistration(finish),
        TypeError,
        "ML-DSA-44",
      );
    }
    expect(await store.listPasskeys(ADA.id)).toStrictEqual([]);
    const result = await starter.finishRegistration(finish);
    expect(result.registered).toBe(true);
  });

  it("probes the runtime again after it once reported ML-DSA unsupported", async () => {
    using importKey = vi
      .spyOn(crypto.subtle, "importKey")
      .mockRejectedValueOnce(new Error("temporarily unavailable"))
      .mockResolvedValue({} as CryptoKey);
    const { passkeys } = setup({ algorithms: ["ML-DSA-44", "ES256"] });
    await rejection(
      () => passkeys.startRegistration({ relyingParty: RP, user: ADA }),
      TypeError,
      "ML-DSA-44",
    );
    const { options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    expect(options.pubKeyCredParams.map((param) => param.alg)).toStrictEqual([
      -48, -7,
    ]);
    expect(importKey).toHaveBeenCalledTimes(2);
  });

  it("does not probe the runtime when no ML-DSA algorithm is configured", async () => {
    using importKey = vi.spyOn(crypto.subtle, "importKey");
    const { passkeys } = setup({ algorithms: ["ES256"] });
    await passkeys.startRegistration({ relyingParty: RP, user: ADA });
    expect(importKey).not.toHaveBeenCalled();
  });
});

describe("TestPasskeyAuthenticator algorithms", () => {
  it("refuses to register when it supports none of the requested algorithms", async () => {
    const { passkeys } = setup({ algorithms: ["RS256"] });
    const { options } = await passkeys.startRegistration({
      relyingParty: RP,
      user: ADA,
    });
    await rejection(
      () => new TestPasskeyAuthenticator({ origin: ORIGIN }).register(options),
      Error,
      "none of the requested algorithms",
    );
  });

  it("signs in with an EdDSA passkey", async () => {
    const { passkeys } = setup();
    const authenticator = new TestPasskeyAuthenticator({
      origin: ORIGIN,
      algorithms: ["EdDSA"],
    });
    const passkey = await register(passkeys, authenticator);
    expect(coseAlgorithmOf(passkey)).toBe(-8);
    expect(authenticator.credentials[0]?.algorithm).toBe("EdDSA");
    const result = await signIn(passkeys, authenticator);
    expect(result.valid).toBe(true);
  });
});

describe("PasskeyService management", () => {
  it("renames with a trimmed, bounded name and removes only the owner's passkey", async () => {
    const { passkeys, events } = setup();
    const authenticator = new TestPasskeyAuthenticator({ origin: ORIGIN });
    const passkey = await register(passkeys, authenticator);

    expect(
      await passkeys.renamePasskey(BOB.id, passkey.credentialId, "x"),
    ).toBe(false);
    expect(
      await passkeys.renamePasskey(
        ADA.id,
        passkey.credentialId,
        `  ${"p".repeat(80)}  `,
      ),
    ).toBe(true);
    expect((await passkeys.listPasskeys(ADA.id))[0]?.name).toBe("p".repeat(64));
    await passkeys.renamePasskey(ADA.id, passkey.credentialId, "   ");
    expect((await passkeys.listPasskeys(ADA.id))[0]?.name).toBe("Passkey");

    expect(await passkeys.removePasskey(BOB.id, passkey.credentialId)).toBe(
      false,
    );
    expect(await passkeys.removePasskey(ADA.id, passkey.credentialId)).toBe(
      true,
    );
    expect(await passkeys.listPasskeys(ADA.id)).toStrictEqual([]);
    expect(
      events.filter(
        (event) =>
          event.type === "passkey.renamed" || event.type === "passkey.removed",
      ),
    ).toStrictEqual([
      {
        type: "passkey.renamed",
        userId: ADA.id,
        credentialId: passkey.credentialId,
      },
      {
        type: "passkey.renamed",
        userId: ADA.id,
        credentialId: passkey.credentialId,
      },
      {
        type: "passkey.removed",
        userId: ADA.id,
        credentialId: passkey.credentialId,
      },
    ]);
    expect(await signIn(passkeys, authenticator)).toStrictEqual({
      valid: false,
      reason: "unknown_passkey",
    });
  });

  it("rejects unusable configuration at construction", () => {
    const base = {
      store: new MemoryPasskeyStore(),
      challenges: new MemoryPasskeyChallengeStore(),
    };
    thrown(
      () => new PasskeyService({ ...base, maxPasskeysPerUser: 0 }),
      TypeError,
    );
    thrown(
      () => new PasskeyService({ ...base, challengeTtlMs: 1.5 }),
      TypeError,
    );
    thrown(
      () =>
        new PasskeyService({
          ...base,
          userVerification: "discouraged" as "preferred",
        }),
      TypeError,
    );
    expect(new PasskeyService(base).maxPasskeysPerUser).toBe(25);
  });

  it("refuses a cross-origin registration whose browser reports no top origin", async () => {
    const { passkeys } = setup();
    const relyingParty = { ...RP, topOrigins: ["https://portal.example.net"] };
    const register = async (extra: Record<string, unknown>) => {
      const { ceremonyId, options } = await passkeys.startRegistration({
        relyingParty,
        user: ADA,
      });
      const response = await new TestPasskeyAuthenticator({
        origin: ORIGIN,
      }).register(options);
      const clientData = JSON.parse(
        new TextDecoder().decode(
          base64urlDecode(response.response.clientDataJSON),
        ),
      );
      return await passkeys.finishRegistration({
        relyingParty,
        ceremonyId,
        userId: ADA.id,
        response: {
          ...response,
          response: {
            ...response.response,
            clientDataJSON: base64urlEncode(
              new TextEncoder().encode(
                JSON.stringify({ ...clientData, ...extra }),
              ),
            ),
          },
        },
      });
    };
    for (const extra of [{ crossOrigin: true }, { crossOrigin: "yes" }]) {
      expect(await register(extra)).toEqual({
        registered: false,
        reason: "invalid",
      });
    }
    expect(
      (
        await register({
          crossOrigin: 1,
          topOrigin: relyingParty.topOrigins[0],
        })
      ).registered,
    ).toBe(true);
    expect(
      await register({
        crossOrigin: false,
        topOrigin: relyingParty.topOrigins[0],
      }),
    ).toEqual({ registered: false, reason: "invalid" });
    expect(
      (
        await register({
          crossOrigin: true,
          topOrigin: relyingParty.topOrigins[0],
        })
      ).registered,
    ).toBe(true);
  });

  it("refuses top origins that are not serialised origins", async () => {
    const { passkeys } = setup();
    for (const topOrigin of [
      "https://app.example.net/",
      "HTTPS://app.example.net",
      "https://app.example.net/embed",
      "app.example.net",
      "ftp://app.example.net",
    ]) {
      await rejection(
        () =>
          passkeys.startRegistration({
            relyingParty: { ...RP, topOrigins: [topOrigin] },
            user: ADA,
          }),
        TypeError,
        "topOrigins",
      );
    }
    const relyingParty = { ...RP, topOrigins: ["http://localhost:8080"] };
    const { ceremonyId } = await passkeys.startAuthentication({ relyingParty });
    await rejection(
      () =>
        passkeys.finishAuthentication({
          relyingParty: { ...RP, topOrigins: ["https://app.example.net/"] },
          ceremonyId,
          response: {} as never,
        }),
      TypeError,
      "topOrigins",
    );
  });

  it("refuses origins that are not https on the RP ID or a subdomain of it", async () => {
    const { passkeys } = setup();
    for (const origin of [
      "http://login.example.com",
      "https://example.com",
      "https://login.example.com.evil.test",
      "https://evillogin.example.com",
      "https://login.example.com/",
      "https://login.example.com:443",
      "https://LOGIN.example.com",
      "http://localhost:3000",
    ]) {
      for (const start of [
        () =>
          passkeys.startRegistration({
            relyingParty: { ...RP, origins: [ORIGIN, origin] },
            user: ADA,
          }),
        () =>
          passkeys.startAuthentication({
            relyingParty: { ...RP, origins: [ORIGIN, origin] },
          }),
      ]) {
        await rejection(start, TypeError, "relyingParty.origins");
      }
    }
    const { ceremonyId } = await passkeys.startAuthentication({
      relyingParty: RP,
    });
    await rejection(
      () =>
        passkeys.finishAuthentication({
          relyingParty: { ...RP, origins: ["https://example.com"] },
          ceremonyId,
          response: {} as never,
        }),
      TypeError,
      "relyingParty.origins",
    );
  });

  it("accepts https subdomains of the RP ID and http on localhost", async () => {
    const { passkeys } = setup();
    for (const relyingParty of [
      {
        ...RP,
        id: "example.com",
        origins: ["https://login.example.com", "https://example.com:8443"],
      },
      {
        ...RP,
        id: "localhost",
        origins: ["http://localhost:3000", "https://localhost"],
      },
      { ...RP, id: "LOGIN.example.com", origins: [ORIGIN] },
    ]) {
      await expect(
        passkeys.startRegistration({ relyingParty, user: ADA }),
      ).resolves.toMatchObject({ ceremonyId: expect.any(String) });
    }
  });

  it("names the passkey amr value", () => {
    expect(PASSKEY_AMR).toBe("pop");
  });
});
