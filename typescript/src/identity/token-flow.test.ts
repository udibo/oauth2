import { describe, expect, it, vi } from "vitest";
import { Secret, SECRET_PLACEHOLDER } from "../models/secret.ts";
import {
  MemoryTokenFlowStore,
  type TokenFlowRecord,
  TokenFlowService,
  type TokenFlowStore,
  TokenPurpose,
} from "./token-flow.ts";

const HOUR = 3_600_000;

function setup() {
  const store = new MemoryTokenFlowStore();
  return { store, tokens: new TokenFlowService({ store }) };
}

describe("TokenFlowService", () => {
  it("treats the placeholder a secret prints as an unknown token without reading the store", async () => {
    const { store, tokens } = setup();
    const get = vi.spyOn(store, "get");
    const markConsumed = vi.spyOn(store, "markConsumed");
    const purpose = TokenPurpose.PasswordReset;
    expect(await tokens.validate(purpose, SECRET_PLACEHOLDER)).toBeNull();
    expect(await tokens.consume(purpose, SECRET_PLACEHOLDER)).toBeNull();
    expect(await tokens.inspect(purpose, SECRET_PLACEHOLDER)).toStrictEqual({
      status: "invalid",
    });
    expect(get).not.toHaveBeenCalled();
    expect(markConsumed).not.toHaveBeenCalled();
  });

  it("accepts the token as the Secret create returned", async () => {
    const { tokens } = setup();
    const purpose = TokenPurpose.PasswordReset;
    const { token } = await tokens.create({
      purpose,
      subject: "u1",
      ttlMs: HOUR,
    });
    expect(token).toBeInstanceOf(Secret);
    expect((await tokens.inspect(purpose, token)).status).toBe("valid");
    expect((await tokens.consume(purpose, token))?.subject).toBe("u1");
  });

  it("stores only the token hash, not the raw token", async () => {
    const { store, tokens } = setup();
    const { token } = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      ttlMs: HOUR,
    });
    expect(await store.get(token.expose())).toStrictEqual(null);
  });

  it("validates idempotently, then consumes once (single-use)", async () => {
    const { tokens } = setup();
    const { token } = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      data: { email: "a@b.co" },
      ttlMs: HOUR,
    });
    expect(
      (await tokens.validate(TokenPurpose.PasswordReset, token.expose()))
        ?.subject,
    ).toStrictEqual("u1");
    expect(
      (await tokens.validate(TokenPurpose.PasswordReset, token.expose()))
        ?.subject,
    ).toStrictEqual("u1");
    const consumed = await tokens.consume(
      TokenPurpose.PasswordReset,
      token.expose(),
    );
    expect(consumed?.subject).toStrictEqual("u1");
    expect(consumed?.data?.email).toStrictEqual("a@b.co");
    expect(
      await tokens.consume(TokenPurpose.PasswordReset, token.expose()),
    ).toStrictEqual(null);
    expect(
      await tokens.validate(TokenPurpose.PasswordReset, token.expose()),
    ).toStrictEqual(null);
  });

  it("hands the token to exactly one of two racing consumers", async () => {
    const { tokens } = setup();
    const { token } = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      ttlMs: HOUR,
    });

    const results = await Promise.all([
      tokens.consume(TokenPurpose.PasswordReset, token.expose()),
      tokens.consume(TokenPurpose.PasswordReset, token.expose()),
    ]);
    expect(results.filter((result) => result !== null).length).toStrictEqual(1);
  });

  it("only the claiming markConsumed call reports success", async () => {
    const store = new MemoryTokenFlowStore();
    const record = {
      tokenHash: "hash",
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      expiresAtMs: Date.now() + HOUR,
      createdAtMs: Date.now(),
    };
    await store.save(record);

    expect(await store.markConsumed("hash", Date.now())).toStrictEqual(true);
    expect(await store.markConsumed("hash", Date.now())).toStrictEqual(false);
    expect(await store.markConsumed("unknown", Date.now())).toStrictEqual(
      false,
    );
  });

  it("rejects unknown, wrong-purpose, and expired tokens", async () => {
    const { tokens } = setup();
    expect(
      await tokens.consume(TokenPurpose.PasswordReset, "nope"),
    ).toStrictEqual(null);

    const { token } = await tokens.create({
      purpose: TokenPurpose.EmailVerification,
      subject: "u2",
      ttlMs: HOUR,
    });
    expect(
      await tokens.consume(TokenPurpose.PasswordReset, token.expose()),
    ).toStrictEqual(null);
    expect(
      (await tokens.validate(TokenPurpose.EmailVerification, token.expose()))
        ?.subject,
    ).toStrictEqual("u2");

    const expired = await tokens.create({
      purpose: TokenPurpose.EmailVerification,
      subject: "u3",
      ttlMs: -1000,
    });
    expect(
      await tokens.consume(
        TokenPurpose.EmailVerification,
        expired.token.expose(),
      ),
    ).toStrictEqual(null);
  });

  it("inspect distinguishes valid / invalid / expired / consumed / wrong-purpose", async () => {
    const { tokens } = setup();
    const { token } = await tokens.create({
      purpose: TokenPurpose.EmailVerification,
      subject: "u1",
      data: { email: "a@b.co" },
      ttlMs: HOUR,
    });

    const valid = await tokens.inspect(
      TokenPurpose.EmailVerification,
      token.expose(),
    );
    expect(valid.status).toStrictEqual("valid");
    expect(valid.status === "valid" ? valid.subject : null).toStrictEqual("u1");

    expect(
      (await tokens.inspect(TokenPurpose.EmailVerification, "nope")).status,
    ).toStrictEqual("invalid");
    expect(
      (await tokens.inspect(TokenPurpose.PasswordReset, token.expose())).status,
    ).toStrictEqual("invalid");

    const expired = await tokens.create({
      purpose: TokenPurpose.EmailVerification,
      subject: "u2",
      ttlMs: -1000,
    });
    expect(
      (
        await tokens.inspect(
          TokenPurpose.EmailVerification,
          expired.token.expose(),
        )
      ).status,
    ).toStrictEqual("expired");

    await tokens.consume(TokenPurpose.EmailVerification, token.expose());
    expect(
      (await tokens.inspect(TokenPurpose.EmailVerification, token.expose()))
        .status,
    ).toStrictEqual("consumed");
  });

  it("issues distinct tokens and can invalidate prior ones", async () => {
    const { tokens } = setup();
    const a = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      ttlMs: HOUR,
    });
    const b = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      ttlMs: HOUR,
      invalidateExisting: true,
    });
    expect(a.token).not.toStrictEqual(b.token);
    expect(
      await tokens.consume(TokenPurpose.PasswordReset, a.token.expose()),
    ).toStrictEqual(null);
    expect(
      (await tokens.consume(TokenPurpose.PasswordReset, b.token.expose()))
        ?.subject,
    ).toStrictEqual("u1");
  });
  it("leaves one live link when creates that invalidate existing ones race", async () => {
    const { tokens } = setup();
    const created = await Promise.all(
      Array.from({ length: 4 }, () =>
        tokens.create({
          purpose: TokenPurpose.PasswordReset,
          subject: "u1",
          ttlMs: HOUR,
          invalidateExisting: true,
        }),
      ),
    );

    const live = [];
    for (const { token } of created) {
      if (await tokens.validate(TokenPurpose.PasswordReset, token.expose())) {
        live.push(token);
      }
    }
    expect(
      live.length,
      "each create invalidates the others, so only one link may still work",
    ).toStrictEqual(1);
  });

  it("replaces pending tokens in one replacePending call when the store has it", async () => {
    const backing = new MemoryTokenFlowStore();
    const store = {
      save: vi.fn((record: TokenFlowRecord) => backing.save(record)),
      get: (hash: string) => backing.get(hash),
      markConsumed: (hash: string, at: number) =>
        backing.markConsumed(hash, at),
      deleteBySubject: vi.fn((purpose: string, subject: string) =>
        backing.deleteBySubject(purpose, subject),
      ),
      replacePending: vi.fn((record: TokenFlowRecord) =>
        backing.replacePending(record),
      ),
    } satisfies TokenFlowStore;
    const tokens = new TokenFlowService({ store });

    const { token } = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      ttlMs: HOUR,
      invalidateExisting: true,
    });

    expect(store.replacePending).toHaveBeenCalledTimes(1);
    expect(
      store.deleteBySubject,
      "a separate delete reopens the delete-then-insert race",
    ).not.toHaveBeenCalled();
    expect(store.save).not.toHaveBeenCalled();
    expect(
      (await tokens.validate(TokenPurpose.PasswordReset, token.expose()))
        ?.subject,
    ).toStrictEqual("u1");
  });

  it("invalidate drops the subject's pending tokens for that purpose only", async () => {
    const { tokens } = setup();
    const reset = await tokens.create({
      purpose: TokenPurpose.PasswordReset,
      subject: "u1",
      ttlMs: HOUR,
    });
    const link = await tokens.create({
      purpose: TokenPurpose.SignIn,
      subject: "u1",
      ttlMs: HOUR,
    });
    const otherUser = await tokens.create({
      purpose: TokenPurpose.SignIn,
      subject: "u2",
      ttlMs: HOUR,
    });

    await tokens.invalidate(TokenPurpose.SignIn, "u1");

    expect(
      await tokens.consume(TokenPurpose.SignIn, link.token.expose()),
    ).toStrictEqual(null);
    expect(
      (await tokens.consume(TokenPurpose.SignIn, otherUser.token.expose()))
        ?.subject,
    ).toStrictEqual("u2");
    expect(
      (await tokens.consume(TokenPurpose.PasswordReset, reset.token.expose()))
        ?.subject,
    ).toStrictEqual("u1");
  });
});
