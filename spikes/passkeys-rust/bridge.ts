/**
 * Line-delimited JSON bridge to the TypeScript test authenticator, so the Rust
 * spike can run whole ceremonies against the same software authenticator the
 * TypeScript suite uses. One JSON command per stdin line, one JSON reply per
 * stdout line.
 *
 * @module
 */
import { createInterface } from "node:readline";

import { decodeBase64Url } from "../../src/utils/_encoding.ts";

import {
  MemoryPasskeyChallengeStore,
  MemoryPasskeyStore,
  PasskeyService,
  type Passkey,
} from "../../src/identity/passkeys/service.ts";
import {
  TestPasskeyAuthenticator,
  type TestPasskeyAuthenticatorOptions,
} from "../../src/testing/passkey-authenticator.ts";

let authenticator: TestPasskeyAuthenticator | undefined;

for await (const line of createInterface({ input: process.stdin })) {
  if (line.trim() === "") continue;
  const command = JSON.parse(line) as {
    cmd: "new" | "register" | "authenticate" | "tsVerify";
    passkey?: Record<string, unknown>;
    config?: TestPasskeyAuthenticatorOptions;
    options?: unknown;
    overrides?: Record<string, unknown>;
  };
  try {
    if (command.cmd === "new") {
      authenticator = new TestPasskeyAuthenticator(command.config!);
      process.stdout.write(JSON.stringify({ ok: true }) + "\n");
    } else if (command.cmd === "register") {
      const response = await authenticator!.register(
        command.options as never,
        command.overrides ?? {},
      );
      process.stdout.write(JSON.stringify({ ok: true, response }) + "\n");
    } else if (command.cmd === "tsVerify") {
      const row = command.passkey!;
      const passkey = {
        ...row,
        publicKey: decodeBase64Url(row.publicKey as string),
        createdAt: new Date(),
        lastUsedAt: null,
      } as unknown as Passkey;
      const store = new MemoryPasskeyStore();
      await store.addPasskey(passkey, 25);
      const service = new PasskeyService({
        store,
        challenges: new MemoryPasskeyChallengeStore(),
      });
      const relyingParty = {
        id: passkey.rpId,
        name: "Example",
        origins: [`https://${passkey.rpId}`],
      };
      const signIn = await service.startAuthentication({ relyingParty });
      const result = await service.finishAuthentication({
        relyingParty,
        ceremonyId: signIn.ceremonyId,
        response: await authenticator!.authenticate(signIn.options),
      });
      process.stdout.write(JSON.stringify({ ok: true, result }) + "\n");
    } else {
      const response = await authenticator!.authenticate(
        command.options as never,
        command.overrides ?? {},
      );
      process.stdout.write(JSON.stringify({ ok: true, response }) + "\n");
    }
  } catch (error) {
    process.stdout.write(
      JSON.stringify({ ok: false, error: String(error) }) + "\n",
    );
  }
}
