import { Secret } from "../../models/secret.ts";
import type { CodeExchange } from "../../server/services/token.ts";
import { saveIssuedToken } from "../../server/grants/grant.ts";
import type { AuthorizationCode } from "../../models/authorization-code.ts";
import type { Token } from "../../models/token.ts";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import {
  MemoryAuthorizationCodeService,
  MemoryClientService,
  MemoryTokenStore,
  MemoryUserService,
} from "../services.ts";
import type {
  CodeExchangeBarriers,
  CodeExchangeContractServices,
} from "./code-exchange.ts";

type TestCode = AuthorizationCode<{ client: TestClient; user: TestUser }>;
type TestToken = Token<{ client: TestClient; user: TestUser }>;

class CodeLocks {
  readonly #tails = new Map<string, Promise<void>>();

  async hold<T>(code: string, critical: () => Promise<T>): Promise<T> {
    const previous = this.#tails.get(code) ?? Promise.resolve();
    const released = Promise.withResolvers<void>();
    const tail = previous.then(() => released.promise);
    this.#tails.set(code, tail);
    await previous;
    try {
      return await critical();
    } finally {
      released.resolve();
      if (this.#tails.get(code) === tail) this.#tails.delete(code);
    }
  }
}

class LockingAuthorizationCodeService extends MemoryAuthorizationCodeService<{
  client: TestClient;
  user: TestUser;
}> {
  readonly #locks: CodeLocks;

  constructor(
    services: {
      clientService: MemoryClientService<{
        client: TestClient;
        user: TestUser;
      }>;
      userService: MemoryUserService<TestUser>;
    },
    locks: CodeLocks,
  ) {
    super(services);
    this.#locks = locks;
  }

  override revoke(code: string): Promise<boolean> {
    return this.#locks.hold(code, () => this.revokeHeld(code));
  }

  revokeHeld(code: string): Promise<boolean> {
    return super.revoke(code);
  }
}

class LockingCodeExchangeTokenService extends MemoryTokenStore<{
  client: TestClient;
  user: TestUser;
}> {
  readonly #locks: CodeLocks;
  readonly #codes: LockingAuthorizationCodeService;
  readonly #barriers: CodeExchangeBarriers;
  readonly #awaitsBarrier: boolean;
  readonly #locksCodes: boolean;
  readonly #claimsAtCommit: boolean;

  constructor(
    services: {
      clientService: MemoryClientService<{
        client: TestClient;
        user: TestUser;
      }>;
      userService: MemoryUserService<TestUser>;
    },
    codes: LockingAuthorizationCodeService,
    locks: CodeLocks,
    barriers: CodeExchangeBarriers,
    shape: {
      awaitsBarrier: boolean;
      locksCodes: boolean;
      claimsAtCommit: boolean;
    },
  ) {
    super(services);
    this.#codes = codes;
    this.#locks = locks;
    this.#barriers = barriers;
    this.#awaitsBarrier = shape.awaitsBarrier;
    this.#locksCodes = shape.locksCodes;
    this.#claimsAtCommit = shape.claimsAtCommit;
  }

  override readonly exchangeCode = (
    code: string,
    _authorizationCode: TestCode,
    token: TestToken,
  ): Promise<CodeExchange<TestToken>> =>
    this.#locked(code, async () => {
      const pending = { ...token, code: new Secret(code) };
      if (this.#claimsAtCommit) {
        if (!(await this.#codes.get(code))) return { kind: "claimed" };
      } else if (!(await this.#codes.revokeHeld(code))) {
        return { kind: "claimed" };
      }
      if (this.#awaitsBarrier) {
        await this.#barriers.afterClaim();
      } else {
        await crypto.subtle.digest(
          "SHA-256",
          new TextEncoder().encode(pending.accessToken.expose()),
        );
      }
      await saveIssuedToken(this, pending);
      if (this.#claimsAtCommit) await this.#codes.revokeHeld(code);
      return { kind: "exchanged", token };
    });

  override revokeCode(
    code: string,
    client?: TestClient,
    codeVerifierHash?: string,
  ): Promise<boolean> {
    return this.#locked(code, () =>
      super.revokeCode(code, client, codeVerifierHash),
    );
  }

  #locked<T>(code: string, critical: () => Promise<T>): Promise<T> {
    return this.#locksCodes ? this.#locks.hold(code, critical) : critical();
  }
}

/**
 * Builds a code store and token service shaped like a database-backed pair:
 * `exchangeCode` awaits between its claim and its insert. By default both
 * become visible only when it commits, and `exchangeCode`, `revokeCode` and
 * the code store's `revoke` serialize on a per-code lock. `shape` drops the
 * lock, so the claim is visible before the insert, or leaves the barrier
 * unwired, to prove `runCodeExchangeContractTests` fails such a store.
 * `claimsAtCommit` keeps the claim invisible until the insert without a
 * lock, so an overlapping exchange claims the code too.
 */
export function lockingCodeExchangeServices(
  barriers: CodeExchangeBarriers,
  shape: {
    awaitsBarrier?: boolean;
    locksCodes?: boolean;
    claimsAtCommit?: boolean;
  } = {},
): CodeExchangeContractServices<{ client: TestClient; user: TestUser }> {
  const userService = new MemoryUserService<TestUser>();
  const clientService = new MemoryClientService<{
    client: TestClient;
    user: TestUser;
  }>({
    userService,
  });
  const locks = new CodeLocks();
  const authorizationCodeService = new LockingAuthorizationCodeService(
    { clientService, userService },
    locks,
  );
  const tokenService = new LockingCodeExchangeTokenService(
    { clientService, userService },
    authorizationCodeService,
    locks,
    barriers,
    {
      awaitsBarrier: shape.awaitsBarrier ?? true,
      locksCodes: shape.locksCodes ?? true,
      claimsAtCommit: shape.claimsAtCommit ?? shape.locksCodes ?? true,
    },
  );
  return { userService, clientService, authorizationCodeService, tokenService };
}
