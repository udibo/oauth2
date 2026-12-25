import { vi } from "vitest";
import type { TestClient, TestUser } from "../_test_fixtures.ts";
import { addClient, addUser, memoryServices } from "./_test_memory_services.ts";
import { runCodeExchangeContractTests } from "./code-exchange.ts";
import { runDeviceCodeExchangeContractTests } from "./device-code-exchange.ts";
import { lockingCodeExchangeServices } from "./_test_locking_code_exchange.ts";
import { lockingDeviceCodeExchangeServices } from "./_test_locking_device_code_exchange.ts";
import { UnlockedRotateTokenService } from "./_test_locking_token_service.ts";
import {
  runTokenRotationContractTests,
  type TokenRotationBarriers,
} from "./token-rotation.ts";

/**
 * How late, in milliseconds of the suites' own timers, the racing call of
 * each store below reaches the store: one millisecond inside the suites'
 * default `blockedAfterMs` of 100.
 */
const LATE_MS = 99;

vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });

interface Barriers {
  afterClaim(): Promise<void>;
}

/**
 * Tracks the calls a suite holds at its barrier. A late call that finds no
 * call held waits for the released ones to finish, so it reaches the store
 * after them, as it would if the suite had released the hold before it
 * arrived.
 */
class HeldCalls {
  #holding = 0;
  readonly #inFlight = new Set<Promise<unknown>>();

  barriers<B extends Barriers>(barriers: B): B {
    return {
      ...barriers,
      afterClaim: async () => {
        this.#holding++;
        try {
          await barriers.afterClaim();
        } finally {
          this.#holding--;
        }
      },
    };
  }

  track<T>(call: Promise<T>): Promise<T> {
    this.#inFlight.add(call);
    const done = (): void => void this.#inFlight.delete(call);
    call.then(done, done);
    return call;
  }

  async afterReleased(): Promise<void> {
    if (this.#holding === 0) await Promise.allSettled([...this.#inFlight]);
  }
}

/**
 * Tracks every call of `held`, and makes every call of `late` reach the
 * store `LATE_MS` later on the fake clock. Its first await lets the caller
 * start its own timer first, as a suite does right after it starts the
 * racing call.
 */
function instrumented<T extends object>(
  target: T,
  calls: HeldCalls,
  methods: { held: keyof T; late: keyof T },
): T {
  return new Proxy(target, {
    get(store, prop) {
      const value = Reflect.get(store, prop, store);
      if (typeof value !== "function") return value;
      const call = (args: unknown[]): Promise<unknown> =>
        Promise.resolve(value.apply(store, args));
      const tracked = (args: unknown[]): Promise<unknown> =>
        prop === methods.held ? calls.track(call(args)) : call(args);
      if (prop === methods.late) {
        return async (...args: unknown[]) => {
          await Promise.resolve();
          await vi.advanceTimersByTimeAsync(LATE_MS);
          await calls.afterReleased();
          return await tracked(args);
        };
      }
      if (prop === methods.held) return (...args: unknown[]) => tracked(args);
      return value.bind(store);
    },
  });
}

function rotationServices(
  barriers: TokenRotationBarriers,
  lateMethod: keyof UnlockedRotateTokenService,
) {
  const { userService, clientService } = memoryServices();
  const calls = new HeldCalls();
  const tokenService = instrumented(
    new UnlockedRotateTokenService(calls.barriers(barriers)),
    calls,
    { held: "rotate", late: lateMethod },
  );
  return { userService, clientService, tokenService };
}

const fault = process.env.LATE_FAULT;

if (fault === "code-replay") {
  runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
    describeName:
      "a store without a code lock whose replay reaches revokeCode late",
    makeServices: (barriers) => {
      const calls = new HeldCalls();
      const services = lockingCodeExchangeServices(calls.barriers(barriers), {
        locksCodes: false,
      });
      return {
        ...services,
        tokenService: instrumented(services.tokenService, calls, {
          held: "exchangeCode",
          late: "revokeCode",
        }),
      };
    },
    addUser,
    addClient,
  });
} else if (fault === "code-racing-exchange") {
  runCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
    describeName:
      "a store without a code lock that claims at commit and whose exchange arrives late",
    makeServices: (barriers) => {
      const calls = new HeldCalls();
      const services = lockingCodeExchangeServices(calls.barriers(barriers), {
        locksCodes: false,
        claimsAtCommit: true,
      });
      return {
        ...services,
        tokenService: instrumented(services.tokenService, calls, {
          held: "exchangeCode",
          late: "exchangeCode",
        }),
      };
    },
    addUser,
    addClient,
  });
} else if (fault === "device-racing-exchange") {
  runDeviceCodeExchangeContractTests<{ client: TestClient; user: TestUser }>({
    describeName:
      "a store without a device code lock whose exchange arrives late",
    makeServices: (barriers) => {
      const calls = new HeldCalls();
      const services = lockingDeviceCodeExchangeServices(
        calls.barriers(barriers),
        { locksDeviceCodes: false, awaitsBarrier: true },
      );
      return {
        ...services,
        tokenService: instrumented(services.tokenService, calls, {
          held: "exchangeDeviceCode",
          late: "exchangeDeviceCode",
        }),
      };
    },
    addUser,
    addClient,
  });
} else if (fault === "rotation-revoke-family") {
  runTokenRotationContractTests<{ client: TestClient; user: TestUser }>({
    describeName:
      "a store whose rotate takes no family lock and whose revokeFamily arrives late",
    makeServices: (barriers) => rotationServices(barriers, "revokeFamily"),
    addUser,
    addClient,
  });
}
