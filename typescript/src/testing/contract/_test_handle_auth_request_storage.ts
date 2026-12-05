import { setTimeout as delay } from "node:timers/promises";
import type {
  AuthRequestRecord,
  AuthRequestStorage,
} from "../../client/storage.ts";
import type { AuthRequestStorageContractOptions } from "./auth-request-storage.ts";

type HandleOptions = Pick<
  AuthRequestStorageContractOptions,
  "makeStore" | "openHandle" | "closeHandle"
>;

/** How a handle-backed test store misbehaves, to prove the suite catches it. */
export interface HandleStoreShape {
  /** take reads, yields to other connections, then deletes. */
  takeReadsThenDeletes?: boolean;
  /** Writes stay in the handle's own buffer and are lost when it closes. */
  buffersWritesPerHandle?: boolean;
}

class Handle implements AuthRequestStorage {
  readonly #backing: Map<string, string>;
  readonly #shape: HandleStoreShape;
  readonly #buffer = new Map<string, string>();
  #closed = false;

  constructor(backing: Map<string, string>, shape: HandleStoreShape) {
    this.#backing = backing;
    this.#shape = shape;
  }

  get #rows(): Map<string, string> {
    if (this.#closed) throw new Error("handle is closed");
    return this.#shape.buffersWritesPerHandle ? this.#buffer : this.#backing;
  }

  async set(state: string, record: AuthRequestRecord): Promise<void> {
    await delay(0);
    this.#rows.set(state, JSON.stringify(record));
  }

  async get(state: string): Promise<AuthRequestRecord | null> {
    await delay(0);
    const row = this.#rows.get(state);
    return row === undefined ? null : JSON.parse(row);
  }

  async take(state: string): Promise<AuthRequestRecord | null> {
    await delay(0);
    const rows = this.#rows;
    const row = rows.get(state);
    if (this.#shape.takeReadsThenDeletes) await delay(1);
    rows.delete(state);
    return row === undefined ? null : JSON.parse(row);
  }

  async delete(state: string): Promise<void> {
    await delay(0);
    this.#rows.delete(state);
  }

  async clear(): Promise<void> {
    await delay(0);
    this.#rows.clear();
  }

  close(): void {
    this.#closed = true;
  }
}

/**
 * A store shaped like a database each worker reaches through its own
 * connection: records are serialized into one shared backing map per test,
 * and a closed handle refuses every call.
 */
export function handleBackedStorage(
  shape: HandleStoreShape = {},
): HandleOptions {
  let backing = new Map<string, string>();
  return {
    makeStore: () => {
      backing = new Map();
      return new Handle(backing, shape);
    },
    openHandle: () => new Handle(backing, shape),
    closeHandle: (store) => (store as Handle).close(),
  };
}
