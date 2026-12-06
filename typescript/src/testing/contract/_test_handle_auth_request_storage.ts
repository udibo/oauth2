import { setTimeout as delay } from "node:timers/promises";
import {
  type AuthRequestRecord,
  type AuthRequestStorage,
  restoreAuthRequestRecord,
  storedAuthRequestRecord,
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
  /**
   * take claims a row atomically but only hides it from the handle that
   * took it; other handles still read it.
   */
  hidesTakenRowFromTakerOnly?: boolean;
}

class Handle implements AuthRequestStorage {
  readonly #backing: Map<string, string>;
  readonly #claimed: Set<string>;
  readonly #shape: HandleStoreShape;
  readonly #buffer = new Map<string, string>();
  readonly #takenHere = new Set<string>();
  #closed = false;

  constructor(
    backing: Map<string, string>,
    claimed: Set<string>,
    shape: HandleStoreShape,
  ) {
    this.#backing = backing;
    this.#claimed = claimed;
    this.#shape = shape;
  }

  get #rows(): Map<string, string> {
    if (this.#closed) throw new Error("handle is closed");
    return this.#shape.buffersWritesPerHandle ? this.#buffer : this.#backing;
  }

  async set(state: string, record: AuthRequestRecord): Promise<void> {
    await delay(0);
    this.#rows.set(state, JSON.stringify(storedAuthRequestRecord(record)));
  }

  async get(state: string): Promise<AuthRequestRecord | null> {
    await delay(0);
    if (this.#takenHere.has(state)) return null;
    const row = this.#rows.get(state);
    return row === undefined ? null : restoreAuthRequestRecord(JSON.parse(row));
  }

  async take(state: string): Promise<AuthRequestRecord | null> {
    await delay(0);
    const rows = this.#rows;
    const row = rows.get(state);
    if (this.#shape.hidesTakenRowFromTakerOnly) {
      if (row === undefined || this.#claimed.has(state)) return null;
      this.#claimed.add(state);
      this.#takenHere.add(state);
      return restoreAuthRequestRecord(JSON.parse(row));
    }
    if (this.#shape.takeReadsThenDeletes) await delay(1);
    rows.delete(state);
    return row === undefined ? null : restoreAuthRequestRecord(JSON.parse(row));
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
  let claimed = new Set<string>();
  return {
    makeStore: () => {
      backing = new Map();
      claimed = new Set();
      return new Handle(backing, claimed, shape);
    },
    openHandle: () => new Handle(backing, claimed, shape),
    closeHandle: (store) => (store as Handle).close(),
  };
}
