import { Secret } from "../models/secret.ts";
import { setTimeout as delay } from "node:timers/promises";
import { assert, describe, expect, it } from "vitest";
import { thrown } from "../_test_assert.ts";
import {
  IndexedDBRefreshTokenStorage,
  SessionStorageAuthRequestStorage,
} from "./browser-storage.ts";

type Handler = (() => void) | null;

interface FakeRequest {
  result: unknown;
  error: DOMException | null;
  onsuccess: Handler;
  onerror: Handler;
  onupgradeneeded: Handler;
  onblocked: Handler;
}

interface FakeTransaction {
  oncomplete: Handler;
  onerror: Handler;
  objectStore(name: string): {
    get(key: string): FakeRequest;
    put(value: unknown, key: string): FakeRequest;
    delete(key: string): FakeRequest;
  };
}

interface DatabaseRecord {
  version: number;
  stores: Map<string, Map<string, unknown>>;
  openHandles: number;
}

function newRequest(): FakeRequest {
  return {
    result: undefined,
    error: null,
    onsuccess: null,
    onerror: null,
    onupgradeneeded: null,
    onblocked: null,
  };
}

function storeRequest(
  run: () => unknown,
  transaction: FakeTransaction,
): FakeRequest {
  const request = newRequest();
  queueMicrotask(() => {
    request.result = run();
    request.onsuccess?.();
    queueMicrotask(() => transaction.oncomplete?.());
  });
  return request;
}

function fakeDatabase(record: DatabaseRecord): IDBDatabase {
  const database = {
    get version(): number {
      return record.version;
    },
    objectStoreNames: {
      contains: (name: string) => record.stores.has(name),
    },
    createObjectStore(name: string): void {
      record.stores.set(name, new Map());
    },
    close(): void {
      record.openHandles--;
    },
    transaction(storeName: string): FakeTransaction {
      if (!record.stores.has(storeName)) {
        throw new DOMException(
          `no object store named ${storeName}`,
          "NotFoundError",
        );
      }
      const transaction: FakeTransaction = {
        oncomplete: null,
        onerror: null,
        objectStore: (name: string) => {
          const entries = record.stores.get(name)!;
          return {
            get: (key: string) =>
              storeRequest(() => entries.get(key), transaction),
            put: (value: unknown, key: string) =>
              storeRequest(() => entries.set(key, value), transaction),
            delete: (key: string) =>
              storeRequest(() => entries.delete(key), transaction),
          };
        },
      };
      return transaction;
    },
  };
  return database as unknown as IDBDatabase;
}

interface FakeIndexedDB extends Disposable {
  openHandles(name: string): number;
}

function installFakeIndexedDB(
  options: { blockVersionChangesUntil?: Promise<void> } = {},
): FakeIndexedDB {
  const databases = new Map<string, DatabaseRecord>();
  const factory = {
    open(name: string, version?: number): FakeRequest {
      const request = newRequest();
      queueMicrotask(async () => {
        let record = databases.get(name);
        if (!record) {
          record = { version: 0, stores: new Map(), openHandles: 0 };
          databases.set(name, record);
        }
        const target = version ?? Math.max(record.version, 1);
        if (target < record.version) {
          request.error = new DOMException("version too low", "VersionError");
          request.onerror?.();
          return;
        }
        if (
          target > record.version &&
          record.version > 0 &&
          options.blockVersionChangesUntil
        ) {
          request.onblocked?.();
          await options.blockVersionChangesUntil;
        }
        request.result = fakeDatabase(record);
        record.openHandles++;
        if (target > record.version) {
          record.version = target;
          request.onupgradeneeded?.();
        }
        request.onsuccess?.();
      });
      return request;
    },
  };
  (globalThis as unknown as { indexedDB: IDBFactory }).indexedDB =
    factory as unknown as IDBFactory;
  return {
    openHandles: (name) => databases.get(name)?.openHandles ?? 0,
    [Symbol.dispose]: () => {
      delete (globalThis as { indexedDB?: IDBFactory }).indexedDB;
    },
  };
}

describe("IndexedDBRefreshTokenStorage (SSR / no-IndexedDB runtime)", () => {
  it("get returns null when indexedDB is unavailable", async () => {
    const storage = new IndexedDBRefreshTokenStorage({ clientId: "web-app" });
    expect(await storage.get()).toBe(null);
  });

  it("set is a no-op when indexedDB is unavailable", async () => {
    const storage = new IndexedDBRefreshTokenStorage({ clientId: "web-app" });
    await storage.set(new Secret("ignored"));
    expect(await storage.get()).toBe(null);
  });

  it("clear is a no-op when indexedDB is unavailable", async () => {
    const storage = new IndexedDBRefreshTokenStorage({ clientId: "web-app" });
    await storage.clear();
    expect(await storage.get()).toBe(null);
  });
});

describe("IndexedDBRefreshTokenStorage", () => {
  it("refuses an empty clientId, which would put every client in one slot", () => {
    thrown(
      () => new IndexedDBRefreshTokenStorage({ clientId: "" }),
      TypeError,
      "`clientId` is required",
    );
  });

  it("keeps a separate refresh token per client on one origin", async () => {
    using _indexedDB = installFakeIndexedDB();
    const first = new IndexedDBRefreshTokenStorage({ clientId: "app-a" });
    const second = new IndexedDBRefreshTokenStorage({ clientId: "app-b" });

    await first.set(new Secret("token-a"));
    await second.set(new Secret("token-b"));

    expect((await first.get())?.expose()).toBe("token-a");
    expect((await second.get())?.expose()).toBe("token-b");

    await second.clear();
    expect((await first.get())?.expose()).toBe("token-a");
    expect(await second.get()).toBe(null);
  });

  it("creates a store the existing database does not have yet", async () => {
    using _indexedDB = installFakeIndexedDB();
    const original = new IndexedDBRefreshTokenStorage({ clientId: "app-a" });
    await original.set(new Secret("token-a"));

    const renamed = new IndexedDBRefreshTokenStorage({
      clientId: "app-a",
      storeName: "refresh-token-v2",
    });

    await renamed.set(new Secret("token-v2"));
    expect((await renamed.get())?.expose()).toBe("token-v2");
    expect(
      (await original.get())?.expose(),
      "adding a store must not disturb the one already there",
    ).toBe("token-a");
  });

  it("rejects a write while another connection blocks the store's creation", async () => {
    const unblock = Promise.withResolvers<void>();
    using _indexedDB = installFakeIndexedDB({
      blockVersionChangesUntil: unblock.promise,
    });
    await new IndexedDBRefreshTokenStorage({
      clientId: "app-a",
      storeName: "existing",
    }).set(new Secret("token-existing"));
    const storage = new IndexedDBRefreshTokenStorage({ clientId: "app-a" });

    const write = storage.set(new Secret("token-rotated")).then(
      () => "resolved",
      (error: unknown) => error,
    );
    await delay(0);
    unblock.resolve();
    const outcome = await write;

    assert(
      outcome instanceof DOMException,
      "a write that could not reach the store must not resolve as if it had",
    );
    expect(outcome.message).toContain("blocked");
  });

  it("closes the connection that opens after a blocked upgrade", async () => {
    const unblock = Promise.withResolvers<void>();
    using indexedDB = installFakeIndexedDB({
      blockVersionChangesUntil: unblock.promise,
    });
    await new IndexedDBRefreshTokenStorage({
      clientId: "app-a",
      storeName: "existing",
    }).set(new Secret("token-existing"));
    const storage = new IndexedDBRefreshTokenStorage({ clientId: "app-a" });

    await storage.set(new Secret("token-rotated")).catch(() => {});
    unblock.resolve();
    await delay(0);

    expect(indexedDB.openHandles("@udibo/oauth2")).toBe(0);
    await storage.set(new Secret("token-rotated"));
    expect((await storage.get())?.expose()).toBe("token-rotated");
  });

  it("round-trips through a database that did not exist yet", async () => {
    using _indexedDB = installFakeIndexedDB();
    const storage = new IndexedDBRefreshTokenStorage({
      clientId: "app-a",
      databaseName: "other-db",
    });

    expect(await storage.get()).toBe(null);
    await storage.set(new Secret("token-a"));
    expect((await storage.get())?.expose()).toBe("token-a");
    await storage.clear();
    expect(await storage.get()).toBe(null);
  });
});

describe("SessionStorageAuthRequestStorage", () => {
  it("get returns null when sessionStorage is unavailable (SSR)", () => {
    const storage = new SessionStorageAuthRequestStorage();
    expect(storage.get("any-state")).toBe(null);
  });

  it("set / delete / clear are no-ops without sessionStorage", () => {
    const storage = new SessionStorageAuthRequestStorage();
    storage.set("s", { codeVerifier: new Secret("v"), createdAt: Date.now() });
    storage.delete("s");
    storage.clear();
  });

  it("uses sessionStorage when available", () => {
    const backing = new Map<string, string>();
    const storage = {
      length: 0,
      getItem: (k: string) => backing.get(k) ?? null,
      setItem: (k: string, v: string) => {
        backing.set(k, v);
      },
      removeItem: (k: string) => {
        backing.delete(k);
      },
      clear: () => backing.clear(),
      key: (i: number) => Array.from(backing.keys())[i] ?? null,
    };
    Object.defineProperty(storage, "length", {
      get: () => backing.size,
    });
    (globalThis as unknown as { sessionStorage: Storage }).sessionStorage =
      storage as unknown as Storage;

    try {
      const sStore = new SessionStorageAuthRequestStorage();
      const record = {
        codeVerifier: new Secret("v"),
        returnTo: "/dashboard",
        createdAt: Date.now(),
      };
      sStore.set("state-1", record);
      const fetched = sStore.get("state-1");
      expect(fetched?.codeVerifier?.expose()).toStrictEqual("v");
      expect(fetched?.returnTo).toStrictEqual("/dashboard");

      sStore.delete("state-1");
      expect(sStore.get("state-1")).toBe(null);

      sStore.set("state-2", record);
      expect(sStore.take("state-2")?.codeVerifier?.expose()).toStrictEqual("v");
      expect(sStore.take("state-2")).toBe(null);
      expect(backing.has("oauth2:auth-req:state-2")).toBe(false);
    } finally {
      delete (globalThis as { sessionStorage?: Storage }).sessionStorage;
    }
  });

  it("prunes entries past ttlMs and treats them as missing", () => {
    const backing = new Map<string, string>();
    const storage = {
      get length() {
        return backing.size;
      },
      getItem: (k: string) => backing.get(k) ?? null,
      setItem: (k: string, v: string) => {
        backing.set(k, v);
      },
      removeItem: (k: string) => {
        backing.delete(k);
      },
      clear: () => backing.clear(),
      key: (i: number) => Array.from(backing.keys())[i] ?? null,
    };
    (globalThis as unknown as { sessionStorage: Storage }).sessionStorage =
      storage as unknown as Storage;

    try {
      const sStore = new SessionStorageAuthRequestStorage({ ttlMs: 50 });
      sStore.set("stale", {
        codeVerifier: new Secret("v"),
        createdAt: Date.now() - 10_000,
      });
      expect(sStore.get("stale")).toBe(null);
      expect(backing.has("oauth2:auth-req:stale")).toBe(false);
    } finally {
      delete (globalThis as { sessionStorage?: Storage }).sessionStorage;
    }
  });
});
