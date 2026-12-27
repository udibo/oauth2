import type {
  DiscoveryCache,
  DiscoveryCacheEntry,
} from "../../client/discovery-cache.ts";
import type { AuthorizationServerMetadata } from "../../models/responses.ts";
import { runDiscoveryCacheContractTests } from "./discovery-cache.ts";

type Load = () => Promise<AuthorizationServerMetadata>;

class LoadPerCallerCache implements DiscoveryCache {
  #entries = new Map<string, DiscoveryCacheEntry>();

  async resolve(issuer: string, load: Load): Promise<DiscoveryCacheEntry> {
    const cached = this.#entries.get(issuer);
    if (cached) return cached;
    const entry = { metadata: await load(), expiresAtMs: Infinity };
    this.#entries.set(issuer, entry);
    return entry;
  }
}

class RetryingWaiterCache implements DiscoveryCache {
  #entries = new Map<string, DiscoveryCacheEntry>();
  #locks = new Map<string, Promise<void>>();

  async resolve(issuer: string, load: Load): Promise<DiscoveryCacheEntry> {
    const cached = this.#entries.get(issuer);
    if (cached) return cached;
    const previous = this.#locks.get(issuer) ?? Promise.resolve();
    const done = Promise.withResolvers<void>();
    this.#locks.set(issuer, done.promise);
    await previous;
    try {
      const loaded = this.#entries.get(issuer);
      if (loaded) return loaded;
      const entry = { metadata: await load(), expiresAtMs: Infinity };
      this.#entries.set(issuer, entry);
      return entry;
    } finally {
      done.resolve();
    }
  }
}

runDiscoveryCacheContractTests({
  describeName: "a cache that loads once per caller",
  makeCache: () => new LoadPerCallerCache(),
});

runDiscoveryCacheContractTests({
  describeName: "a cache whose waiters load again after a failure",
  makeCache: () => new RetryingWaiterCache(),
});
