package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.DiscoveryCache;
import com.udibo.oauth2.DiscoveryEntry;
import java.time.Instant;
import java.util.concurrent.ConcurrentHashMap;

/** A cache that does not coalesce loads still passes the cases that apply to it. */
class NonCoalescingContractTest implements DiscoveryCacheContract {
  @Override
  public DiscoveryCache newCache() {
    ConcurrentHashMap<String, DiscoveryEntry> entries = new ConcurrentHashMap<>();
    return (issuer, load) -> {
      DiscoveryEntry hit = entries.get(issuer);
      if (hit != null) {
        return hit;
      }
      DiscoveryEntry entry = new DiscoveryEntry(load.load(), Instant.MAX);
      entries.put(issuer, entry);
      return entry;
    };
  }

  @Override
  public boolean coalescesLoads() {
    return false;
  }
}
