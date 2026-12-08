package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.DiscoveryCache;
import com.udibo.oauth2.MemoryDiscoveryCache;

class MemoryDiscoveryCacheContractTest implements DiscoveryCacheContract {
  @Override
  public DiscoveryCache newCache() {
    return MemoryDiscoveryCache.create();
  }
}
