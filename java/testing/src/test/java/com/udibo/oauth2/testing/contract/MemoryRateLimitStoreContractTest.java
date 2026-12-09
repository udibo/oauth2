package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.MemoryRateLimitStore;
import com.udibo.oauth2.identity.RateLimitStore;

class MemoryRateLimitStoreContractTest implements RateLimitStoreContract {
  @Override
  public RateLimitStore newStore() {
    return new MemoryRateLimitStore();
  }
}
