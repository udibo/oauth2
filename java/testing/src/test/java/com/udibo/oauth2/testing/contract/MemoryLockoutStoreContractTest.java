package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.LockoutStore;
import com.udibo.oauth2.testing.MemoryLockoutStore;

class MemoryLockoutStoreContractTest implements LockoutStoreContract {
  @Override
  public LockoutStore newStore() {
    return new MemoryLockoutStore();
  }
}
