package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.MfaStore;
import com.udibo.oauth2.testing.MemoryMfaStore;

class MemoryMfaStoreContractTest implements MfaStoreContract {
  @Override
  public MfaStore newStore() {
    return new MemoryMfaStore();
  }
}
