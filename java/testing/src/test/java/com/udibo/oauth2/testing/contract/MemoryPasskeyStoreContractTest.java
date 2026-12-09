package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.PasskeyStore;
import com.udibo.oauth2.testing.MemoryPasskeyStore;

class MemoryPasskeyStoreContractTest implements PasskeyStoreContract {
  @Override
  public PasskeyStore newStore() {
    return new MemoryPasskeyStore();
  }
}
