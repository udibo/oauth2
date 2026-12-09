package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.bff.MemorySessionStore;
import com.udibo.oauth2.bff.SessionStore;

class MemorySessionStoreContractTest implements SessionStoreContract {
  @Override
  public SessionStore newStore() {
    return MemorySessionStore.create();
  }
}
