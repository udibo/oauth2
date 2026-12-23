package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.TokenFlowStore;
import com.udibo.oauth2.testing.MemoryTokenFlowStore;

class MemoryTokenFlowStoreContractTest implements TokenFlowStoreContract {
  @Override
  public TokenFlowStore newStore() {
    return new MemoryTokenFlowStore();
  }
}
