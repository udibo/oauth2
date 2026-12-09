package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.DpopReplayStore;
import com.udibo.oauth2.MemoryDpopReplayStore;

class MemoryDpopReplayStoreContractTest implements DpopReplayStoreContract {
  @Override
  public DpopReplayStore newStore() {
    return MemoryDpopReplayStore.create();
  }
}
