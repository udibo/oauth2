package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.PasskeyChallengeStore;
import com.udibo.oauth2.testing.MemoryPasskeyChallengeStore;

class MemoryPasskeyChallengeStoreContractTest implements PasskeyChallengeStoreContract {
  @Override
  public PasskeyChallengeStore newStore() {
    return new MemoryPasskeyChallengeStore();
  }
}
