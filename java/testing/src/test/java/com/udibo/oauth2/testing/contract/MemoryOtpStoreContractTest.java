package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.OtpStore;
import com.udibo.oauth2.testing.MemoryOtpStore;

class MemoryOtpStoreContractTest implements OtpStoreContract {
  @Override
  public OtpStore newStore() {
    return new MemoryOtpStore();
  }
}
