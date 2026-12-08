package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AuthRequestStorage;
import com.udibo.oauth2.MemoryAuthRequestStorage;

class MemoryAuthRequestStorageContractTest implements AuthRequestStorageContract {
  @Override
  public AuthRequestStorage newStorage() {
    return MemoryAuthRequestStorage.create();
  }

  @Override
  public ClearScope clearScope() {
    return ClearScope.SCOPED;
  }
}
