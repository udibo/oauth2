package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.ListableSessionService;

class TableListableSessionServiceContractTest implements ListableSessionServiceContract {
  @Override
  public SessionServiceFixture<? extends ListableSessionService> newFixture() {
    return SessionServiceFixtures.fixture();
  }
}
