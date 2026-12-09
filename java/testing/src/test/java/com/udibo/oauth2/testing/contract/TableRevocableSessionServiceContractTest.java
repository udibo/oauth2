package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.identity.RevocableSessionService;

class TableRevocableSessionServiceContractTest implements RevocableSessionServiceContract {
  @Override
  public SessionServiceFixture<? extends RevocableSessionService> newFixture() {
    return SessionServiceFixtures.fixture();
  }
}
