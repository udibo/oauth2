package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.EncryptedCookieSessionStore;
import com.udibo.oauth2.bff.SessionStore;
import java.time.Duration;

class EncryptedCookieSessionStoreContractTest implements SessionStoreContract {
  private static final Secret SECRET = Secret.of("contract-session-cookie-secret-32b!");

  @Override
  public SessionStore newStore() {
    return EncryptedCookieSessionStore.builder(SECRET).build();
  }

  @Override
  public boolean destroyClearsRead() {
    return false;
  }

  @Override
  public SessionStore newBoundedStore(Duration maxAge) {
    return EncryptedCookieSessionStore.builder(SECRET).maxAge(maxAge).build();
  }
}
