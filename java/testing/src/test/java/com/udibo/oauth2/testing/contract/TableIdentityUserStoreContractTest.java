package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.testing.TableIdentityUserStore;
import java.util.Map;
import org.junit.jupiter.api.Nested;

class TableIdentityUserStoreContractTest {
  static IdentityUserStoreFixture<TableIdentityUserStore.User> fixture() {
    TableIdentityUserStore store = new TableIdentityUserStore();
    return new IdentityUserStoreFixture<>() {
      @Override
      public IdentityUserStore<TableIdentityUserStore.User> store() {
        return store;
      }

      @Override
      public String unknownUserId() {
        return "user-999";
      }

      @Override
      public IdentityUserContractProfile profile(int sequence) {
        String email = "user" + sequence + "@example.com";
        return new IdentityUserContractProfile(
            Map.of("identifier", "login" + sequence, "email", email), "login" + sequence, email);
      }

      @Override
      public void removeCredential(String userId) {
        store.removeCredential(userId);
      }

      @Override
      public void setEmail(String userId, String email) {
        store.setEmail(userId, email);
      }

      @Override
      public boolean isEmailVerified(String userId) {
        return store.isEmailVerified(userId);
      }

      @Override
      public void setLegacyCredential(String userId, Secret hash) {
        store.setLegacyCredential(userId, hash);
      }

      @Override
      public String startSession(String userId) {
        return store.startSession(userId);
      }

      @Override
      public boolean isSessionLive(String sessionId) {
        return store.isSessionLive(sessionId);
      }

      @Override
      public void failNextReset(ResetStep step) {
        store.failNextReset(TableIdentityUserStore.Step.valueOf(step.name()));
      }
    };
  }

  @Nested
  class WithLegacy implements IdentityUserStoreContract<TableIdentityUserStore.User> {
    @Override
    public IdentityUserStoreFixture<TableIdentityUserStore.User> newFixture() {
      return fixture();
    }

    @Override
    public boolean legacyCredentials() {
      return true;
    }
  }

  @Nested
  class WithoutLegacy implements IdentityUserStoreContract<TableIdentityUserStore.User> {
    @Override
    public IdentityUserStoreFixture<TableIdentityUserStore.User> newFixture() {
      return fixture();
    }
  }
}
