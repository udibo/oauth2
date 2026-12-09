package com.udibo.oauth2.conformance;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.testing.contract.IdentityUserContractProfile;
import com.udibo.oauth2.testing.contract.IdentityUserStoreContract;
import com.udibo.oauth2.testing.contract.IdentityUserStoreFixture;
import java.util.Map;

/** The identity harness's user store passes the shared identity-user-store contract. */
class IdentityHarnessUsersContractTest
    implements IdentityUserStoreContract<IdentityHarnessUsers.User> {
  @Override
  public IdentityUserStoreFixture<IdentityHarnessUsers.User> newFixture() {
    IdentityHarnessUsers store = new IdentityHarnessUsers(point -> false);
    return new IdentityUserStoreFixture<>() {
      @Override
      public IdentityUserStore<IdentityHarnessUsers.User> store() {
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
            Map.of("login", "login" + sequence, "email", email), "login" + sequence, email);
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
        return store.peek(userId).verified();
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
        store.failNextReset(IdentityHarnessUsers.ResetStep.valueOf(step.name()));
      }
    };
  }

  @Override
  public boolean legacyCredentials() {
    return true;
  }
}
