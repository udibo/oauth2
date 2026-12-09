package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.ScopeDecision;
import com.udibo.oauth2.TokenPolicy;
import com.udibo.oauth2.User;
import java.time.Instant;
import org.jspecify.annotations.Nullable;

/** A policy that grants a scope of its own choosing and sets no expiries also meets the suite. */
class NarrowingTokenPolicyContractTest
    implements TokenPolicyContract<
        NarrowingTokenPolicyContractTest.App, NarrowingTokenPolicyContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  @Override
  public TokenPolicy<App, Person> newPolicy() {
    return new TokenPolicy<>() {
      @Override
      public ScopeDecision acceptedScope(App client, @Nullable Person user, @Nullable Scope scope) {
        return ScopeDecision.grant(Scope.of("read"));
      }

      @Override
      public @Nullable Instant accessTokenExpiresAt(
          App client, @Nullable Person user, @Nullable Scope scope) {
        return null;
      }

      @Override
      public @Nullable Instant refreshTokenExpiresAt(
          App client, Person user, @Nullable Scope scope) {
        return null;
      }

      @Override
      public @Nullable Instant refreshTokenFamilyExpiresAt(
          App client, @Nullable Person user, Instant familyCreatedAt, @Nullable Scope scope) {
        return null;
      }
    };
  }

  @Override
  public App client() {
    return new App("client-1");
  }

  @Override
  public Person user() {
    return new Person("u1");
  }
}
