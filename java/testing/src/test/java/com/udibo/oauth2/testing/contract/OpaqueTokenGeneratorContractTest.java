package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.AccessTokenExtensions;
import com.udibo.oauth2.AccessTokenRequest;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.ResourcePolicy;
import com.udibo.oauth2.ResourcePolicyContext;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.User;
import org.junit.jupiter.api.Test;

class OpaqueTokenGeneratorContractTest
    implements TokenGeneratorContract<
        OpaqueTokenGeneratorContractTest.App, OpaqueTokenGeneratorContractTest.Person> {
  record App(String id) implements Client {}

  record Person(String id) implements User {}

  @Override
  public TokenGenerator<App, Person> newGenerator() {
    return TokenGenerator.opaque();
  }

  @Override
  public App client() {
    return new App("client-1");
  }

  @Override
  public Person user() {
    return new Person("u1");
  }

  @Test
  void aBareRequestCarriesNoExtensions() throws Exception {
    AccessTokenRequest<App, Person> request = AccessTokenRequest.of(client(), null);
    assertNull(request.user());
    assertEquals(AccessTokenExtensions.NONE, request.extensions());
    ResourcePolicy<App, Person> policy =
        (client, user, resource, scope, context) ->
            "authorization_code".equals(context.grantType());
    assertEquals(
        true,
        policy.acceptedResource(
            client(), null, null, null, new ResourcePolicyContext("authorization_code")));
  }
}
