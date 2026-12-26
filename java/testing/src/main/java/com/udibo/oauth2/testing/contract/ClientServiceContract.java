package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientService;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code client-service} contract suite ({@code conformance/contracts/client-service.yaml}).
 * Implement it in a test class whose {@link #newFixture()} returns fresh, empty services, and whose
 * {@link #client(int)} and {@link #user(int)} build distinct fixtures.
 *
 * <p>{@code getUser} conforms either way: resolving a user and resolving nothing are both required.
 * A client that resolves nothing is a machine client whose token carries no resource owner (RFC
 * 6749 section 4.4).
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface ClientServiceContract<TClient extends Client, TUser extends User> {
  /**
   * Fresh services for one test, and how to add records to them.
   *
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  interface Fixture<TClient extends Client, TUser extends User> {
    /**
     * The service under test.
     *
     * @return the client service
     */
    ClientService<TClient, TUser> clientService();

    /**
     * Adds a user that {@link ClientService#getUser} can resolve.
     *
     * @param user the user
     * @param password its password
     * @throws Exception when it cannot be added
     */
    void addUser(TUser user, String password) throws Exception;

    /**
     * Adds a client.
     *
     * @param client the client
     * @param secret its secret for a confidential client, or {@code null} for a public one
     * @param userId the user {@link ClientService#getUser} returns, or {@code null} for none
     * @throws Exception when it cannot be added
     */
    void addClient(TClient client, @Nullable String secret, @Nullable String userId)
        throws Exception;
  }

  /**
   * Fresh, empty services for one test.
   *
   * @return the fixture
   * @throws Exception when it cannot be built
   */
  Fixture<TClient, TUser> newFixture() throws Exception;

  /**
   * A distinct client for {@code seq}.
   *
   * @param seq the sequence number
   * @return the client
   */
  TClient client(int seq);

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  TUser user(int seq);

  private Fixture<TClient, TUser> withClient(TClient client, @Nullable String secret)
      throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    fixture.addClient(client, secret, null);
    return fixture;
  }

  /**
   * get: returns nothing for an unknown id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "get: returns undefined for an unknown id"
          + " [contract:client-service/get/returns-undefined-unknown-id]")
  default void getReturnsNothingForAnUnknownId() throws Exception {
    assertNull(newFixture().clientService().get("missing"));
  }

  /**
   * get: returns the registered client.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "get: returns the registered client [contract:client-service/get/returns-registered-client]")
  default void getReturnsTheRegisteredClient() throws Exception {
    TClient client = client(1);
    TClient fetched = withClient(client, null).clientService().get(client.id());
    assertNotNull(fetched);
    assertEquals(client.id(), fetched.id());
  }

  /**
   * getAuthenticated: returns the public client without a secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns the public client without a secret"
          + " [contract:client-service/getauthenticated/returns-public-client-without-secret]")
  default void returnsThePublicClientWithoutASecret() throws Exception {
    TClient client = client(2);
    TClient auth = withClient(client, null).clientService().getAuthenticated(client.id(), null);
    assertNotNull(auth);
    assertEquals(client.id(), auth.id());
  }

  /**
   * getAuthenticated: returns nothing for a public client that presents a secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns undefined for a public client that presents a secret"
          + " [contract:client-service/getauthenticated/returns-undefined-public-client-presents]")
  default void refusesAPublicClientThatPresentsASecret() throws Exception {
    TClient client = client(9);
    assertNull(withClient(client, null).clientService().getAuthenticated(client.id(), "unissued"));
  }

  /**
   * getAuthenticated: returns the public client when the presented secret is empty.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns the public client when the presented secret is empty"
          + " [contract:client-service/getauthenticated/returns-public-client-presented-secret]")
  default void returnsThePublicClientForAnEmptySecret() throws Exception {
    TClient client = client(10);
    TClient auth = withClient(client, null).clientService().getAuthenticated(client.id(), "");
    assertNotNull(auth);
    assertEquals(client.id(), auth.id());
  }

  /**
   * getAuthenticated: returns nothing for a confidential client when no secret is supplied.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns undefined for a confidential client when no secret is supplied"
          + " [contract:client-service/getauthenticated/returns-undefined-confidential-client-no]")
  default void refusesAConfidentialClientWithoutASecret() throws Exception {
    TClient client = client(3);
    assertNull(withClient(client, "secret").clientService().getAuthenticated(client.id(), null));
  }

  /**
   * getAuthenticated: returns nothing for a confidential client with a wrong secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns undefined for a confidential client with a wrong secret"
          + " [contract:client-service/getauthenticated/returns-undefined-confidential-client-wrong]")
  default void refusesAConfidentialClientWithAWrongSecret() throws Exception {
    TClient client = client(4);
    assertNull(
        withClient(client, "correct").clientService().getAuthenticated(client.id(), "wrong"));
  }

  /**
   * getAuthenticated: returns nothing for a confidential client presented the placeholder a secret
   * prints.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns undefined for a confidential client presented the placeholder a"
          + " secret prints"
          + " [contract:client-service/getauthenticated/returns-undefined-placeholder-secret]")
  default void refusesThePlaceholderASecretPrints() throws Exception {
    TClient client = client(15);
    assertNull(
        withClient(client, "correct")
            .clientService()
            .getAuthenticated(client.id(), Secret.PLACEHOLDER),
        "a store that saved the Secret's toString() accepts the placeholder as every secret");
  }

  /**
   * getAuthenticated: returns the confidential client with a matching secret.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns the confidential client with a matching secret"
          + " [contract:client-service/getauthenticated/returns-confidential-client-matching-secret]")
  default void returnsTheConfidentialClientWithAMatchingSecret() throws Exception {
    TClient client = client(5);
    TClient auth =
        withClient(client, "matching").clientService().getAuthenticated(client.id(), "matching");
    assertNotNull(auth);
    assertEquals(client.id(), auth.id());
  }

  /**
   * getUser: resolves nothing for a client registered without a user, rather than failing.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getUser: resolves nothing for a client registered without a user, rather than failing"
          + " [contract:client-service/getuser/resolves-nothing-client-registered-without]")
  default void getUserResolvesNothingWithoutAUser() throws Exception {
    TClient client = client(6);
    assertNull(withClient(client, null).clientService().getUser(client));
  }

  /**
   * getUser: returns the associated user when one was registered.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getUser: returns the associated user when one was registered"
          + " [contract:client-service/getuser/returns-associated-user-was-registered]")
  default void getUserReturnsTheAssociatedUser() throws Exception {
    TUser user = user(7);
    TClient client = client(7);
    Fixture<TClient, TUser> fixture = newFixture();
    fixture.addUser(user, "pw");
    fixture.addClient(client, null, user.id());
    TUser owner = fixture.clientService().getUser(client);
    assertNotNull(owner);
    assertEquals(user.id(), owner.id());
  }
}
