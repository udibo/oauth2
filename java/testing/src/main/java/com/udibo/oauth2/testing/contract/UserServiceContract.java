package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.User;
import com.udibo.oauth2.UserService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code user-service} contract suite ({@code conformance/contracts/user-service.yaml}).
 * Implement it in a test class whose {@link #newService()} returns a fresh, empty service and whose
 * {@link #addUser} registers a user with a username and password.
 *
 * @param <TUser> the application's user type
 */
public interface UserServiceContract<TUser extends User> {
  /**
   * A fresh, empty service for one test.
   *
   * @return the service under test
   * @throws Exception when it cannot be built
   */
  UserService<TUser> newService() throws Exception;

  /**
   * Registers a user.
   *
   * @param service the service from {@link #newService()}
   * @param user the user
   * @param username the name it signs in with
   * @param password its password
   * @throws Exception when it cannot be added
   */
  void addUser(UserService<TUser> service, TUser user, String username, String password)
      throws Exception;

  /**
   * A distinct user for {@code seq}.
   *
   * @param seq the sequence number
   * @return the user
   */
  TUser user(int seq);

  /**
   * get: returns nothing for an unknown id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "get: returns undefined for an unknown id"
          + " [contract:user-service/get/returns-undefined-unknown-id]")
  default void getReturnsNothingForAnUnknownId() throws Exception {
    assertNull(newService().get("does-not-exist"));
  }

  /**
   * get: returns the user for a known id.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "get: returns the user for a known id [contract:user-service/get/returns-user-known-id]")
  default void getReturnsTheUserForAKnownId() throws Exception {
    UserService<TUser> service = newService();
    TUser user = user(1);
    addUser(service, user, "user1", "pw");
    TUser fetched = service.get(user.id());
    assertNotNull(fetched);
    assertEquals(user.id(), fetched.id());
  }

  /**
   * getAuthenticated: returns nothing for an unknown username.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns undefined for an unknown username"
          + " [contract:user-service/getauthenticated/returns-undefined-unknown-username]")
  default void refusesAnUnknownUsername() throws Exception {
    assertNull(newService().getAuthenticated("nobody", "pw"));
  }

  /**
   * getAuthenticated: returns nothing for a wrong password.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns undefined for a wrong password"
          + " [contract:user-service/getauthenticated/returns-undefined-wrong-password]")
  default void refusesAWrongPassword() throws Exception {
    UserService<TUser> service = newService();
    addUser(service, user(2), "user2", "correct");
    assertNull(service.getAuthenticated("user2", "wrong"));
  }

  /**
   * getAuthenticated: returns the user when username and password match.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "getAuthenticated: returns the user when username + password match"
          + " [contract:user-service/getauthenticated/returns-user-username-password-match]")
  default void returnsTheUserWhenUsernameAndPasswordMatch() throws Exception {
    UserService<TUser> service = newService();
    TUser user = user(3);
    addUser(service, user, "user3", "secret");
    TUser auth = service.getAuthenticated("user3", "secret");
    assertNotNull(auth);
    assertEquals(user.id(), auth.id());
  }
}
