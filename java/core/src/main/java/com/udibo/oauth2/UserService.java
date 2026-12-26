package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * The authorization server's view of the users, for grants that look a user up by id or check a
 * password. The application implements it over its own user store; {@code MemoryUserService} in the
 * testing artifact is an in-memory one, and {@code UserServiceContract} checks an implementation.
 *
 * @param <TUser> the application's user type
 */
public interface UserService<TUser extends User> {
  /**
   * The user with {@code id}.
   *
   * @param id the user id
   * @return the user, or {@code null} when none exists
   * @throws Exception when the lookup fails; the failure reaches the caller
   */
  @Nullable TUser get(String id) throws Exception;

  /**
   * Checks a username and password, comparing in constant time or through a password hash.
   *
   * @param username the username, unauthenticated input
   * @param password the password, unauthenticated input
   * @return the user, or {@code null} for an unknown username or a wrong password
   * @throws Exception when the lookup fails; the failure reaches the caller
   */
  @Nullable TUser getAuthenticated(String username, String password) throws Exception;
}
