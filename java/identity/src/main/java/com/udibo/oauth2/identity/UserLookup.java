package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/**
 * Finds a user by one kind of sign-in identifier, for {@link IdentifierResolver}.
 *
 * @param <TUser> the application's user type
 */
@FunctionalInterface
public interface UserLookup<TUser> {
  /**
   * Finds the user with this identifier.
   *
   * @param identifier the trimmed identifier
   * @return the user, or {@code null} when there is none
   * @throws Exception when the lookup fails
   */
  @Nullable TUser find(String identifier) throws Exception;
}
