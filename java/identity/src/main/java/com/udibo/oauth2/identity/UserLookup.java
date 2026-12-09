package com.udibo.oauth2.identity;

import org.jspecify.annotations.Nullable;

/**
 * Finds a user by one kind of sign-in identifier, for {@link IdentifierResolver}.
 *
 * @param <U> the application's user type
 */
@FunctionalInterface
public interface UserLookup<U> {
  /**
   * Finds the user with this identifier.
   *
   * @param identifier the trimmed identifier
   * @return the user, or {@code null} when there is none
   * @throws Exception when the lookup fails
   */
  @Nullable U find(String identifier) throws Exception;
}
