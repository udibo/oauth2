package com.udibo.oauth2;

import java.util.Optional;

/**
 * A resource owner, as the library reads it. An application implements this on its own user type
 * and names that type as {@code TUser} where the library is generic.
 *
 * <p>The id is the {@code sub} of the user's tokens, so it never changes and never equals a client
 * id ({@link Client#subject(Client, User)}).
 *
 * {@snippet :
 * record Member(String id, String email) implements User {}
 * }
 */
public interface User {
  /**
   * The user id. It must not be empty.
   *
   * @return the user id
   */
  String id();

  /**
   * A human-readable name, which token introspection reports as {@code username}. Empty by default.
   *
   * @return the username, or empty
   */
  default Optional<String> username() {
    return Optional.empty();
  }
}
