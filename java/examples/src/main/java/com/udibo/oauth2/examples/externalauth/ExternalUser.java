package com.udibo.oauth2.examples.externalauth;

import com.udibo.oauth2.User;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * The user a token was issued for. A real app would load its own record for the user, keyed on
 * {@code id}.
 *
 * @param id the user's id, the token's {@code sub}
 * @param login the user's login name, when the identity provider states it
 */
public record ExternalUser(String id, @Nullable String login) implements User {
  @Override
  public Optional<String> username() {
    return Optional.ofNullable(login);
  }
}
