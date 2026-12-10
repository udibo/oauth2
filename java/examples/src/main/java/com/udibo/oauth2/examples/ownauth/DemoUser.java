package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.Scope;
import com.udibo.oauth2.User;
import com.udibo.oauth2.identity.IdentityUser;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * A user of the example.
 *
 * @param id the user's id
 * @param login the sign-in name
 * @param name the display name
 * @param maxScope the scope this user may grant: consent and the token policy narrow every request
 *     to it, so an {@code admin}-only route refuses a token issued to the regular user
 * @param email the recovery and verification address, or {@code null}
 */
public record DemoUser(String id, String login, String name, Scope maxScope, @Nullable String email)
    implements User, IdentityUser {
  /** The seeded administrator: {@code admin} / {@code password}. */
  public static final DemoUser ADMIN =
      new DemoUser(
          "user-admin",
          "admin",
          "Admin User",
          Scope.of("read", "write", "admin"),
          "admin@example.com");

  /** The seeded regular user: {@code user} / {@code password}. */
  public static final DemoUser STANDARD =
      new DemoUser("user-1", "user", "Demo User", Scope.of("read", "write"), "user@example.com");

  @Override
  public Optional<String> username() {
    return Optional.of(login);
  }
}
