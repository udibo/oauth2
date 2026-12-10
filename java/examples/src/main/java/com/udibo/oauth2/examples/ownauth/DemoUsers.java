package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * The application's user store for the identity flows: the users, their password credentials, the
 * email index and the verified flags. A completed password reset ends every session the user had,
 * through {@link #onReset}.
 *
 * <p>One demo shortcut a real store should not copy: the email index enforces no uniqueness, so
 * signing up with an address already indexed points later resets at the newest account. A real
 * store writes one row and constrains the address.
 */
public final class DemoUsers implements IdentityUserStore<DemoUser> {
  /** Ends a user's sessions after a reset. */
  @FunctionalInterface
  public interface ResetHook {
    /**
     * Ends {@code userId}'s sessions.
     *
     * @param userId the user
     * @return how many sessions ended
     * @throws Exception when a store fails
     */
    int revokeAllByUser(String userId) throws Exception;
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, DemoUser> byId = new HashMap<>();
  private final Map<String, DemoUser> byUsername = new HashMap<>();
  private final Map<String, DemoUser> byEmail = new HashMap<>();
  private final Map<String, PasswordCredential> credentials = new HashMap<>();
  private final Set<String> verified = new HashSet<>();
  private volatile ResetHook onReset = userId -> 0;

  /** An empty store. */
  public DemoUsers() {}

  /**
   * Sets what ends a user's sessions after a password reset.
   *
   * @param hook the hook
   */
  public void onReset(ResetHook hook) {
    this.onReset = hook;
  }

  /**
   * Adds a seeded user whose email is already verified.
   *
   * @param user the user
   * @param credential the password credential
   */
  public void seed(DemoUser user, PasswordCredential credential) {
    add(user, credential);
    lock.lock();
    try {
      verified.add(user.id());
    } finally {
      lock.unlock();
    }
  }

  /**
   * The user with id {@code userId}.
   *
   * @param userId the id
   * @return the user, or {@code null}
   */
  public @Nullable DemoUser user(String userId) {
    lock.lock();
    try {
      return byId.get(userId);
    } finally {
      lock.unlock();
    }
  }

  /**
   * The user named {@code username}.
   *
   * @param username the sign-in name
   * @return the user, or {@code null}
   */
  public @Nullable DemoUser findByUsername(String username) {
    lock.lock();
    try {
      return byUsername.get(username);
    } finally {
      lock.unlock();
    }
  }

  /**
   * Whether the user's email address is verified.
   *
   * @param userId the user
   * @return whether it is
   */
  public boolean isEmailVerified(String userId) {
    lock.lock();
    try {
      return verified.contains(userId);
    } finally {
      lock.unlock();
    }
  }

  private void add(DemoUser user, PasswordCredential credential) {
    lock.lock();
    try {
      if (byUsername.containsKey(user.login())) {
        throw new IllegalStateException("that username is taken");
      }
      byId.put(user.id(), user);
      byUsername.put(user.login(), user);
      String email = user.email();
      if (email != null) {
        byEmail.put(emailKey(email), user);
      }
      credentials.put(user.id(), credential);
    } finally {
      lock.unlock();
    }
  }

  private static String emailKey(String email) {
    return email.trim().toLowerCase(Locale.ROOT);
  }

  @Override
  public DemoUser create(Map<String, Object> profile, PasswordCredential credential) {
    String username = profile.get("username") instanceof String value ? value : "";
    String name =
        profile.get("name") instanceof String value && !value.isEmpty() ? value : username;
    String email = profile.get("email") instanceof String value && !value.isEmpty() ? value : null;
    DemoUser user =
        new DemoUser(
            "user-" + Crypto.randomToken(16), username, name, Scope.of("read", "write"), email);
    add(user, credential);
    return user;
  }

  @Override
  public Optional<DemoUser> findByIdentifier(String identifier) {
    return Optional.ofNullable(findByUsername(identifier));
  }

  @Override
  public Optional<DemoUser> findByEmail(String email) {
    lock.lock();
    try {
      return Optional.ofNullable(byEmail.get(emailKey(email)));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<String> emailOf(DemoUser user) {
    return Optional.ofNullable(user.email());
  }

  @Override
  public Optional<PasswordCredential> getCredential(String userId) {
    lock.lock();
    try {
      return Optional.ofNullable(credentials.get(userId));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void setCredential(String userId, PasswordCredential credential) {
    lock.lock();
    try {
      credentials.put(userId, credential);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public int resetCredential(String userId, PasswordCredential credential) throws Exception {
    setCredential(userId, credential);
    return onReset.revokeAllByUser(userId);
  }

  @Override
  public boolean replaceCredential(
      String userId,
      @Nullable PasswordCredential expected,
      PasswordCredential credential,
      @Nullable ReplaceCredentialBinding binding) {
    lock.lock();
    try {
      PasswordCredential current = credentials.get(userId);
      if (current == null ? expected != null : !current.sameAs(expected)) {
        return false;
      }
      credentials.put(userId, credential);
      return true;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void markEmailVerified(String userId, @Nullable String email) {
    lock.lock();
    try {
      DemoUser user = byId.get(userId);
      if (user == null) {
        return;
      }
      String own = user.email();
      if (email != null && (own == null || !emailKey(own).equals(emailKey(email)))) {
        return;
      }
      verified.add(userId);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<Secret> getLegacyCredential(String userId) {
    return Optional.empty();
  }

  @Override
  public void clearLegacyCredential(String userId) {}
}
