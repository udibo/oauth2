package com.udibo.oauth2.testing;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * A small in-memory {@link IdentityUserStore} for tests: users keyed by id, with sessions and an
 * imported-hash column held in the same lock so {@link #resetCredential} is one transaction.
 */
public final class TableIdentityUserStore
    implements IdentityUserStore<TableIdentityUserStore.User> {
  /** A stored user. */
  public record User(String id, String identifier) implements IdentityUser {}

  /** A step {@link #failNextReset} can break. */
  public enum Step {
    /** Writing the credential. */
    CREDENTIAL,
    /** Dropping the imported hash. */
    LEGACY,
    /** Revoking sessions. */
    SESSIONS
  }

  private final Map<String, User> users = new LinkedHashMap<>();
  private final Map<String, String> emails = new HashMap<>();
  private final Map<String, PasswordCredential> credentials = new HashMap<>();
  private final Map<String, Secret> legacy = new HashMap<>();
  private final Set<String> verified = new HashSet<>();
  private final Map<String, String> sessions = new HashMap<>();
  private @Nullable Step failNext;
  private int nextId = 1;
  private int nextSession = 1;

  @Override
  public synchronized User create(Map<String, Object> profile, PasswordCredential credential)
      throws IdentityException {
    String identifier = String.valueOf(profile.get("identifier"));
    String email = String.valueOf(profile.getOrDefault("email", identifier));
    for (User user : users.values()) {
      if (user.identifier().equals(identifier) || email.equals(emails.get(user.id()))) {
        throw new IdentityException(IdentityErrorCode.IDENTIFIER_TAKEN, "identifier taken");
      }
    }
    User user = new User("user-" + nextId++, identifier);
    users.put(user.id(), user);
    emails.put(user.id(), email);
    credentials.put(user.id(), credential);
    return user;
  }

  @Override
  public synchronized Optional<User> findByIdentifier(String identifier) {
    return users.values().stream().filter(u -> u.identifier().equals(identifier)).findFirst();
  }

  @Override
  public synchronized Optional<User> findByEmail(String email) {
    return users.values().stream().filter(u -> email.equals(emails.get(u.id()))).findFirst();
  }

  @Override
  public synchronized Optional<String> emailOf(User user) {
    return Optional.ofNullable(emails.get(user.id()));
  }

  @Override
  public synchronized Optional<PasswordCredential> getCredential(String userId) {
    return Optional.ofNullable(credentials.get(userId));
  }

  @Override
  public synchronized void setCredential(String userId, PasswordCredential credential) {
    if (!users.containsKey(userId)) {
      throw new IllegalArgumentException("no user " + userId);
    }
    credentials.put(userId, credential);
  }

  @Override
  public synchronized int resetCredential(String userId, PasswordCredential credential) {
    Step fail = failNext;
    failNext = null;
    if (fail != null) {
      throw new IllegalStateException("injected " + fail + " failure");
    }
    credentials.put(userId, credential);
    legacy.remove(userId);
    int before = sessions.size();
    sessions.values().removeIf(userId::equals);
    return before - sessions.size();
  }

  @Override
  public synchronized boolean replaceCredential(
      String userId,
      @Nullable PasswordCredential expected,
      PasswordCredential credential,
      @Nullable ReplaceCredentialBinding binding) {
    PasswordCredential current = credentials.get(userId);
    if (expected == null ? current != null : !expected.sameAs(current)) {
      return false;
    }
    if (binding != null && !Secret.same(binding.legacyCredential(), legacy.get(userId))) {
      return false;
    }
    credentials.put(userId, credential);
    return true;
  }

  @Override
  public synchronized void markEmailVerified(String userId, @Nullable String email) {
    if (email == null || email.equals(emails.get(userId))) {
      verified.add(userId);
    }
  }

  @Override
  public synchronized Optional<Secret> getLegacyCredential(String userId) {
    return Optional.ofNullable(legacy.get(userId));
  }

  @Override
  public synchronized void clearLegacyCredential(String userId) {
    legacy.remove(userId);
  }

  /**
   * Removes a native credential.
   *
   * @param userId the user
   */
  public synchronized void removeCredential(String userId) {
    credentials.remove(userId);
  }

  /**
   * Changes an email without verifying it.
   *
   * @param userId the user
   * @param email the address
   */
  public synchronized void setEmail(String userId, String email) {
    emails.put(userId, email);
    verified.remove(userId);
  }

  /**
   * Removes an email.
   *
   * @param userId the user
   */
  public synchronized void removeEmail(String userId) {
    emails.remove(userId);
  }

  /**
   * Reads the verification flag.
   *
   * @param userId the user
   * @return whether verified
   */
  public synchronized boolean isEmailVerified(String userId) {
    return verified.contains(userId);
  }

  /**
   * Seeds an imported hash.
   *
   * @param userId the user
   * @param hash the hash
   */
  public synchronized void setLegacyCredential(String userId, Secret hash) {
    legacy.put(userId, hash);
  }

  /**
   * Starts a session.
   *
   * @param userId the user
   * @return the session id
   */
  public synchronized String startSession(String userId) {
    String id = "session-" + nextSession++;
    sessions.put(id, userId);
    return id;
  }

  /**
   * Whether a session is live.
   *
   * @param sessionId the session
   * @return whether live
   */
  public synchronized boolean isSessionLive(String sessionId) {
    return sessions.containsKey(sessionId);
  }

  /**
   * Makes the next reset throw.
   *
   * @param step the step
   */
  public synchronized void failNextReset(Step step) {
    failNext = step;
  }
}
