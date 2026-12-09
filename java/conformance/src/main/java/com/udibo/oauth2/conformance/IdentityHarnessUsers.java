package com.udibo.oauth2.conformance;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityUser;
import com.udibo.oauth2.identity.IdentityUserStore;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.ReplaceCredentialBinding;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.Predicate;
import org.jspecify.annotations.Nullable;

/**
 * The identity harness's in-memory user store, the one every identity scenario runs through. {@code
 * IdentityHarnessUsersContractTest} runs the shared identity-user-store contract on it. Every store
 * method passes through its {@code users.<method>} fault point first; {@link #seed}, {@link #peek}
 * and {@link #byLogin} work around the fault points, so inspecting state never trips a fault.
 *
 * <p>A user matches by login, or by a non-empty email, as identifier. A login or email that equals
 * any existing login or email is refused with {@code identifier_taken}, so one identifier never
 * reaches two accounts.
 */
final class IdentityHarnessUsers implements IdentityUserStore<IdentityHarnessUsers.User> {
  /**
   * A harness account.
   *
   * @param id the user id, {@code user-<n>} in creation order
   * @param login the login identifier
   * @param email the email, empty for none
   */
  record User(String id, String login, String email) implements IdentityUser {}

  /** A store method's fault point: answers whether a lock write must be refused. */
  @FunctionalInterface
  interface Hit {
    /**
     * Applies the fault armed at {@code point}, if any.
     *
     * @param point the fault point
     * @return whether the write is refused
     * @throws Exception the fault's failure
     */
    boolean hit(String point) throws Exception;
  }

  /** The step a reset fails at, for the contract's all-or-nothing reset cases. */
  enum ResetStep {
    /** Before the credential is written. */
    CREDENTIAL,
    /** Before the legacy credential is cleared. */
    LEGACY,
    /** Before the sessions are revoked. */
    SESSIONS
  }

  /**
   * What {@link #peek} reads around the fault points.
   *
   * @param credential the stored credential, or {@code null}
   * @param legacy whether an imported legacy hash is stored
   * @param verified whether the email is verified
   */
  record Peek(@Nullable PasswordCredential credential, boolean legacy, boolean verified) {}

  private static final class UserRecord {
    User user;
    @Nullable PasswordCredential credential;
    @Nullable String legacy;
    boolean verified;

    UserRecord(User user, @Nullable PasswordCredential credential, @Nullable String legacy) {
      this.user = user;
      this.credential = credential;
      this.legacy = legacy;
    }
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, UserRecord> records = new LinkedHashMap<>();
  private final Map<String, String> sessions = new LinkedHashMap<>();
  private final Hit hit;
  private int nextUser;
  private int nextSession;
  private @Nullable ResetStep failReset;

  /**
   * A store whose methods pass through {@code hit} first.
   *
   * @param hit the fault points
   */
  IdentityHarnessUsers(Hit hit) {
    this.hit = Objects.requireNonNull(hit, "hit");
  }

  /** True when a new login or email would reach {@code user} as a sign-in identifier. */
  private static boolean clashes(User user, String login, String email) {
    if (user.login().equals(login)) {
      return true;
    }
    for (String value : new String[] {login, email}) {
      if (!value.isEmpty() && (value.equals(user.login()) || value.equals(user.email()))) {
        return true;
      }
    }
    return false;
  }

  private Optional<User> find(Predicate<User> match) {
    for (UserRecord record : records.values()) {
      if (match.test(record.user)) {
        return Optional.of(record.user);
      }
    }
    return Optional.empty();
  }

  private User add(String login, String email, @Nullable PasswordCredential c, @Nullable String l) {
    User user = new User("user-" + ++nextUser, login, email);
    records.put(user.id(), new UserRecord(user, c, l));
    return user;
  }

  /**
   * Adds an account with no password credential, around the fault points.
   *
   * @param login the login
   * @param email the email, empty for none
   * @param legacy an imported legacy hash, or {@code null}
   * @return the new user id, or empty when the login or email is taken
   */
  Optional<String> seed(String login, String email, @Nullable String legacy) {
    lock.lock();
    try {
      if (find(user -> clashes(user, login, email)).isPresent()) {
        return Optional.empty();
      }
      return Optional.of(add(login, email, null, legacy).id());
    } finally {
      lock.unlock();
    }
  }

  /**
   * Reads a user's stored state around the fault points.
   *
   * @param id the user id
   * @return the stored state; an unknown user has none of it
   */
  Peek peek(String id) {
    lock.lock();
    try {
      UserRecord record = records.get(id);
      return record == null
          ? new Peek(null, false, false)
          : new Peek(record.credential, record.legacy != null, record.verified);
    } finally {
      lock.unlock();
    }
  }

  /**
   * Reads the user with a login, around the fault points.
   *
   * @param login the login
   * @return the user, if any
   */
  Optional<User> byLogin(String login) {
    lock.lock();
    try {
      return find(user -> user.login().equals(login));
    } finally {
      lock.unlock();
    }
  }

  /**
   * Records a live session for the user, for the contract's revocation cases.
   *
   * @param userId the user id
   * @return the session key
   */
  String startSession(String userId) {
    lock.lock();
    try {
      String key = "session-" + ++nextSession;
      sessions.put(key, userId);
      return key;
    } finally {
      lock.unlock();
    }
  }

  /**
   * Whether a session is still live.
   *
   * @param key the session key
   * @return whether {@link #resetCredential} has not revoked it
   */
  boolean isSessionLive(String key) {
    lock.lock();
    try {
      return sessions.containsKey(key);
    } finally {
      lock.unlock();
    }
  }

  /**
   * Makes the next reset fail at {@code step}, leaving nothing changed.
   *
   * @param step the step
   */
  void failNextReset(ResetStep step) {
    lock.lock();
    try {
      failReset = step;
    } finally {
      lock.unlock();
    }
  }

  /**
   * Removes a user's credential, for the contract.
   *
   * @param userId the user id
   */
  void removeCredential(String userId) {
    edit(userId, record -> record.credential = null);
  }

  /**
   * Changes a user's email, for the contract.
   *
   * @param userId the user id
   * @param email the new email
   */
  void setEmail(String userId, String email) {
    edit(userId, record -> record.user = new User(record.user.id(), record.user.login(), email));
  }

  /**
   * Stores an imported legacy hash, for the contract.
   *
   * @param userId the user id
   * @param hash the hash
   */
  void setLegacyCredential(String userId, Secret hash) {
    edit(userId, record -> record.legacy = hash.expose());
  }

  private void edit(String userId, java.util.function.Consumer<UserRecord> change) {
    lock.lock();
    try {
      UserRecord record = records.get(userId);
      if (record != null) {
        change.accept(record);
      }
    } finally {
      lock.unlock();
    }
  }

  private void enter(String method) throws Exception {
    hit.hit("users." + method);
  }

  @Override
  public User create(Map<String, Object> profile, PasswordCredential credential) throws Exception {
    enter("create");
    String login = String.valueOf(profile.get("login"));
    Object email = profile.get("email");
    String mail = email == null ? "" : String.valueOf(email);
    lock.lock();
    try {
      if (find(user -> clashes(user, login, mail)).isPresent()) {
        throw new IdentityException(IdentityErrorCode.IDENTIFIER_TAKEN);
      }
      return add(login, mail, credential, null);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<User> findByIdentifier(String identifier) throws Exception {
    enter("find_by_identifier");
    lock.lock();
    try {
      return find(user ->
          user.login().equals(identifier)
              || (!user.email().isEmpty() && user.email().equals(identifier)));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<User> findByEmail(String email) throws Exception {
    enter("find_by_email");
    lock.lock();
    try {
      return find(user -> !user.email().isEmpty() && user.email().equals(email));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<String> emailOf(User user) throws Exception {
    enter("email_of");
    lock.lock();
    try {
      UserRecord record = records.get(user.id());
      return record == null || record.user.email().isEmpty()
          ? Optional.empty()
          : Optional.of(record.user.email());
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<PasswordCredential> getCredential(String userId) throws Exception {
    enter("get_credential");
    lock.lock();
    try {
      UserRecord record = records.get(userId);
      return record == null ? Optional.empty() : Optional.ofNullable(record.credential);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void setCredential(String userId, PasswordCredential credential) throws Exception {
    enter("set_credential");
    edit(userId, record -> record.credential = credential);
  }

  @Override
  public int resetCredential(String userId, PasswordCredential credential) throws Exception {
    enter("reset_credential");
    lock.lock();
    try {
      UserRecord record = records.get(userId);
      if (record == null) {
        return 0;
      }
      ResetStep step = failReset;
      if (step != null) {
        failReset = null;
        throw new IllegalStateException("injected " + step + " failure");
      }
      int revoked = 0;
      for (Iterator<String> owners = sessions.values().iterator(); owners.hasNext(); ) {
        if (owners.next().equals(userId)) {
          owners.remove();
          revoked++;
        }
      }
      record.credential = credential;
      record.legacy = null;
      return revoked;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean replaceCredential(
      String userId,
      @Nullable PasswordCredential expected,
      PasswordCredential credential,
      @Nullable ReplaceCredentialBinding binding)
      throws Exception {
    enter("replace_credential");
    lock.lock();
    try {
      UserRecord record = records.get(userId);
      if (record == null || !same(record.credential, expected)) {
        return false;
      }
      if (binding != null) {
        if (record.legacy == null || !record.legacy.equals(binding.legacyCredential().expose())) {
          return false;
        }
        record.legacy = null;
      }
      record.credential = credential;
      return true;
    } finally {
      lock.unlock();
    }
  }

  private static boolean same(@Nullable PasswordCredential a, @Nullable PasswordCredential b) {
    return a == null ? b == null : a.sameAs(b);
  }

  @Override
  public void markEmailVerified(String userId, @Nullable String email) throws Exception {
    enter("mark_email_verified");
    edit(
        userId,
        record -> {
          if (email == null || email.equals(record.user.email())) {
            record.verified = true;
          }
        });
  }

  @Override
  public Optional<Secret> getLegacyCredential(String userId) throws Exception {
    enter("get_legacy_credential");
    lock.lock();
    try {
      UserRecord record = records.get(userId);
      return record == null || record.legacy == null
          ? Optional.empty()
          : Optional.of(Secret.of(record.legacy));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void clearLegacyCredential(String userId) throws Exception {
    enter("clear_legacy_credential");
    edit(userId, record -> record.legacy = null);
  }
}
