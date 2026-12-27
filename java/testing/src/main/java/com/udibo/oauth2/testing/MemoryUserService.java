package com.udibo.oauth2.testing;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserService;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory {@link UserService}. Passwords are kept as {@link Secret}s and compared in constant
 * time; nothing is hashed, so this is for tests and examples only.
 *
 * @param <TUser> the application's user type
 */
public final class MemoryUserService<TUser extends User> implements UserService<TUser> {
  private record Entry<TUser>(TUser user, String username, Secret password) {}

  private final Map<String, Entry<TUser>> byId = new ConcurrentHashMap<>();
  private final Map<String, Entry<TUser>> byUsername = new ConcurrentHashMap<>();

  private MemoryUserService() {}

  /**
   * Creates an empty service.
   *
   * @param <TUser> the application's user type
   * @return the service
   */
  public static <TUser extends User> MemoryUserService<TUser> create() {
    return new MemoryUserService<>();
  }

  /**
   * Registers a user, replacing one with the same id or username.
   *
   * @param user the user
   * @param username the name it signs in with
   * @param password its password
   * @return this service
   */
  public synchronized MemoryUserService<TUser> register(
      TUser user, String username, Secret password) {
    Entry<TUser> entry = new Entry<>(user, username, password);
    Entry<TUser> previous = byId.put(user.id(), entry);
    if (previous != null) {
      byUsername.remove(previous.username());
    }
    byUsername.put(username, entry);
    return this;
  }

  @Override
  public @Nullable TUser get(String id) {
    Entry<TUser> entry = byId.get(id);
    return entry == null ? null : entry.user();
  }

  @Override
  public @Nullable TUser getAuthenticated(String username, String password) {
    Entry<TUser> entry = byUsername.get(username);
    return entry != null && entry.password().matches(password) ? entry.user() : null;
  }
}
