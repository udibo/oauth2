package com.udibo.oauth2.testing;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.ClientService;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.User;
import com.udibo.oauth2.UserService;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * An in-memory {@link ClientService}. A client registered with a secret is confidential, one
 * without is public; secrets are compared in constant time. The user a client acts for is looked up
 * in the given {@link UserService}. For tests and examples only.
 *
 * @param <C> the application's client type
 * @param <U> the application's user type
 */
public final class MemoryClientService<C extends Client, U extends User>
    implements ClientService<C, U> {
  private record Entry<C>(C client, @Nullable Secret secret, @Nullable String userId) {}

  private final Map<String, Entry<C>> clients = new ConcurrentHashMap<>();
  private final UserService<U> users;

  private MemoryClientService(UserService<U> users) {
    this.users = users;
  }

  /**
   * Creates an empty service.
   *
   * @param users where {@link #getUser} looks up a client's user
   * @param <C> the application's client type
   * @param <U> the application's user type
   * @return the service
   */
  public static <C extends Client, U extends User> MemoryClientService<C, U> create(
      UserService<U> users) {
    return new MemoryClientService<>(users);
  }

  /**
   * Registers a public client that acts for no user, replacing one with the same id.
   *
   * @param client the client
   * @return this service
   */
  public MemoryClientService<C, U> register(C client) {
    return register(client, null, null);
  }

  /**
   * Registers a client, replacing one with the same id.
   *
   * @param client the client
   * @param secret its secret for a confidential client, or {@code null} for a public one
   * @param userId the user its client-credentials tokens act for, or {@code null} for none
   * @return this service
   */
  public MemoryClientService<C, U> register(
      C client, @Nullable Secret secret, @Nullable String userId) {
    clients.put(client.id(), new Entry<>(client, secret, userId));
    return this;
  }

  @Override
  public @Nullable C get(String id) {
    Entry<C> entry = clients.get(id);
    return entry == null ? null : entry.client();
  }

  @Override
  public @Nullable C getAuthenticated(String id, @Nullable String secret) {
    Entry<C> entry = clients.get(id);
    if (entry == null) {
      return null;
    }
    Secret registered = entry.secret();
    if (registered == null) {
      return secret == null || secret.isEmpty() ? entry.client() : null;
    }
    return secret != null && registered.matches(secret) ? entry.client() : null;
  }

  @Override
  public @Nullable U getUser(C client) throws Exception {
    Entry<C> entry = clients.get(client.id());
    String userId = entry == null ? null : entry.userId();
    return userId == null ? null : users.get(userId);
  }
}
