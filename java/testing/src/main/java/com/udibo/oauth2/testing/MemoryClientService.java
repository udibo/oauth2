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
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class MemoryClientService<TClient extends Client, TUser extends User>
    implements ClientService<TClient, TUser> {
  private record Entry<TClient>(TClient client, @Nullable Secret secret, @Nullable String userId) {}

  private final Map<String, Entry<TClient>> clients = new ConcurrentHashMap<>();
  private final UserService<TUser> users;

  private MemoryClientService(UserService<TUser> users) {
    this.users = users;
  }

  /**
   * Creates an empty service.
   *
   * @param users where {@link #getUser} looks up a client's user
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   * @return the service
   */
  public static <TClient extends Client, TUser extends User>
      MemoryClientService<TClient, TUser> create(UserService<TUser> users) {
    return new MemoryClientService<>(users);
  }

  /**
   * Registers a public client that acts for no user, replacing one with the same id.
   *
   * @param client the client
   * @return this service
   */
  public MemoryClientService<TClient, TUser> register(TClient client) {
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
  public MemoryClientService<TClient, TUser> register(
      TClient client, @Nullable Secret secret, @Nullable String userId) {
    clients.put(client.id(), new Entry<>(client, secret, userId));
    return this;
  }

  @Override
  public @Nullable TClient get(String id) {
    Entry<TClient> entry = clients.get(id);
    return entry == null ? null : entry.client();
  }

  @Override
  public @Nullable TClient getAuthenticated(String id, @Nullable String secret) {
    Entry<TClient> entry = clients.get(id);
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
  public @Nullable TUser getUser(TClient client) throws Exception {
    Entry<TClient> entry = clients.get(client.id());
    String userId = entry == null ? null : entry.userId();
    return userId == null ? null : users.get(userId);
  }
}
