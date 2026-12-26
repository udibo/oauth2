package com.udibo.oauth2;

import org.jspecify.annotations.Nullable;

/**
 * The authorization server's view of the registered clients. The application implements it over its
 * own client store; {@code MemoryClientService} in the testing artifact is an in-memory one, and
 * {@code ClientServiceContract} checks an implementation.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface ClientService<TClient extends Client, TUser extends User> {
  /**
   * The client with {@code id}.
   *
   * @param id the client id, unauthenticated input
   * @return the client, or {@code null} when none is registered
   * @throws Exception when the lookup fails; the failure reaches the caller
   */
  @Nullable TClient get(String id) throws Exception;

  /**
   * Authenticates a client from the credentials a request presented. A client registered with a
   * secret is confidential; one registered without a secret is public:
   *
   * <ul>
   *   <li>A public client resolves when {@code secret} is {@code null} or empty (a Basic header of
   *       {@code client_id:} decodes to an empty secret).
   *   <li>A public client resolves {@code null} when a non-empty secret is presented: it was issued
   *       none, so the request is misconfigured.
   *   <li>A confidential client resolves only with its correct secret, compared in constant time.
   *       The placeholder a {@link Secret} prints never matches.
   * </ul>
   *
   * @param id the client id, unauthenticated input
   * @param secret the presented secret, unauthenticated input, or {@code null} when none was sent
   * @return the client, or {@code null}, which the server answers with {@code invalid_client}
   * @throws Exception when the lookup fails; the failure reaches the caller
   */
  @Nullable TClient getAuthenticated(String id, @Nullable String secret) throws Exception;

  /**
   * The user a client-credentials token acts for. {@code null} is the conformant case and yields a
   * user-less machine token; resolve a user only when it is a principal of its own, such as a
   * service account, never a human owner (RFC 9700 section 4.15).
   *
   * @param client the authenticated client
   * @return the user, or {@code null}
   * @throws Exception when the lookup fails; the failure reaches the caller
   */
  @Nullable TUser getUser(TClient client) throws Exception;
}
