package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import com.udibo.oauth2.AccessTokenRequest;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.RefreshTokenRequest;
import com.udibo.oauth2.TokenGenerator;
import com.udibo.oauth2.User;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-generator} contract suite ({@code conformance/contracts/token-generator.yaml}).
 * Implement it in a test class whose {@link #newGenerator()} returns the generator under test.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenGeneratorContract<TClient extends Client, TUser extends User> {
  /**
   * The generator under test, fresh for each test.
   *
   * @return the generator
   * @throws Exception when it cannot be built
   */
  TokenGenerator<TClient, TUser> newGenerator() throws Exception;

  /**
   * The fixture client.
   *
   * @return the client
   */
  TClient client();

  /**
   * The fixture user.
   *
   * @return the user
   */
  TUser user();

  /**
   * Produces unique access tokens.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "produces unique access tokens [contract:token-generator/produces-unique-access-tokens]")
  default void producesUniqueAccessTokens() throws Exception {
    TokenGenerator<TClient, TUser> generator = newGenerator();
    AccessTokenRequest<TClient, TUser> request = AccessTokenRequest.of(client(), user());
    assertNotEquals(
        generator.generateAccessToken(request).expose(),
        generator.generateAccessToken(request).expose());
  }

  /**
   * Produces unique refresh tokens.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "produces unique refresh tokens [contract:token-generator/produces-unique-refresh-tokens]")
  default void producesUniqueRefreshTokens() throws Exception {
    TokenGenerator<TClient, TUser> generator = newGenerator();
    RefreshTokenRequest<TClient, TUser> request = new RefreshTokenRequest<>(client(), user(), null);
    assertNotEquals(
        generator.generateRefreshToken(request).expose(),
        generator.generateRefreshToken(request).expose());
  }

  /**
   * Generates an access token for a client with no user.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "generates an access token for a client with no user"
          + " [contract:token-generator/generates-access-token-client-no-user]")
  default void generatesAnAccessTokenWithNoUser() throws Exception {
    String token =
        newGenerator().generateAccessToken(AccessTokenRequest.of(client(), null)).expose();
    assertFalse(token.isEmpty(), "the access token is not empty");
  }
}
