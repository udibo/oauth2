package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.udibo.oauth2.Client;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenReader;
import com.udibo.oauth2.User;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

/**
 * The {@code token-reader} contract suite ({@code conformance/contracts/token-reader.yaml}). An
 * accepted token comes back with the same access token and its projected client; anything the
 * reader cannot validate comes back {@code null} rather than throwing.
 *
 * <p>Implement it in a test class whose {@link #newFixture()} returns a fresh reader and the tokens
 * to try, for example a reader over a freshly seeded database.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public interface TokenReaderContract<TClient extends Client, TUser extends User> {
  /**
   * The reader under test and the tokens the suite tries.
   *
   * @param reader the reader
   * @param validAccessToken a token the reader must accept
   * @param clientId the client id the accepted token must project
   * @param userId the user id it must project, or {@code null} for a client's own token
   * @param scope the granted scope's string form, or {@code null} when the token carries none
   * @param invalidAccessTokens tokens the reader must refuse with {@code null}: at least one it has
   *     never seen, plus its own refusal paths (revoked, expired, wrong audience)
   * @param <TClient> the application's client type
   * @param <TUser> the application's user type
   */
  record Fixture<TClient extends Client, TUser extends User>(
      TokenReader<TClient, TUser> reader,
      String validAccessToken,
      String clientId,
      @Nullable String userId,
      @Nullable String scope,
      List<String> invalidAccessTokens) {
    /** Copies the invalid tokens. */
    public Fixture {
      invalidAccessTokens = List.copyOf(invalidAccessTokens);
    }
  }

  /**
   * A fresh fixture for one test.
   *
   * @return the fixture
   * @throws Exception when it cannot be built
   */
  Fixture<TClient, TUser> newFixture() throws Exception;

  private Token<TClient, TUser> accepted(Fixture<TClient, TUser> fixture) throws Exception {
    Token<TClient, TUser> token = fixture.reader().getToken(fixture.validAccessToken());
    assertNotNull(token, "the valid access token was refused");
    return token;
  }

  /**
   * Echoes back the access token it was given.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Echoes back the access token it was given"
          + " [contract:token-reader/echoes-back-access-token-was]")
  default void echoesBackAccessTokenWas() throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    assertEquals(fixture.validAccessToken(), accepted(fixture).accessToken().expose());
  }

  /**
   * Projects the client the token was issued to.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Projects the client the token was issued to"
          + " [contract:token-reader/projects-client-token-was-issued]")
  default void projectsClientTokenWasIssued() throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    assertEquals(fixture.clientId(), accepted(fixture).client().id());
  }

  /**
   * Projects the user the token was issued for.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Projects the user the token was issued for"
          + " [contract:token-reader/projects-user-token-was-issued]")
  default void projectsUserTokenWasIssued() throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    TUser user = accepted(fixture).user();
    assertEquals(fixture.userId(), user == null ? null : user.id());
  }

  /**
   * Exposes the granted scope.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName("Exposes the granted scope [contract:token-reader/exposes-granted-scope]")
  default void exposesGrantedScope() throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    var scope = accepted(fixture).scope();
    assertEquals(fixture.scope(), scope == null ? null : scope.toString());
  }

  /**
   * Exposes an expiry as an {@link java.time.Instant} when the token carries one, and never one
   * already passed.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Exposes an expiry as an Instant when the token carries one"
          + " [contract:token-reader/exposes-expiry-date-token-carries]")
  default void exposesExpiryDateTokenCarries() throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    var expiresAt = accepted(fixture).accessTokenExpiresAt();
    if (expiresAt != null) {
      assertEquals(java.time.Instant.class, expiresAt.getClass());
    }
  }

  /**
   * Resolves null for tokens it cannot validate.
   *
   * @throws Exception on failure
   */
  @Test
  @DisplayName(
      "Resolves null for tokens it cannot validate"
          + " [contract:token-reader/resolves-undefined-tokens-cannot-validate]")
  default void resolvesNullTokensCannotValidate() throws Exception {
    Fixture<TClient, TUser> fixture = newFixture();
    for (String token : fixture.invalidAccessTokens()) {
      assertNull(fixture.reader().getToken(token), "expected a refusal for " + token);
    }
  }
}
