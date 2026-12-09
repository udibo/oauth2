package com.udibo.oauth2;

import com.udibo.oauth2.http.HttpRequest;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A token request as the token endpoint hands it to a grant: the request and its form body, parsed
 * once. A grant reads its parameters from {@code body}.
 *
 * @param request the HTTP request, for headers such as {@code Authorization}
 * @param body the request's form body
 * @param prepareResponse the part of the token response that can still fail, such as signing the ID
 *     token, run for the token the grant is about to save; {@code null} for a grant built for a
 *     test
 */
public record TokenRequest(
    HttpRequest request, Form body, @Nullable PrepareResponse prepareResponse) {
  /** Checks the required fields. */
  public TokenRequest {
    Objects.requireNonNull(request, "request");
    Objects.requireNonNull(body, "body");
  }

  /**
   * A request with no response preparation.
   *
   * @param request the HTTP request
   * @param body its form body
   * @return the token request
   */
  public static TokenRequest of(HttpRequest request, Form body) {
    return new TokenRequest(request, body, null);
  }

  /**
   * Runs {@link #prepareResponse} for {@code token}, when there is one.
   *
   * @param token the token as the client will receive it
   * @throws Exception when preparing fails; the grant then saves nothing
   */
  public void prepare(Token<?, ?> token) throws Exception {
    PrepareResponse prepare = prepareResponse;
    if (prepare != null) {
      prepare.prepare(token);
    }
  }

  /**
   * Does the part of the token response that can still fail for the token a grant is about to save.
   * A grant calls it after building the token and before the store call that saves it, so a failure
   * saves nothing: an authorization or device code stays claimable and a presented refresh token
   * stays usable. The last call counts.
   */
  @FunctionalInterface
  public interface PrepareResponse {
    /**
     * Prepares the response for {@code token}.
     *
     * @param token the token as the client will receive it
     * @throws Exception when it fails
     */
    void prepare(Token<?, ?> token) throws Exception;
  }
}
