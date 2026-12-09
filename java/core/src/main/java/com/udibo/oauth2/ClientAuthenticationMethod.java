package com.udibo.oauth2;

import java.util.Objects;

/**
 * How a token request's client authenticated, as an RFC 7591 §2 {@code token_endpoint_auth_method}
 * value. {@link #NONE} means the client did not authenticate: a public client, a client that sent
 * an empty secret, or a code-grant client looked up by its {@code code_verifier}. Any other value
 * means it did; a custom grant names the method it ran, such as {@code private_key_jwt}.
 *
 * @param value the method's registered name
 */
public record ClientAuthenticationMethod(String value) {
  /** The client did not authenticate. */
  public static final ClientAuthenticationMethod NONE = new ClientAuthenticationMethod("none");

  /** HTTP Basic credentials (RFC 6749 §2.3.1). */
  public static final ClientAuthenticationMethod CLIENT_SECRET_BASIC =
      new ClientAuthenticationMethod("client_secret_basic");

  /** {@code client_id} and {@code client_secret} in the form body. */
  public static final ClientAuthenticationMethod CLIENT_SECRET_POST =
      new ClientAuthenticationMethod("client_secret_post");

  /**
   * Checks the value.
   *
   * @throws IllegalArgumentException when it is empty
   */
  public ClientAuthenticationMethod {
    Objects.requireNonNull(value, "value");
    if (value.isEmpty()) {
      throw new IllegalArgumentException("a client authentication method cannot be empty");
    }
  }

  /**
   * Whether the client proved who it is.
   *
   * @return {@code false} for {@link #NONE}
   */
  public boolean authenticated() {
    return !equals(NONE);
  }
}
