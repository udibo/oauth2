package com.udibo.oauth2;

import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * Provides the authorization server's signing keys. Key storage and rotation stay the
 * application's; {@link StaticSigningKeyProvider} and {@link RotatingSigningKeyProvider} cover
 * fixed keys and a rotation window.
 *
 * <p>An {@link OAuth2Exception} thrown from a method refuses the request with it; any other
 * exception is answered as {@code server_error} with nothing of it on the wire.
 */
public interface SigningKeyProvider {
  /**
   * The key new tokens are signed with: the default key for {@code null}, the current key for
   * {@code alg} otherwise. A provider that ignores {@code alg} must list only its default key's
   * algorithm in {@link #signingAlgorithms()}.
   *
   * @param alg the algorithm, or {@code null} for the default key
   * @return the key
   * @throws Exception when there is no current key for {@code alg}, or the keys cannot be loaded
   */
  SigningKey signingKey(@Nullable SigningAlgorithm alg) throws Exception;

  /**
   * Every public key a verifier may need: the current keys and retired keys whose tokens have not
   * all expired. The JWKS endpoint serves them as {@code {"keys": [...]}}.
   *
   * @return the public JWKs
   * @throws Exception when the keys cannot be loaded
   */
  List<Map<String, Object>> publicJwks() throws Exception;

  /**
   * The algorithms this provider has a current key for, default first. Discovery advertises them as
   * {@code id_token_signing_alg_values_supported}, and a client may only choose one of them.
   * Defaults to ES256 alone.
   *
   * @return the algorithms
   */
  default List<SigningAlgorithm> signingAlgorithms() {
    return List.of(SigningAlgorithm.ES256);
  }

  /**
   * The current key for a client's requested algorithm, or the provider's default key when it
   * requests none.
   *
   * @param provider the provider
   * @param clientId the client's id, for the error
   * @param alg the client's algorithm, or {@code null}
   * @param kind the tokens being signed, for the error, such as {@code ID tokens}
   * @return the key
   * @throws OAuth2Exception {@code server_error} when the provider has no current key for {@code
   *     alg}, or returns a key of another algorithm
   * @throws Exception any failure of the provider
   */
  static SigningKey clientSigningKey(
      SigningKeyProvider provider, String clientId, @Nullable SigningAlgorithm alg, String kind)
      throws Exception {
    if (alg == null) {
      return provider.signingKey(null);
    }
    if (!provider.signingAlgorithms().contains(alg)) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "client "
              + clientId
              + " requests "
              + alg
              + " "
              + kind
              + ", but no current "
              + alg
              + " signing key is configured");
    }
    SigningKey key = provider.signingKey(alg);
    if (key.alg() != alg) {
      throw OAuth2Exception.of(
          ErrorCode.Standard.SERVER_ERROR,
          "the signing key provider returned a " + key.alg() + " key for " + alg);
    }
    return key;
  }
}
