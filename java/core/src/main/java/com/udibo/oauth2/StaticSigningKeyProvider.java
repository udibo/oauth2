package com.udibo.oauth2;

import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * A {@link SigningKeyProvider} over fixed keys: one key, or one per algorithm with the first as the
 * default.
 *
 * {@snippet :
 * SigningKeyProvider provider =
 *     new StaticSigningKeyProvider(
 *         List.of(
 *             SigningKey.generate(SigningAlgorithm.ES256),
 *             SigningKey.generate(SigningAlgorithm.RS256)));
 * }
 */
public final class StaticSigningKeyProvider implements SigningKeyProvider {
  private final CurrentSigningKeys current;

  /**
   * Fixes the keys this provider signs with and publishes.
   *
   * @param keys one key, or one per algorithm with the default first
   * @throws IllegalArgumentException when no key is given, or two keys share an algorithm or a
   *     {@code kid}
   */
  public StaticSigningKeyProvider(List<SigningKey> keys) {
    this.current = new CurrentSigningKeys(keys);
  }

  /**
   * The default key, or the key for {@code alg}.
   *
   * @throws OAuth2Exception {@code server_error} when there is no current key for {@code alg}
   */
  @Override
  public SigningKey signingKey(@Nullable SigningAlgorithm alg) {
    return current.select(alg);
  }

  /** The fixed keys' public JWKs. */
  @Override
  public List<Map<String, Object>> publicJwks() {
    return current.keys().stream().map(SigningKey::publicJwk).toList();
  }

  /** The algorithms of the fixed keys, default first. */
  @Override
  public List<SigningAlgorithm> signingAlgorithms() {
    return current.algorithms();
  }
}
