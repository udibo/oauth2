package com.udibo.oauth2;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * A {@link SigningKeyProvider} for rotating the signing key through a JWKS grace window: it signs
 * with the current keys only, while previous keys stay published so outstanding tokens keep
 * verifying until they expire and every consumer has refetched the JWKS.
 *
 * <p>To rotate, make the new key current, move the old one to the previous keys, and keep it there
 * for at least the longest token lifetime. Keys are published current first and de-duplicated by
 * {@code kid}. With no previous keys it behaves exactly as {@link StaticSigningKeyProvider}.
 *
 * {@snippet :
 * SigningKey next = SigningKey.generate(SigningAlgorithm.ES256);
 * SigningKey old = SigningKey.generate(SigningAlgorithm.ES256);
 * SigningKeyProvider provider = new RotatingSigningKeyProvider(List.of(next), List.of(old));
 * }
 */
public final class RotatingSigningKeyProvider implements SigningKeyProvider {
  private final CurrentSigningKeys current;
  private final List<Map<String, Object>> published;

  /**
   * Signs with {@code current} and publishes {@code current} and {@code previous}.
   *
   * @param current one key, or one per algorithm with the default first
   * @param previous retired keys still published so tokens they signed keep verifying
   * @throws IllegalArgumentException when no current key is given, or two current keys share an
   *     algorithm or a {@code kid}
   */
  public RotatingSigningKeyProvider(List<SigningKey> current, List<SigningKey> previous) {
    this.current = new CurrentSigningKeys(current);
    Set<String> seen = new HashSet<>();
    List<Map<String, Object>> keys = new ArrayList<>();
    List<SigningKey> all = new ArrayList<>(this.current.keys());
    all.addAll(previous);
    for (SigningKey key : all) {
      if (seen.add(key.kid())) {
        keys.add(key.publicJwk());
      }
    }
    this.published = List.copyOf(keys);
  }

  /**
   * The default current key, or the current key for {@code alg}: the only keys new tokens are
   * signed with.
   *
   * @throws OAuth2Exception {@code server_error} when no current key has {@code alg}
   */
  @Override
  public SigningKey signingKey(@Nullable SigningAlgorithm alg) {
    return current.select(alg);
  }

  /** The public JWKs of the current keys and every still-published previous key. */
  @Override
  public List<Map<String, Object>> publicJwks() {
    return published;
  }

  /** The algorithms of the current keys, default first. */
  @Override
  public List<SigningAlgorithm> signingAlgorithms() {
    return current.algorithms();
  }
}
