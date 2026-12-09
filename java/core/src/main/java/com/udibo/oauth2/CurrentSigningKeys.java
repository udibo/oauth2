package com.udibo.oauth2;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/** The current keys of a provider: one per algorithm, the first the default. */
final class CurrentSigningKeys {
  private final List<SigningKey> keys;
  private final List<SigningAlgorithm> algorithms;

  CurrentSigningKeys(List<SigningKey> list) {
    List<SigningKey> current = new ArrayList<>();
    Set<String> kids = new HashSet<>();
    Set<SigningAlgorithm> algs = new HashSet<>();
    for (SigningKey key : list) {
      Objects.requireNonNull(key, "signing key");
      if (!kids.add(key.kid())) {
        throw new IllegalArgumentException(
            "two current signing keys share the kid " + key.kid() + ": give each key its own kid");
      }
      if (!algs.add(key.alg())) {
        throw new IllegalArgumentException(
            "more than one current "
                + key.alg()
                + " signing key: keep one current key per algorithm and publish retired ones as"
                + " previous keys");
      }
      current.add(key);
    }
    if (current.isEmpty()) {
      throw new IllegalArgumentException("at least one signing key is required");
    }
    this.keys = List.copyOf(current);
    this.algorithms = current.stream().map(SigningKey::alg).toList();
  }

  List<SigningKey> keys() {
    return keys;
  }

  List<SigningAlgorithm> algorithms() {
    return algorithms;
  }

  SigningKey select(@Nullable SigningAlgorithm alg) {
    if (alg == null) {
      return keys.get(0);
    }
    for (SigningKey key : keys) {
      if (key.alg() == alg) {
        return key;
      }
    }
    throw OAuth2Exception.of(ErrorCode.Standard.SERVER_ERROR, "no current " + alg + " signing key");
  }
}
