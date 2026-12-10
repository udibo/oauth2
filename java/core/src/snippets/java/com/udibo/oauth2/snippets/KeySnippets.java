package com.udibo.oauth2.snippets;

import com.udibo.oauth2.JwtTokenGenerator;
import com.udibo.oauth2.RotatingSigningKeyProvider;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.SigningAlgorithm;
import com.udibo.oauth2.SigningKey;
import com.udibo.oauth2.SigningKeyProvider;
import com.udibo.oauth2.StaticSigningKeyProvider;
import com.udibo.oauth2.TokenGenerator;
import java.util.List;

/** Javadoc samples for signing keys and JWT access tokens. */
final class KeySnippets {
  private KeySnippets() {}

  static SigningKey signingKey() throws Exception {
    // @start region="signing-key"
    SigningKey key = SigningKey.generate(SigningAlgorithm.ES256);
    Secret stored = key.exportJwk(); // keep in a secret manager
    SigningKey loaded = SigningKey.fromJwk(stored);
    // @end
    return loaded;
  }

  static SigningKeyProvider rotating() throws Exception {
    // @start region="rotating"
    SigningKey next = SigningKey.generate(SigningAlgorithm.ES256);
    SigningKey old = SigningKey.generate(SigningAlgorithm.ES256);
    SigningKeyProvider provider = new RotatingSigningKeyProvider(List.of(next), List.of(old));
    // @end
    return provider;
  }

  static SigningKeyProvider fixed() throws Exception {
    // @start region="static"
    SigningKeyProvider provider =
        new StaticSigningKeyProvider(
            List.of(
                SigningKey.generate(SigningAlgorithm.ES256),
                SigningKey.generate(SigningAlgorithm.RS256)));
    // @end
    return provider;
  }

  static TokenGenerator<App, Person> jwt() throws Exception {
    // @start region="jwt"
    SigningKeyProvider keys =
        new StaticSigningKeyProvider(List.of(SigningKey.generate(SigningAlgorithm.ES256)));
    TokenGenerator<App, Person> generator =
        JwtTokenGenerator.<App, Person>builder(keys, "https://auth.example.com")
            .audience("https://api.example.com")
            .build();
    // @end
    return generator;
  }
}
