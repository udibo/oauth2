package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * Where {@link AppleProvider} gets the client secret for each code exchange. {@link
 * #create(AppleClientSecretOptions)} builds the caching one; a test can answer a fixed secret.
 */
@FunctionalInterface
public interface AppleClientSecretFactory {
  /**
   * The client-secret JWT for one exchange.
   *
   * @return the client secret
   * @throws ExternalAuthException {@code configuration} when the key material is wrong
   * @throws Exception any other failure
   */
  Secret clientSecret() throws Exception;

  /**
   * A factory that signs on the first call, caches the secret, and signs a new one once the cached
   * one is within {@link AppleClientSecret#DEFAULT_RENEW_BEFORE} of expiry. The key material is
   * checked on the first call, not here; a failed call caches nothing.
   *
   * @param options the key material
   * @return the factory
   */
  static AppleClientSecretFactory create(AppleClientSecretOptions options) {
    return create(options, AppleClientSecret.DEFAULT_RENEW_BEFORE);
  }

  /**
   * As {@link #create(AppleClientSecretOptions)}, renewing {@code renewBefore} before expiry.
   *
   * @param options the key material
   * @param renewBefore how long before expiry to sign a new secret
   * @return the factory
   */
  static AppleClientSecretFactory create(AppleClientSecretOptions options, Duration renewBefore) {
    Objects.requireNonNull(options, "options");
    if (renewBefore.isNegative()) {
      throw new IllegalArgumentException("renewBefore must not be negative");
    }
    return new Caching(options, renewBefore);
  }

  /** The caching factory. */
  final class Caching implements AppleClientSecretFactory {
    private final AppleClientSecretOptions options;
    private final Duration renewBefore;
    private final ReentrantLock lock = new ReentrantLock();
    private @Nullable Secret secret;
    private long expiresAt;

    private Caching(AppleClientSecretOptions options, Duration renewBefore) {
      this.options = options;
      this.renewBefore = renewBefore;
    }

    @Override
    public Secret clientSecret() throws ExternalAuthException {
      long now = Math.floorDiv(options.clock().millis(), 1000L);
      lock.lock();
      try {
        Secret cached = secret;
        if (cached != null && now < expiresAt - renewBefore.toSeconds()) {
          return cached;
        }
        AppleClientSecret.Signed signed = AppleClientSecret.sign(options);
        secret = signed.secret();
        expiresAt = signed.expiresAt();
        return signed.secret();
      } finally {
        lock.unlock();
      }
    }

    @Override
    public String toString() {
      return "AppleClientSecretFactory[options=" + options + ", renewBefore=" + renewBefore + "]";
    }
  }
}
