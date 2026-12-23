package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.http.HttpLimits;
import com.udibo.oauth2.http.HttpRequest;
import com.udibo.oauth2.http.HttpResponse;
import com.udibo.oauth2.http.HttpTransport;
import com.udibo.oauth2.http.SocketHttpTransport;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A {@link PasswordValidator} that refuses passwords found in the Have I Been Pwned breach corpus,
 * through its k-anonymity range API: only the first five characters of the password's SHA-1 leave
 * the process.
 *
 * <p>It fails open by default: when the range API can't be reached the password is allowed, so
 * sign-up doesn't hinge on a third party. Pass {@link Builder#onEvent} so those fail-opens reach
 * the audit store as {@link IdentityEvent.PasswordPolicyCheckUnavailable} events; without it they
 * are only logged.
 */
public final class BreachedPasswordValidator implements PasswordValidator {
  /** The range API the validator asks unless another is set. */
  public static final String DEFAULT_BASE_URL = "https://api.pwnedpasswords.com/range/";

  /** The largest range response read unless another is set: 1 MiB. */
  public static final int DEFAULT_MAX_RESPONSE_BYTES = 1024 * 1024;

  /** The message for a password found in a breach. */
  public static final String BREACHED_MESSAGE =
      "This password has appeared in a data breach; choose a different one.";

  /** The message when the check fails closed. */
  public static final String UNAVAILABLE_MESSAGE =
      "The password couldn't be checked against known breaches; try again.";

  private static final String VALIDATOR_NAME = "breached_password";
  private static final System.Logger LOG = System.getLogger("com.udibo.oauth2.identity");

  private final long threshold;
  private final boolean failOpen;
  private final HttpLimits limits;
  private final HttpTransport transport;
  private final String baseUrl;
  private final @Nullable IdentityEventHook onEvent;

  private BreachedPasswordValidator(Builder builder) {
    this.threshold = builder.threshold;
    this.failOpen = builder.failOpen;
    this.limits = new HttpLimits(builder.timeout, builder.maxResponseBytes);
    HttpTransport chosen = builder.transport;
    this.transport = chosen == null ? SocketHttpTransport.create() : chosen;
    this.baseUrl = builder.baseUrl;
    this.onEvent = builder.onEvent;
  }

  /**
   * A validator with the defaults: threshold 1, fail open, 3 second timeout, 1 MiB responses.
   *
   * @return the validator
   */
  public static BreachedPasswordValidator create() {
    return builder().build();
  }

  /**
   * Starts a validator.
   *
   * @return a builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * The uppercase hex SHA-1 of a string's UTF-8 bytes: the digest the range API keys on.
   *
   * @param input the text
   * @return 40 uppercase hex characters
   */
  public static String sha1Hex(String input) {
    try {
      return HexFormat.of()
          .withUpperCase()
          .formatHex(
              MessageDigest.getInstance("SHA-1").digest(input.getBytes(StandardCharsets.UTF_8)));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("every Java platform has SHA-1", e);
    }
  }

  @Override
  public @Nullable String check(Secret password) throws Exception {
    try {
      String hash = sha1Hex(password.expose());
      String prefix = hash.substring(0, 5);
      String suffix = hash.substring(5);
      HttpRequest request =
          HttpRequest.builder("GET", URI.create(baseUrl + prefix))
              .header("Add-Padding", "true")
              .build();
      HttpResponse response = transport.send(request, limits);
      if (response.status() < 200 || response.status() > 299) {
        throw new IllegalStateException("range API responded " + response.status());
      }
      for (String line : response.bodyText().split("\n", -1)) {
        String[] parts = line.trim().split(":", -1);
        if (parts[0].equals(suffix) && parts.length > 1 && count(parts[1]) >= threshold) {
          return BREACHED_MESSAGE;
        }
      }
      return null;
    } catch (InterruptedException e) {
      throw e;
    } catch (Exception e) {
      String message = e.getMessage();
      String error = message == null ? e.getClass().getName() : message;
      if (onEvent != null) {
        IdentityEvents.dispatch(
            onEvent,
            "BreachedPasswordValidator",
            new IdentityEvent.PasswordPolicyCheckUnavailable(VALIDATOR_NAME, failOpen, error));
      } else {
        LOG.log(
            System.Logger.Level.WARNING,
            "breached-password check failed: {0}",
            e.getClass().getName());
      }
      return failOpen ? null : UNAVAILABLE_MESSAGE;
    }
  }

  private static double count(String text) {
    try {
      return Double.parseDouble(text.trim());
    } catch (NumberFormatException e) {
      return Double.NaN;
    }
  }

  /** Builds a {@link BreachedPasswordValidator}. */
  public static final class Builder {
    private long threshold = 1;
    private boolean failOpen = true;
    private Duration timeout = Duration.ofSeconds(3);
    private int maxResponseBytes = DEFAULT_MAX_RESPONSE_BYTES;
    private @Nullable HttpTransport transport;
    private String baseUrl = DEFAULT_BASE_URL;
    private @Nullable IdentityEventHook onEvent;

    private Builder() {}

    /**
     * Refuses a password found in at least this many breaches. Defaults to 1.
     *
     * @param threshold the breach count
     * @return this builder
     * @throws IllegalArgumentException when {@code threshold} is less than 1
     */
    public Builder threshold(long threshold) {
      if (threshold < 1) {
        throw new IllegalArgumentException("threshold must be at least 1");
      }
      this.threshold = threshold;
      return this;
    }

    /**
     * Whether to allow the password when the range API can't be reached. Defaults to {@code true};
     * {@code false} refuses it with {@link #UNAVAILABLE_MESSAGE}.
     *
     * @param failOpen whether to fail open
     * @return this builder
     */
    public Builder failOpen(boolean failOpen) {
      this.failOpen = failOpen;
      return this;
    }

    /**
     * Gives up on the range request after this long. Defaults to 3 seconds.
     *
     * @param timeout the deadline
     * @return this builder
     * @throws IllegalArgumentException when {@code timeout} is not positive
     */
    public Builder timeout(Duration timeout) {
      Objects.requireNonNull(timeout, "timeout");
      if (timeout.isNegative() || timeout.isZero()) {
        throw new IllegalArgumentException("timeout must be positive");
      }
      this.timeout = timeout;
      return this;
    }

    /**
     * The largest range response read. Defaults to 1 MiB; a larger one counts as the range API
     * being unavailable.
     *
     * @param maxResponseBytes the cap in bytes
     * @return this builder
     * @throws IllegalArgumentException when {@code maxResponseBytes} is not positive
     */
    public Builder maxResponseBytes(int maxResponseBytes) {
      if (maxResponseBytes <= 0) {
        throw new IllegalArgumentException("maxResponseBytes must be a positive integer");
      }
      this.maxResponseBytes = maxResponseBytes;
      return this;
    }

    /**
     * The transport for the range request. Defaults to {@link SocketHttpTransport#create()}.
     *
     * @param transport the transport
     * @return this builder
     */
    public Builder transport(HttpTransport transport) {
      this.transport = Objects.requireNonNull(transport, "transport");
      return this;
    }

    /**
     * The range API's base URL, to which the hash prefix is appended. Defaults to {@link
     * #DEFAULT_BASE_URL}.
     *
     * @param baseUrl the base URL
     * @return this builder
     */
    public Builder baseUrl(String baseUrl) {
      this.baseUrl = Objects.requireNonNull(baseUrl, "baseUrl");
      return this;
    }

    /**
     * Receives a {@link IdentityEvent.PasswordPolicyCheckUnavailable} event each time the lookup
     * fails. A hook that throws is logged, never rethrown.
     *
     * @param onEvent the hook, or {@code null} to only log
     * @return this builder
     */
    public Builder onEvent(@Nullable IdentityEventHook onEvent) {
      this.onEvent = onEvent;
      return this;
    }

    /**
     * Builds the validator.
     *
     * @return the validator
     */
    public BreachedPasswordValidator build() {
      return new BreachedPasswordValidator(this);
    }
  }
}
