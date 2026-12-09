package com.udibo.oauth2.identity.external;

import com.udibo.oauth2.Secret;
import java.time.Clock;
import java.time.Duration;
import java.util.Objects;

/**
 * The Apple developer key material a Sign in with Apple client secret is signed with.
 *
 * <pre>{@code
 * AppleClientSecretOptions keys =
 *     AppleClientSecretOptions.builder(teamId, keyId, "com.example.web", Secret.of(p8Pem)).build();
 * }</pre>
 */
public final class AppleClientSecretOptions {
  private final String teamId;
  private final String keyId;
  private final String clientId;
  private final Secret privateKey;
  private final Duration expiresIn;
  private final String providerId;
  private final Clock clock;

  private AppleClientSecretOptions(Builder builder) {
    this.teamId = builder.teamId;
    this.keyId = builder.keyId;
    this.clientId = builder.clientId;
    this.privateKey = builder.privateKey;
    this.expiresIn = builder.expiresIn;
    this.providerId = builder.providerId;
    this.clock = builder.clock;
  }

  /**
   * Starts the key material.
   *
   * @param teamId the 10-character Apple Team ID ({@code iss}), from the Apple Developer membership
   *     page, not the App ID
   * @param keyId the Key ID ({@code kid}) of the {@code .p8} key, from Certificates, Identifiers
   *     and Profiles, Keys
   * @param clientId the Services ID ({@code sub}) configured for web Sign in with Apple, not the
   *     app's bundle id
   * @param privateKey the PKCS#8 PEM contents of the {@code .p8} file, with or without its {@code
   *     -----BEGIN PRIVATE KEY-----} lines
   * @return the builder
   */
  public static Builder builder(String teamId, String keyId, String clientId, Secret privateKey) {
    return new Builder(teamId, keyId, clientId, privateKey);
  }

  /**
   * The Apple Team ID.
   *
   * @return the team id
   */
  public String teamId() {
    return teamId;
  }

  /**
   * The key's id.
   *
   * @return the key id
   */
  public String keyId() {
    return keyId;
  }

  /**
   * The Services ID.
   *
   * @return the client id
   */
  public String clientId() {
    return clientId;
  }

  /**
   * The {@code .p8} key.
   *
   * @return the PEM contents
   */
  public Secret privateKey() {
    return privateKey;
  }

  /**
   * The secret's lifetime.
   *
   * @return the lifetime
   */
  public Duration expiresIn() {
    return expiresIn;
  }

  /**
   * The provider id errors name.
   *
   * @return the id
   */
  public String providerId() {
    return providerId;
  }

  /**
   * The time source for {@code iat}, {@code exp} and the factory's renewal.
   *
   * @return the clock
   */
  public Clock clock() {
    return clock;
  }

  @Override
  public String toString() {
    return "AppleClientSecretOptions[teamId="
        + teamId
        + ", keyId="
        + keyId
        + ", clientId="
        + clientId
        + ", expiresIn="
        + expiresIn
        + "]";
  }

  /** Builds {@link AppleClientSecretOptions}. */
  public static final class Builder {
    private final String teamId;
    private final String keyId;
    private final String clientId;
    private final Secret privateKey;
    private Duration expiresIn = AppleClientSecret.DEFAULT_TTL;
    private String providerId = "apple";
    private Clock clock = Clock.systemUTC();

    private Builder(String teamId, String keyId, String clientId, Secret privateKey) {
      this.teamId = Objects.requireNonNull(teamId, "teamId");
      this.keyId = Objects.requireNonNull(keyId, "keyId");
      this.clientId = Objects.requireNonNull(clientId, "clientId");
      this.privateKey = Objects.requireNonNull(privateKey, "privateKey");
    }

    /**
     * The secret's lifetime, a whole number of seconds from one second up to {@link
     * AppleClientSecret#MAX_TTL}; signing refuses any other. Defaults to {@link
     * AppleClientSecret#DEFAULT_TTL}.
     *
     * @param expiresIn the lifetime
     * @return this builder
     */
    public Builder expiresIn(Duration expiresIn) {
      this.expiresIn = Objects.requireNonNull(expiresIn, "expiresIn");
      return this;
    }

    /**
     * The provider id errors name. Defaults to {@code apple}.
     *
     * @param providerId the id
     * @return this builder
     */
    public Builder providerId(String providerId) {
      this.providerId = Objects.requireNonNull(providerId, "providerId");
      return this;
    }

    /**
     * The time source for {@code iat}, {@code exp} and the factory's renewal. Defaults to the
     * system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the options. The key material is checked when a secret is signed.
     *
     * @return the options
     */
    public AppleClientSecretOptions build() {
      return new AppleClientSecretOptions(this);
    }
  }
}
