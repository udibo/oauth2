package com.udibo.oauth2.identity;

import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * A stored passkey. Nothing here is secret: the public key is public. Build one with {@link
 * #builder}; {@link #toBuilder()} copies one to change a field.
 */
public final class Passkey {
  private final String credentialId;
  private final String userId;
  private final String rpId;
  private final byte[] publicKey;
  private final long signCount;
  private final List<String> transports;
  private final String aaguid;
  private final boolean multiDevice;
  private final boolean backedUp;
  private final String name;
  private final Instant createdAt;
  private final @Nullable Instant lastUsedAt;

  private Passkey(Builder builder) {
    this.credentialId = builder.credentialId;
    this.userId = builder.userId;
    this.rpId = builder.rpId;
    this.publicKey = builder.publicKey.clone();
    this.signCount = builder.signCount;
    this.transports = List.copyOf(builder.transports);
    this.aaguid = builder.aaguid;
    this.multiDevice = builder.multiDevice;
    this.backedUp = builder.backedUp;
    this.name = builder.name;
    this.createdAt = builder.createdAt;
    this.lastUsedAt = builder.lastUsedAt;
  }

  /**
   * Starts a passkey. The other fields default to a sign count of 0, no transports, the all-zero
   * AAGUID, single-device and not backed up, the name {@code "Passkey"}, and never used.
   *
   * @param credentialId the credential id, base64url
   * @param userId the account it signs in to
   * @param rpId the RP ID it was created under
   * @param publicKey the COSE-encoded public key
   * @param createdAt when it was registered
   * @return the builder
   */
  public static Builder builder(
      String credentialId, String userId, String rpId, byte[] publicKey, Instant createdAt) {
    return new Builder(credentialId, userId, rpId, publicKey, createdAt);
  }

  /**
   * A builder holding every field of this passkey.
   *
   * @return the builder
   */
  public Builder toBuilder() {
    return new Builder(credentialId, userId, rpId, publicKey, createdAt)
        .signCount(signCount)
        .transports(transports)
        .aaguid(aaguid)
        .multiDevice(multiDevice)
        .backedUp(backedUp)
        .name(name)
        .lastUsedAt(lastUsedAt);
  }

  /**
   * The credential id, base64url. The registering client chooses it, so it must be unique across
   * every row {@link PasskeyStore#findPasskey} can return.
   *
   * @return the credential id
   */
  public String credentialId() {
    return credentialId;
  }

  /**
   * The account this passkey signs in to.
   *
   * @return the user id
   */
  public String userId() {
    return userId;
  }

  /**
   * The RP ID the passkey was created under; it works only there.
   *
   * @return the RP ID
   */
  public String rpId() {
    return rpId;
  }

  /**
   * The COSE-encoded public key.
   *
   * @return a copy of the key bytes
   */
  public byte[] publicKey() {
    return publicKey.clone();
  }

  /**
   * The last signature counter seen, 0 to 2^32 - 1. Synced passkeys always report 0.
   *
   * @return the sign count
   */
  public long signCount() {
    return signCount;
  }

  /**
   * Transport hints the browser reported ({@code internal}, {@code hybrid}, {@code usb}, ...).
   *
   * @return the transports
   */
  public List<String> transports() {
    return transports;
  }

  /**
   * The authenticator model id the authenticator claims. Unattested, so a display hint only, never
   * a security decision.
   *
   * @return the AAGUID
   */
  public String aaguid() {
    return aaguid;
  }

  /**
   * Whether the passkey may be synced between devices (the backup-eligible flag); {@code false}
   * means bound to one device.
   *
   * @return whether it is multi-device
   */
  public boolean multiDevice() {
    return multiDevice;
  }

  /**
   * Whether the passkey was synced or backed up when last seen.
   *
   * @return whether it is backed up
   */
  public boolean backedUp() {
    return backedUp;
  }

  /**
   * A label the person can recognize and change.
   *
   * @return the name
   */
  public String name() {
    return name;
  }

  /**
   * When it was registered.
   *
   * @return the registration time
   */
  public Instant createdAt() {
    return createdAt;
  }

  /**
   * When it last signed in.
   *
   * @return the time, or empty when never
   */
  public Optional<Instant> lastUsedAt() {
    return Optional.ofNullable(lastUsedAt);
  }

  @Override
  public boolean equals(@Nullable Object other) {
    return other instanceof Passkey that
        && credentialId.equals(that.credentialId)
        && userId.equals(that.userId)
        && rpId.equals(that.rpId)
        && Arrays.equals(publicKey, that.publicKey)
        && signCount == that.signCount
        && transports.equals(that.transports)
        && aaguid.equals(that.aaguid)
        && multiDevice == that.multiDevice
        && backedUp == that.backedUp
        && name.equals(that.name)
        && createdAt.equals(that.createdAt)
        && Objects.equals(lastUsedAt, that.lastUsedAt);
  }

  @Override
  public int hashCode() {
    return Objects.hash(
        credentialId,
        userId,
        rpId,
        Arrays.hashCode(publicKey),
        signCount,
        transports,
        aaguid,
        multiDevice,
        backedUp,
        name,
        createdAt,
        lastUsedAt);
  }

  @Override
  public String toString() {
    return "Passkey[credentialId="
        + credentialId
        + ", userId="
        + userId
        + ", rpId="
        + rpId
        + ", publicKey="
        + Base64.getUrlEncoder().withoutPadding().encodeToString(publicKey)
        + ", signCount="
        + signCount
        + ", transports="
        + transports
        + ", aaguid="
        + aaguid
        + ", multiDevice="
        + multiDevice
        + ", backedUp="
        + backedUp
        + ", name="
        + name
        + ", createdAt="
        + createdAt
        + ", lastUsedAt="
        + lastUsedAt
        + "]";
  }

  /** Builds a {@link Passkey}. */
  public static final class Builder {
    private final String credentialId;
    private final String userId;
    private final String rpId;
    private final byte[] publicKey;
    private final Instant createdAt;
    private long signCount;
    private List<String> transports = List.of();
    private String aaguid = "00000000-0000-0000-0000-000000000000";
    private boolean multiDevice;
    private boolean backedUp;
    private String name = "Passkey";
    private @Nullable Instant lastUsedAt;

    private Builder(
        String credentialId, String userId, String rpId, byte[] publicKey, Instant createdAt) {
      this.credentialId = Objects.requireNonNull(credentialId, "credentialId");
      this.userId = Objects.requireNonNull(userId, "userId");
      this.rpId = Objects.requireNonNull(rpId, "rpId");
      this.publicKey = Objects.requireNonNull(publicKey, "publicKey").clone();
      this.createdAt = Objects.requireNonNull(createdAt, "createdAt");
    }

    /**
     * Sets the last signature counter seen.
     *
     * @param signCount the count, 0 to 2^32 - 1
     * @return this builder
     * @throws IllegalArgumentException when the count is outside 0 to 2^32 - 1
     */
    public Builder signCount(long signCount) {
      if (signCount < 0 || signCount > 0xFFFF_FFFFL) {
        throw new IllegalArgumentException("signCount must be between 0 and 2^32 - 1");
      }
      this.signCount = signCount;
      return this;
    }

    /**
     * Sets the transport hints.
     *
     * @param transports the transports
     * @return this builder
     */
    public Builder transports(List<String> transports) {
      this.transports = List.copyOf(transports);
      return this;
    }

    /**
     * Sets the claimed authenticator model id.
     *
     * @param aaguid the AAGUID
     * @return this builder
     */
    public Builder aaguid(String aaguid) {
      this.aaguid = Objects.requireNonNull(aaguid, "aaguid");
      return this;
    }

    /**
     * Sets whether the passkey may be synced between devices.
     *
     * @param multiDevice the backup-eligible flag
     * @return this builder
     */
    public Builder multiDevice(boolean multiDevice) {
      this.multiDevice = multiDevice;
      return this;
    }

    /**
     * Sets whether the passkey was backed up when last seen.
     *
     * @param backedUp the backed-up flag
     * @return this builder
     */
    public Builder backedUp(boolean backedUp) {
      this.backedUp = backedUp;
      return this;
    }

    /**
     * Sets the label.
     *
     * @param name the name
     * @return this builder
     */
    public Builder name(String name) {
      this.name = Objects.requireNonNull(name, "name");
      return this;
    }

    /**
     * Sets when the passkey last signed in.
     *
     * @param lastUsedAt the time, or {@code null} for never
     * @return this builder
     */
    public Builder lastUsedAt(@Nullable Instant lastUsedAt) {
      this.lastUsedAt = lastUsedAt;
      return this;
    }

    /**
     * Builds the passkey.
     *
     * @return the passkey
     */
    public Passkey build() {
      return new Passkey(this);
    }
  }
}
