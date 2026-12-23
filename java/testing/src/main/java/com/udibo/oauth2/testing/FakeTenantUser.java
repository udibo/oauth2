package com.udibo.oauth2.testing;

import com.udibo.oauth2.User;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/** A person in a {@link FakeTenant}. Build one with {@link #builder(String, String)}. */
public final class FakeTenantUser implements User {
  private final String id;
  private final String username;
  private final @Nullable String name;
  private final @Nullable String email;
  private final boolean emailVerified;
  private final List<String> permissions;
  private final Map<String, @Nullable Object> userMetadata;
  private final boolean hasPassword;

  private FakeTenantUser(Builder b) {
    id = b.id;
    username = b.username;
    name = b.name;
    email = b.email;
    emailVerified = b.emailVerified;
    permissions = b.permissions;
    Map<String, @Nullable Object> metadata = new LinkedHashMap<>(b.userMetadata);
    userMetadata = Collections.unmodifiableMap(metadata);
    hasPassword = b.hasPassword;
  }

  /**
   * Starts building a person.
   *
   * @param id the subject every token and answer names
   * @param username the {@code username} introspection reports
   * @return a builder
   */
  public static Builder builder(String id, String username) {
    return new Builder(id, username);
  }

  /** The subject every token and answer names. */
  @Override
  public String id() {
    return id;
  }

  /** The {@code username} introspection reports. */
  @Override
  public Optional<String> username() {
    return Optional.of(username);
  }

  /**
   * The {@code name} claim UserInfo reports, and the name the organization API's member listing
   * gives the person, which falls back to the username.
   *
   * @return the name, or {@code null}
   */
  public @Nullable String name() {
    return name;
  }

  /**
   * The {@code email} claim UserInfo reports. An invitation to this address offers the person a
   * pending membership rather than an invitation.
   *
   * @return the address, or {@code null}
   */
  public @Nullable String email() {
    return email;
  }

  /**
   * The {@code email_verified} claim UserInfo reports. While it is {@code false}, invitations to
   * the address stay hidden from the person's offers and cannot be accepted.
   *
   * @return whether the address is verified
   */
  public boolean emailVerified() {
    return emailVerified;
  }

  /**
   * Permissions held tenant-wide, in every organization and on every resource.
   *
   * @return the permissions
   */
  public List<String> permissions() {
    return permissions;
  }

  /**
   * The person's own metadata bucket, as {@code GET /api/account} first reports it.
   *
   * @return the metadata
   */
  public Map<String, @Nullable Object> userMetadata() {
    return userMetadata;
  }

  /**
   * Whether the person has a password. Without one, a linked account is their only way in, and the
   * account API refuses to disconnect the last of them.
   *
   * @return whether they have a password
   */
  public boolean hasPassword() {
    return hasPassword;
  }

  @Override
  public String toString() {
    return "FakeTenantUser[id=" + id + ", username=" + username + "]";
  }

  /** Builds a {@link FakeTenantUser}. */
  public static final class Builder {
    private final String id;
    private final String username;
    private @Nullable String name;
    private @Nullable String email;
    private boolean emailVerified = true;
    private List<String> permissions = List.of();
    private Map<String, ? extends @Nullable Object> userMetadata = Map.of();
    private boolean hasPassword = true;

    private Builder(String id, String username) {
      this.id = Objects.requireNonNull(id, "id");
      this.username = Objects.requireNonNull(username, "username");
    }

    /**
     * The display name.
     *
     * @param value the name
     * @return this builder
     */
    public Builder name(String value) {
      name = Objects.requireNonNull(value, "name");
      return this;
    }

    /**
     * The email address.
     *
     * @param value the address
     * @return this builder
     */
    public Builder email(String value) {
      email = Objects.requireNonNull(value, "email");
      return this;
    }

    /**
     * Whether the address is verified. Defaults to {@code true}.
     *
     * @param value whether it is verified
     * @return this builder
     */
    public Builder emailVerified(boolean value) {
      emailVerified = value;
      return this;
    }

    /**
     * Permissions held tenant-wide. Defaults to none.
     *
     * @param value the permissions
     * @return this builder
     */
    public Builder permissions(List<String> value) {
      permissions = List.copyOf(value);
      return this;
    }

    /**
     * The metadata bucket. Defaults to empty.
     *
     * @param value the metadata
     * @return this builder
     */
    public Builder userMetadata(Map<String, ? extends @Nullable Object> value) {
      userMetadata = Objects.requireNonNull(value, "userMetadata");
      return this;
    }

    /**
     * Whether the person has a password. Defaults to {@code true}.
     *
     * @param value whether they have one
     * @return this builder
     */
    public Builder hasPassword(boolean value) {
      hasPassword = value;
      return this;
    }

    /**
     * Builds the person.
     *
     * @return the person
     */
    public FakeTenantUser build() {
      return new FakeTenantUser(this);
    }
  }
}
