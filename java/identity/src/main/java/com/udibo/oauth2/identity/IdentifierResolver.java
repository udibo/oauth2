package com.udibo.oauth2.identity;

import java.util.EnumMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;

/**
 * Classifies a sign-in identifier ({@link Identifiers#classify}) and hands the trimmed value to the
 * lookup the application configured for that kind. An empty answer means either no lookup is
 * configured for the kind or no user matched; treat both as invalid credentials without saying
 * which.
 *
 * {@snippet
 *  class="com.udibo.oauth2.identity.snippets.IdentitySnippets" region="identifier-resolver"}
 *
 * @param <TUser> the application's user type
 */
public final class IdentifierResolver<TUser> {
  private final Map<IdentifierKind, UserLookup<TUser>> lookups;

  private IdentifierResolver(Map<IdentifierKind, UserLookup<TUser>> lookups) {
    this.lookups = lookups;
  }

  /**
   * Starts a resolver with no lookups; each kind left out is refused.
   *
   * @param <TUser> the application's user type
   * @return a builder
   */
  public static <TUser> Builder<TUser> builder() {
    return new Builder<>();
  }

  /**
   * Resolves an identifier to a user.
   *
   * @param identifier the identifier as typed
   * @return the user, or empty when the kind is not allowed or no user matched
   * @throws Exception when the lookup fails
   */
  public Optional<TUser> resolve(String identifier) throws Exception {
    String value = Identifiers.trim(identifier);
    UserLookup<TUser> lookup = lookups.get(Identifiers.classify(value));
    return lookup == null ? Optional.empty() : Optional.ofNullable(lookup.find(value));
  }

  /**
   * Configures an {@link IdentifierResolver}.
   *
   * @param <TUser> the application's user type
   */
  public static final class Builder<TUser> {
    private final Map<IdentifierKind, UserLookup<TUser>> lookups =
        new EnumMap<>(IdentifierKind.class);

    private Builder() {}

    /**
     * Allows signing in with an email address.
     *
     * @param lookup finds a user by email
     * @return this builder
     */
    public Builder<TUser> email(UserLookup<TUser> lookup) {
      lookups.put(IdentifierKind.EMAIL, Objects.requireNonNull(lookup, "lookup"));
      return this;
    }

    /**
     * Allows signing in with a username.
     *
     * @param lookup finds a user by username
     * @return this builder
     */
    public Builder<TUser> username(UserLookup<TUser> lookup) {
      lookups.put(IdentifierKind.USERNAME, Objects.requireNonNull(lookup, "lookup"));
      return this;
    }

    /**
     * Allows signing in with a phone number.
     *
     * @param lookup finds a user by phone number
     * @return this builder
     */
    public Builder<TUser> phone(UserLookup<TUser> lookup) {
      lookups.put(IdentifierKind.PHONE, Objects.requireNonNull(lookup, "lookup"));
      return this;
    }

    /**
     * Builds the resolver.
     *
     * @return the resolver
     */
    public IdentifierResolver<TUser> build() {
      return new IdentifierResolver<>(new EnumMap<>(lookups));
    }
  }
}
