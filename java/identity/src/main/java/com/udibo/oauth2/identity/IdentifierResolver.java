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
 * <pre>{@code
 * IdentifierResolver<User> resolver =
 *     IdentifierResolver.<User>builder().email(users::byEmail).username(users::byUsername).build();
 * Optional<User> user = resolver.resolve(form.get("identifier"));
 * }</pre>
 *
 * @param <U> the application's user type
 */
public final class IdentifierResolver<U> {
  private final Map<IdentifierKind, UserLookup<U>> lookups;

  private IdentifierResolver(Map<IdentifierKind, UserLookup<U>> lookups) {
    this.lookups = lookups;
  }

  /**
   * Starts a resolver with no lookups; each kind left out is refused.
   *
   * @param <U> the application's user type
   * @return a builder
   */
  public static <U> Builder<U> builder() {
    return new Builder<>();
  }

  /**
   * Resolves an identifier to a user.
   *
   * @param identifier the identifier as typed
   * @return the user, or empty when the kind is not allowed or no user matched
   * @throws Exception when the lookup fails
   */
  public Optional<U> resolve(String identifier) throws Exception {
    String value = Identifiers.trim(identifier);
    UserLookup<U> lookup = lookups.get(Identifiers.classify(value));
    return lookup == null ? Optional.empty() : Optional.ofNullable(lookup.find(value));
  }

  /**
   * Configures an {@link IdentifierResolver}.
   *
   * @param <U> the application's user type
   */
  public static final class Builder<U> {
    private final Map<IdentifierKind, UserLookup<U>> lookups = new EnumMap<>(IdentifierKind.class);

    private Builder() {}

    /**
     * Allows signing in with an email address.
     *
     * @param lookup finds a user by email
     * @return this builder
     */
    public Builder<U> email(UserLookup<U> lookup) {
      lookups.put(IdentifierKind.EMAIL, Objects.requireNonNull(lookup, "lookup"));
      return this;
    }

    /**
     * Allows signing in with a username.
     *
     * @param lookup finds a user by username
     * @return this builder
     */
    public Builder<U> username(UserLookup<U> lookup) {
      lookups.put(IdentifierKind.USERNAME, Objects.requireNonNull(lookup, "lookup"));
      return this;
    }

    /**
     * Allows signing in with a phone number.
     *
     * @param lookup finds a user by phone number
     * @return this builder
     */
    public Builder<U> phone(UserLookup<U> lookup) {
      lookups.put(IdentifierKind.PHONE, Objects.requireNonNull(lookup, "lookup"));
      return this;
    }

    /**
     * Builds the resolver.
     *
     * @return the resolver
     */
    public IdentifierResolver<U> build() {
      return new IdentifierResolver<>(new EnumMap<>(lookups));
    }
  }
}
