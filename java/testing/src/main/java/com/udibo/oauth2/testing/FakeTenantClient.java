package com.udibo.oauth2.testing;

import com.udibo.oauth2.AccessTokenFormat;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.GrantType;
import com.udibo.oauth2.Secret;
import java.util.List;
import java.util.Objects;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * An OAuth 2.0 application registered in a {@link FakeTenant}. Build one with {@link
 * #builder(String)}. Its grants default to {@code authorization_code} and {@code refresh_token};
 * name {@code client_credentials} for a machine application, whose token from that grant is the
 * application's own and names no person.
 */
public final class FakeTenantClient implements Client {
  /** Whose application this is. */
  public enum Type {
    /**
     * The tenant's own application: its credentials belong to the login session they were issued
     * from, so a later sign-in in that browser revokes them, revoking one ends the session, and
     * ending the session revokes them.
     */
    FIRST_PARTY,
    /**
     * Another party's application: its credentials only name the session they came from, and
     * outlive it.
     */
    THIRD_PARTY
  }

  private final String id;
  private final @Nullable Secret secret;
  private final Set<GrantType> grants;
  private final List<String> redirectUris;
  private final @Nullable List<String> scopes;
  private final List<FakeTenantMachinePermission> machinePermissions;
  private final AccessTokenFormat accessTokenFormat;
  private final @Nullable String audience;
  private final Type type;

  private FakeTenantClient(Builder b) {
    id = b.id;
    secret = b.secret;
    grants = b.grants;
    redirectUris = b.redirectUris;
    scopes = b.scopes;
    machinePermissions = b.machinePermissions;
    accessTokenFormat = b.accessTokenFormat;
    audience = b.audience;
    type = b.type;
  }

  /**
   * Starts building an application.
   *
   * @param id its client id
   * @return a builder
   */
  public static Builder builder(String id) {
    return new Builder(id);
  }

  @Override
  public String id() {
    return id;
  }

  /**
   * The secret of a confidential client, or {@code null} for a public one. Only a confidential
   * client may use the {@code client_credentials} grant (RFC 6749 §4.4), and only a confidential
   * client may introspect, and only the tokens issued to it; any other introspection answers {@code
   * active: false}.
   *
   * @return the secret, or {@code null}
   */
  public @Nullable Secret secret() {
    return secret;
  }

  @Override
  public Set<GrantType> grants() {
    return grants;
  }

  @Override
  public List<String> redirectUris() {
    return redirectUris;
  }

  /**
   * The scopes a {@code client_credentials} token may carry, as an administrator allowlists them on
   * a real tenant. The fake's machine vocabulary is {@code identity:organizations:read} and {@code
   * identity:organizations:write}, so a token asking for any other scope, allowlisted or not, an
   * OIDC scope included, is refused with {@code invalid_scope}. Ignored on every other grant.
   *
   * @return the allowlist, or {@code null} when none was stated
   */
  public @Nullable List<String> scopes() {
    return scopes;
  }

  /**
   * The permissions a tenant administrator assigned this machine application. {@code GET
   * /api/resource-grants} answers only a {@code client_credentials} token of an application holding
   * {@code resource_grants.read}, and hides itself with a 404 from every other.
   *
   * @return the permissions
   */
  public List<FakeTenantMachinePermission> machinePermissions() {
    return machinePermissions;
  }

  @Override
  public AccessTokenFormat accessTokenFormat() {
    return accessTokenFormat;
  }

  /**
   * A JWT access token's {@code aud}.
   *
   * @return the audience, or {@code null} for the client id
   */
  public @Nullable String audience() {
    return audience;
  }

  /**
   * Whose application this is.
   *
   * @return the type
   */
  public Type type() {
    return type;
  }

  @Override
  public String toString() {
    return "FakeTenantClient[id=" + id + ", type=" + type + "]";
  }

  /** Builds a {@link FakeTenantClient}. */
  public static final class Builder {
    private final String id;
    private @Nullable Secret secret;
    private Set<GrantType> grants =
        Set.of(GrantType.Standard.AUTHORIZATION_CODE, GrantType.Standard.REFRESH_TOKEN);
    private List<String> redirectUris = List.of();
    private @Nullable List<String> scopes;
    private List<FakeTenantMachinePermission> machinePermissions = List.of();
    private AccessTokenFormat accessTokenFormat = AccessTokenFormat.OPAQUE;
    private @Nullable String audience;
    private Type type = Type.FIRST_PARTY;

    private Builder(String id) {
      this.id = Objects.requireNonNull(id, "id");
    }

    /**
     * Makes the client confidential. Omit for a public client.
     *
     * @param value its secret
     * @return this builder
     */
    public Builder secret(Secret value) {
      secret = Objects.requireNonNull(value, "secret");
      return this;
    }

    /**
     * The grant types it may use. Defaults to {@code authorization_code} and {@code refresh_token}.
     *
     * @param value the grant types
     * @return this builder
     */
    public Builder grants(GrantType... value) {
      grants = Set.of(value);
      return this;
    }

    /**
     * Its registered redirect URIs.
     *
     * @param value the URIs
     * @return this builder
     */
    public Builder redirectUris(String... value) {
      redirectUris = List.of(value);
      return this;
    }

    /**
     * The scopes its {@code client_credentials} tokens may carry: an application allowed that grant
     * has to state it, as a tenant refuses to register one that does not, so {@link
     * FakeTenant#addClient} throws. Pass an empty list to deny every scope.
     *
     * @param value the allowlist
     * @return this builder
     */
    public Builder scopes(List<String> value) {
      scopes = List.copyOf(value);
      return this;
    }

    /**
     * The permissions an administrator assigned it. Defaults to none.
     *
     * @param value the permissions
     * @return this builder
     */
    public Builder machinePermissions(FakeTenantMachinePermission... value) {
      machinePermissions = List.of(value);
      return this;
    }

    /**
     * {@link AccessTokenFormat#JWT} issues RFC 9068 access tokens signed with the tenant's JWKS
     * key, for a resource server that validates locally. Defaults to {@link
     * AccessTokenFormat#OPAQUE}.
     *
     * @param value the format
     * @return this builder
     */
    public Builder accessTokenFormat(AccessTokenFormat value) {
      accessTokenFormat = Objects.requireNonNull(value, "accessTokenFormat");
      return this;
    }

    /**
     * A JWT access token's {@code aud}. Defaults to the client id.
     *
     * @param value the audience
     * @return this builder
     */
    public Builder audience(String value) {
      audience = Objects.requireNonNull(value, "audience");
      return this;
    }

    /**
     * Whose application this is. Defaults to {@link Type#FIRST_PARTY}.
     *
     * @param value the type
     * @return this builder
     */
    public Builder type(Type value) {
      type = Objects.requireNonNull(value, "type");
      return this;
    }

    /**
     * Builds the application.
     *
     * @return the application
     */
    public FakeTenantClient build() {
      return new FakeTenantClient(this);
    }
  }
}
