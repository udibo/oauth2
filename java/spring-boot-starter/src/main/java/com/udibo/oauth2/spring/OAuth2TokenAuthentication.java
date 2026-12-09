package com.udibo.oauth2.spring;

import com.udibo.oauth2.Authorization;
import com.udibo.oauth2.OrganizationContext;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.User;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

/**
 * A request authenticated by a verified access token. The principal is the {@link Token}; the
 * credentials are never exposed. Authorities carry the token's grants under prefixes that cannot
 * collide, so a permission named like a role can never pass a role check:
 *
 * <ul>
 *   <li>{@code SCOPE_<scope>} for each granted scope token ({@code hasAuthority('SCOPE_read')});
 *   <li>{@code ROLE_<role>} for each issuer-wide role ({@code hasRole('admin')});
 *   <li>{@code PERMISSION_<permission>} for each permission;
 *   <li>{@code ORG_ROLE_<role>} for each role in the active organization.
 * </ul>
 */
public final class OAuth2TokenAuthentication extends AbstractAuthenticationToken {
  private static final long serialVersionUID = 1L;

  /** The verified token. */
  @SuppressWarnings("serial") // Tokens are not serialized; the context is per request.
  private final Token<?, ?> token;

  /** The token's authorization. */
  @SuppressWarnings("serial")
  private final Authorization authorization;

  /**
   * Creates an authenticated token.
   *
   * @param token the verified token
   */
  public OAuth2TokenAuthentication(Token<?, ?> token) {
    this(token, Authorization.of(token));
  }

  private OAuth2TokenAuthentication(Token<?, ?> token, Authorization authorization) {
    super(authorities(authorization));
    this.token = token;
    this.authorization = authorization;
    setAuthenticated(true);
  }

  private static List<GrantedAuthority> authorities(Authorization authorization) {
    List<GrantedAuthority> out = new ArrayList<>();
    Scope scope = authorization.scope();
    if (scope != null) {
      scope.tokens().forEach(s -> out.add(new SimpleGrantedAuthority("SCOPE_" + s)));
    }
    authorization.roles().forEach(r -> out.add(new SimpleGrantedAuthority("ROLE_" + r)));
    authorization
        .permissions()
        .forEach(p -> out.add(new SimpleGrantedAuthority("PERMISSION_" + p)));
    OrganizationContext organization = authorization.organization();
    if (organization != null) {
      organization.roles().forEach(r -> out.add(new SimpleGrantedAuthority("ORG_ROLE_" + r)));
    }
    return out;
  }

  /**
   * The verified token.
   *
   * @return the token
   */
  public Token<?, ?> token() {
    return token;
  }

  /**
   * The token's authorization, for checks the authorities do not express.
   *
   * @return the authorization
   */
  public Authorization authorization() {
    return authorization;
  }

  @Override
  public Token<?, ?> getPrincipal() {
    return token;
  }

  /** Always {@code null}: the access token never leaves the filter. */
  @Override
  public @Nullable Object getCredentials() {
    return null;
  }

  /** The user's id, or the client's for a machine token. */
  @Override
  public String getName() {
    User user = token.user();
    return user != null ? user.id() : token.client().id();
  }
}
