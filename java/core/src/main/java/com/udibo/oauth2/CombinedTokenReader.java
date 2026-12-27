package com.udibo.oauth2;

import com.udibo.oauth2.internal.Base64Url;
import com.udibo.oauth2.internal.Json;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.jspecify.annotations.Nullable;

/**
 * Sends JWT access tokens to one reader and everything else to another, for an issuer that issues
 * both. A token goes to the JWT reader when it has three segments and its header's {@code typ} is
 * one of the JWT types ({@code at+jwt} by default, compared like {@link JwksTokenReader} does). The
 * choice only routes: each reader still validates everything.
 *
 * @param <TClient> the application's client type
 * @param <TUser> the application's user type
 */
public final class CombinedTokenReader<TClient extends Client, TUser extends User>
    implements TokenReader<TClient, TUser> {
  private final TokenReader<TClient, TUser> jwt;
  private final TokenReader<TClient, TUser> introspection;
  private final Set<String> jwtTypes;

  /**
   * A reader that routes {@code at+jwt} tokens to {@code jwt}.
   *
   * @param jwt the JWT reader, usually a {@link JwksTokenReader}
   * @param introspection the reader for other tokens, usually an {@link IntrospectionTokenReader}
   */
  public CombinedTokenReader(
      TokenReader<TClient, TUser> jwt, TokenReader<TClient, TUser> introspection) {
    this(jwt, introspection, List.of("at+jwt"));
  }

  /**
   * A reader that routes tokens whose {@code typ} is one of {@code jwtTypes} to {@code jwt}.
   *
   * @param jwt the JWT reader
   * @param introspection the reader for other tokens
   * @param jwtTypes the JWT access token types
   * @throws IllegalArgumentException when {@code jwtTypes} is empty or holds an empty type
   */
  public CombinedTokenReader(
      TokenReader<TClient, TUser> jwt,
      TokenReader<TClient, TUser> introspection,
      List<String> jwtTypes) {
    if (jwtTypes.isEmpty()) {
      throw new IllegalArgumentException("name at least one JWT access token type");
    }
    Set<String> types = new LinkedHashSet<>();
    for (String type : jwtTypes) {
      types.add(JwksTokenReader.normalizeType(type));
    }
    this.jwt = jwt;
    this.introspection = introspection;
    this.jwtTypes = Set.copyOf(types);
  }

  @Override
  public @Nullable Token<TClient, TUser> getToken(String accessToken) throws Exception {
    return (isJwt(accessToken) ? jwt : introspection).getToken(accessToken);
  }

  private boolean isJwt(String accessToken) {
    String[] parts = accessToken.split("\\.", -1);
    if (parts.length != 3) {
      return false;
    }
    try {
      Map<String, @Nullable Object> header = Json.parseObject(Base64Url.decodeStrict(parts[0]));
      return header.get("typ") instanceof String typ
          && !typ.isBlank()
          && jwtTypes.contains(JwksTokenReader.normalizeType(typ));
    } catch (IllegalArgumentException e) {
      return false;
    }
  }

  @Override
  public String toString() {
    return "CombinedTokenReader[" + jwt + ", " + introspection + "]";
  }
}
