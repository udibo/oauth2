package com.udibo.oauth2;

import java.math.BigDecimal;
import java.math.RoundingMode;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/** Reading verified claim sets into tokens: shared by the JWT and introspection readers. */
final class Claims {
  /** The range of an ECMAScript Date, which the reference implementation's NumericDate has. */
  private static final BigDecimal MAX_SECONDS = BigDecimal.valueOf(8_640_000_000_000L);

  private Claims() {}

  static @Nullable String string(Map<String, @Nullable Object> claims, String name) {
    return claims.get(name) instanceof String value && !value.isEmpty() ? value : null;
  }

  /** A NumericDate as an instant, keeping a fractional part; null when it is not one. */
  static @Nullable Instant numericDate(@Nullable Object value) {
    BigDecimal seconds =
        switch (value) {
          case Long l -> BigDecimal.valueOf(l);
          case java.math.BigInteger b -> new BigDecimal(b);
          case BigDecimal d -> d;
          case null, default -> null;
        };
    if (seconds == null || seconds.abs().compareTo(MAX_SECONDS) > 0) {
      return null;
    }
    BigDecimal whole = seconds.setScale(0, RoundingMode.FLOOR);
    long nanos =
        seconds.subtract(whole).movePointRight(9).setScale(0, RoundingMode.FLOOR).longValue();
    return Instant.ofEpochSecond(whole.longValueExact(), nanos);
  }

  /** An {@code aud} that is the expected value, or an array of non-empty strings holding it. */
  static boolean hasAudience(@Nullable Object aud, List<String> accepted) {
    if (aud instanceof String one) {
      return accepted.contains(one);
    }
    if (!(aud instanceof List<?> many)) {
      return false;
    }
    boolean found = false;
    for (Object value : many) {
      if (!(value instanceof String s) || s.isEmpty()) {
        return false;
      }
      found = found || accepted.contains(s);
    }
    return found;
  }

  /** The {@code act} claim of an actor chain (RFC 8693 section 4.1). */
  static Map<String, Object> actorJson(ActorClaim actor) {
    Map<String, Object> out = new java.util.LinkedHashMap<>();
    out.put("sub", actor.sub());
    out.put("client_id", actor.clientId());
    ActorClaim inner = actor.act();
    if (inner != null) {
      out.put("act", actorJson(inner));
    }
    return out;
  }

  /** An RFC 8693 {@code act} chain, or null without one; throws when it is malformed. */
  static @Nullable ActorClaim actor(@Nullable Object value, int depth) {
    if (value == null) {
      return null;
    }
    if (depth > ActorClaim.MAX_DEPTH || !(value instanceof Map<?, ?> fields)) {
      throw new IllegalArgumentException("invalid actor claim");
    }
    if (!(fields.get("sub") instanceof String sub)
        || !(fields.get("client_id") instanceof String id)) {
      throw new IllegalArgumentException("invalid actor claim");
    }
    return new ActorClaim(sub, id, actor(fields.get("act"), depth + 1));
  }

  /**
   * Builds a token from its verified claims: the confirmation, actor and scope, then the client and
   * user from the application's projections. Returns null when the claims do not describe a token
   * the reader accepts; projection failures propagate.
   */
  static <TClient extends Client, TUser extends User> @Nullable Token<TClient, TUser> token(
      Secret accessToken,
      @Nullable Instant expiresAt,
      Map<String, @Nullable Object> claims,
      String clientIdClaim,
      ClaimProjection<TClient> clients,
      @Nullable ClaimProjection<TUser> users,
      boolean dpop)
      throws Exception {
    TokenConfirmation confirmation = null;
    if (claims.containsKey("cnf")) {
      if (!(claims.get("cnf") instanceof Map<?, ?> cnf)
          || !(cnf.get("jkt") instanceof String jkt)
          || jkt.isEmpty()) {
        return null;
      }
      confirmation = new TokenConfirmation(jkt);
    } else if (dpop) {
      return null;
    }
    ActorClaim actor;
    try {
      actor = actor(claims.get("act"), 1);
    } catch (IllegalArgumentException e) {
      return null;
    }
    Scope scope = null;
    if (claims.containsKey("scope")) {
      if (!(claims.get("scope") instanceof String text)) {
        return null;
      }
      try {
        scope = Scope.parse(text);
      } catch (IllegalArgumentException e) {
        return null;
      }
    }
    String clientId = string(claims, clientIdClaim);
    if (clientId == null) {
      return null;
    }
    TClient client = clients.project(claims);
    if (client == null || !client.id().equals(clientId)) {
      return null;
    }
    TUser user = null;
    if (claims.containsKey("sub")) {
      String sub = string(claims, "sub");
      if (sub == null) {
        return null;
      }
      if (!sub.equals(clientId)) {
        if (users == null) {
          return null;
        }
        user = users.project(claims);
        if (user == null || !user.id().equals(sub)) {
          return null;
        }
      }
    }
    return Token.<TClient, TUser>builder(accessToken, client)
        .accessTokenExpiresAt(expiresAt)
        .user(user)
        .scope(scope)
        .claims(claims)
        .actor(actor)
        .confirmation(confirmation)
        .build();
  }
}
