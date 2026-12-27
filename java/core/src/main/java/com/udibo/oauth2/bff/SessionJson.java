package com.udibo.oauth2.bff;

import com.udibo.oauth2.ClientToken;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;
import java.math.BigDecimal;
import java.time.DateTimeException;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * The JSON form of a session that sealed cookies carry, shared with TypeScript and Rust: camelCase
 * members and epoch-millisecond times, secrets exposed.
 */
final class SessionJson {
  private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;

  private SessionJson() {}

  static Map<String, @Nullable Object> write(SessionData data) {
    ClientToken bundle = data.tokens();
    Map<String, @Nullable Object> tokens = new LinkedHashMap<>();
    tokens.put("accessToken", bundle.accessToken().expose());
    Instant expiresAt = bundle.expiresAt();
    if (expiresAt != null) {
      tokens.put("accessTokenExpiresAt", millis(expiresAt));
    }
    Scope scope = bundle.scope();
    if (scope != null) {
      tokens.put("scope", scope.toString());
    }
    tokens.put("tokenType", bundle.tokenType());
    Secret idToken = bundle.idToken();
    if (idToken != null) {
      tokens.put("idToken", idToken.expose());
    }
    Map<String, @Nullable Object> session = new LinkedHashMap<>();
    session.put("tokens", tokens);
    Secret refreshToken = bundle.refreshToken();
    if (refreshToken != null) {
      session.put("refreshToken", refreshToken.expose());
    }
    Map<String, @Nullable Object> user = data.user();
    if (user != null) {
      session.put("user", user);
    }
    Secret sid = data.sid();
    if (sid != null) {
      session.put("sid", sid.expose());
    }
    String sub = data.sub();
    if (sub != null) {
      session.put("sub", sub);
    }
    String iss = data.iss();
    if (iss != null) {
      session.put("iss", iss);
    }
    session.put("createdAt", millis(data.createdAt()));
    session.put("updatedAt", millis(data.updatedAt()));
    return session;
  }

  /**
   * The session {@code value} holds, or {@code null} when it is not one; unknown members are
   * ignored.
   */
  static @Nullable SessionData read(@Nullable Object value) {
    if (!(value instanceof Map<?, ?> session) || !(session.get("tokens") instanceof Map<?, ?> t)) {
      return null;
    }
    if (!(t.get("accessToken") instanceof String accessToken)
        || !(t.get("tokenType") instanceof String tokenType)) {
      return null;
    }
    Object rawExpiry = t.get("accessTokenExpiresAt");
    Instant expiresAt = null;
    if (rawExpiry != null) {
      expiresAt = instant(rawExpiry);
      if (expiresAt == null) {
        return null;
      }
    }
    Scope scope = null;
    Object rawScope = t.get("scope");
    if (rawScope != null) {
      if (!(rawScope instanceof String text)) {
        return null;
      }
      try {
        scope = Scope.parse(text);
      } catch (RuntimeException e) {
        return null;
      }
    }
    Object idToken = t.get("idToken");
    Object refreshToken = session.get("refreshToken");
    Object sid = session.get("sid");
    Object sub = session.get("sub");
    Object iss = session.get("iss");
    if (!optionalString(iss)
        || !optionalString(idToken)
        || !optionalString(refreshToken)
        || !optionalString(sid)
        || Secret.PLACEHOLDER.equals(sid)
        || !optionalString(sub)) {
      return null;
    }
    Object rawUser = session.get("user");
    Map<String, @Nullable Object> user = null;
    if (rawUser != null) {
      if (!(rawUser instanceof Map<?, ?> claims)) {
        return null;
      }
      user = new LinkedHashMap<>();
      for (Map.Entry<?, ?> entry : claims.entrySet()) {
        user.put(String.valueOf(entry.getKey()), entry.getValue());
      }
    }
    Object rawCreated = session.get("createdAt");
    Object rawUpdated = session.get("updatedAt");
    Instant createdAt = rawCreated == null ? null : instant(rawCreated);
    Instant updatedAt = rawUpdated == null ? null : instant(rawUpdated);
    if (createdAt == null || updatedAt == null) {
      return null;
    }
    ClientToken tokens =
        new ClientToken(
            Secret.of(accessToken),
            tokenType,
            refreshToken == null ? null : Secret.of((String) refreshToken),
            idToken == null ? null : Secret.of((String) idToken),
            scope,
            expiresAt);
    return new SessionData(
        tokens,
        user,
        Secret.ofNullable((String) sid),
        (String) sub,
        (String) iss,
        createdAt,
        updatedAt);
  }

  private static boolean optionalString(@Nullable Object value) {
    return value == null || value instanceof String;
  }

  static long millis(Instant instant) {
    try {
      return instant.toEpochMilli();
    } catch (ArithmeticException e) {
      return instant.isBefore(Instant.EPOCH) ? Long.MIN_VALUE : Long.MAX_VALUE;
    }
  }

  /** A whole number JavaScript holds exactly, or {@code null}. */
  static @Nullable Long safeInteger(Object value) {
    long number;
    if (value instanceof Long n) {
      number = n;
    } else if (value instanceof BigDecimal n) {
      try {
        number = n.longValueExact();
      } catch (ArithmeticException e) {
        return null;
      }
    } else {
      return null;
    }
    return number >= -MAX_SAFE_INTEGER && number <= MAX_SAFE_INTEGER ? number : null;
  }

  /** An epoch-millisecond time: a whole number JavaScript holds exactly. */
  static @Nullable Instant instant(Object value) {
    Long ms = safeInteger(value);
    if (ms == null) {
      return null;
    }
    try {
      return Instant.ofEpochMilli(ms);
    } catch (DateTimeException e) {
      return null;
    }
  }
}
