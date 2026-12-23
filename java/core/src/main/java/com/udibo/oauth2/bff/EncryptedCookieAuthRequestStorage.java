package com.udibo.oauth2.bff;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.AuthRequestStorage;
import com.udibo.oauth2.Presence;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Seal;
import com.udibo.oauth2.crypto.SealKey;
import com.udibo.oauth2.internal.Json;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import org.jspecify.annotations.Nullable;

/**
 * An {@link AuthRequestStorageFactory} that keeps a browser's pending sign-ins in one sealed cookie
 * (AES-256-GCM under an HKDF key with this storage's own label), so a callback can land on any
 * instance. The cookie holds at most {@link Builder#maxPending(int)} sign-ins, newest kept, and
 * drops older ones rather than grow past what browsers keep (3900 bytes of name and value).
 *
 * <p>Sealed cookies open in every port ({@code conformance/vectors/bff-auth-request-cookie.json}).
 */
public final class EncryptedCookieAuthRequestStorage implements AuthRequestStorageFactory {
  /** HKDF {@code info} label this storage derives its key under. */
  public static final String AUTH_REQUEST_COOKIE_KEY_INFO =
      "udibo:oauth2:bff:auth-request-cookie:v1";

  /** How long a pending sign-in stays valid by default: 10 minutes, the client's default too. */
  public static final Duration DEFAULT_TTL = AuthRequestRecord.LIFETIME;

  /** How many pending sign-ins the cookie carries by default. */
  public static final int DEFAULT_MAX_PENDING = 3;

  private static final String BASE_NAME = "oauth2_auth_request";
  private static final int MAX_COOKIE_NAME_VALUE_BYTES = 3900;
  private static final long MAX_SAFE_INTEGER = 9_007_199_254_740_991L;
  private static final String CONSEQUENCE =
      "the pending request would be lost and every callback would fail with an unknown state"
          + " parameter";

  private final SealKey key;
  private final String name;
  private final CookieAttributes attributes;
  private final Duration ttl;
  private final int maxPending;
  private final Clock clock;

  private EncryptedCookieAuthRequestStorage(
      Builder builder, SealKey key, String name, CookieAttributes attributes) {
    this.key = key;
    this.name = name;
    this.attributes = attributes;
    this.ttl = builder.ttl;
    this.maxPending = builder.maxPending;
    this.clock = builder.clock;
  }

  /**
   * A builder sealing under {@code secret}.
   *
   * @param secret the secret, at least 16 bytes as UTF-8 (32 or more recommended)
   * @return the builder
   */
  public static Builder builder(Secret secret) {
    return new Builder(secret);
  }

  /** Builds an {@link EncryptedCookieAuthRequestStorage}. */
  public static final class Builder {
    private final Secret secret;
    private @Nullable String keyContext;
    private CookieOptions cookie = CookieOptions.DEFAULTS;
    private Duration ttl = DEFAULT_TTL;
    private int maxPending = DEFAULT_MAX_PENDING;
    private Clock clock = Clock.systemUTC();

    private Builder(Secret secret) {
      this.secret = Objects.requireNonNull(secret, "secret");
    }

    /**
     * A value unique to the app or deployment, bound into the key; see {@link
     * EncryptedCookieSessionStore.Builder#keyContext(String)}.
     *
     * @param keyContext the context, not empty
     * @return this builder
     */
    public Builder keyContext(String keyContext) {
      this.keyContext = Objects.requireNonNull(keyContext, "keyContext");
      return this;
    }

    /**
     * The cookie's attributes. {@code SameSite} defaults to {@code Lax}, which the callback's
     * top-level navigation needs.
     *
     * @param cookie the attribute overrides
     * @return this builder
     */
    public Builder cookie(CookieOptions cookie) {
      this.cookie = Objects.requireNonNull(cookie, "cookie");
      return this;
    }

    /**
     * How long a pending sign-in stays valid. Defaults to {@link #DEFAULT_TTL}.
     *
     * @param ttl the time to live, longer than zero
     * @return this builder
     */
    public Builder ttl(Duration ttl) {
      this.ttl = Objects.requireNonNull(ttl, "ttl");
      return this;
    }

    /**
     * How many pending sign-ins the cookie carries. Defaults to {@link #DEFAULT_MAX_PENDING}.
     *
     * @param maxPending at least 1
     * @return this builder
     */
    public Builder maxPending(int maxPending) {
      this.maxPending = maxPending;
      return this;
    }

    /**
     * The clock pending sign-ins age on. Defaults to the system clock.
     *
     * @param clock the clock
     * @return this builder
     */
    public Builder clock(Clock clock) {
      this.clock = Objects.requireNonNull(clock, "clock");
      return this;
    }

    /**
     * Builds the storage.
     *
     * @return the storage
     * @throws IllegalArgumentException when the secret is shorter than 16 bytes, the key context is
     *     empty, ill-formed or too long, the time to live is not longer than zero, {@code
     *     maxPending} is below 1, or the cookie options are ones no browser accepts
     */
    public EncryptedCookieAuthRequestStorage build() {
      if (ttl.isNegative() || ttl.isZero()) {
        throw new IllegalArgumentException(
            "ttl must be longer than zero: a pending sign-in has to outlive the redirect to the"
                + " identity provider");
      }
      if (maxPending < 1) {
        throw new IllegalArgumentException("maxPending must be at least 1, got " + maxPending);
      }
      CookieAttributes attributes = CookieAttributes.resolve(cookie, SameSite.LAX);
      String name = attributes.resolveName(cookie, BASE_NAME, CONSEQUENCE);
      SealKey key =
          CookieKeys.derive(List.of(secret), AUTH_REQUEST_COOKIE_KEY_INFO, keyContext).get(0);
      return new EncryptedCookieAuthRequestStorage(this, key, name, attributes);
    }
  }

  /**
   * The cookie's name: the configured one, or {@code __Host-oauth2_auth_request} when the
   * attributes allow that prefix, else {@code oauth2_auth_request}.
   *
   * @return the name
   */
  public String cookieName() {
    return name;
  }

  @Override
  public AuthRequestStorage forRequest(CookieJar cookies) {
    return new Bound(Objects.requireNonNull(cookies, "cookies"));
  }

  /**
   * A summary without key material.
   *
   * @return the summary
   */
  @Override
  public String toString() {
    return "EncryptedCookieAuthRequestStorage[name=" + name + ", ttl=" + ttl + "]";
  }

  /** One pending sign-in, keyed by its state. */
  private record Entry(String state, AuthRequestRecord record) {}

  /** The storage for one request's cookies. */
  private final class Bound implements AuthRequestStorage {
    private final CookieJar cookies;

    Bound(CookieJar cookies) {
      this.cookies = cookies;
    }

    private List<Entry> read() {
      List<Entry> pending = new ArrayList<>();
      String value = cookies.get(name);
      if (value == null || value.isEmpty()) {
        return pending;
      }
      Optional<byte[]> opened = Seal.unseal(key, value);
      if (opened.isEmpty()) {
        return pending;
      }
      Object json;
      try {
        json = Json.parse(opened.get());
      } catch (Json.JsonException e) {
        return pending;
      }
      if (!(json instanceof Map<?, ?> states)) {
        return pending;
      }
      Instant cutoff = clock.instant().minus(ttl);
      for (Map.Entry<?, ?> entry : states.entrySet()) {
        AuthRequestRecord record = recordFromJson(entry.getValue());
        if (record != null && record.createdAt().isAfter(cutoff)) {
          pending.add(new Entry(String.valueOf(entry.getKey()), record));
        }
      }
      return pending;
    }

    private void write(List<Entry> pending, @Nullable String keep) {
      List<Entry> sorted = new ArrayList<>(pending);
      sorted.sort(
          Comparator.comparing((Entry e) -> !e.state().equals(keep))
              .thenComparing((Entry e) -> e.record().createdAt(), Comparator.reverseOrder()));
      List<Entry> kept = new ArrayList<>(sorted.subList(0, Math.min(maxPending, sorted.size())));
      if (kept.isEmpty()) {
        cookies.delete(name, attributes);
        return;
      }
      String sealed = seal(kept);
      while (kept.size() > 1 && name.length() + 1 + sealed.length() > MAX_COOKIE_NAME_VALUE_BYTES) {
        kept.remove(kept.size() - 1);
        sealed = seal(kept);
      }
      cookies.set(name, sealed, attributes, ttl);
    }

    private String seal(List<Entry> pending) {
      Map<String, @Nullable Object> object = new LinkedHashMap<>();
      for (Entry entry : pending) {
        object.put(entry.state(), recordToJson(entry.record()));
      }
      return Seal.seal(key, Json.write(object).getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public @Nullable AuthRequestRecord get(String state) {
      for (Entry entry : read()) {
        if (entry.state().equals(state)) {
          return entry.record();
        }
      }
      return null;
    }

    @Override
    public void set(String state, AuthRequestRecord record) {
      List<Entry> pending = read();
      pending.removeIf(entry -> entry.state().equals(state));
      pending.add(new Entry(state, Objects.requireNonNull(record, "record")));
      write(pending, state);
    }

    @Override
    public @Nullable AuthRequestRecord take(String state) {
      List<Entry> pending = read();
      for (int i = 0; i < pending.size(); i++) {
        if (pending.get(i).state().equals(state)) {
          AuthRequestRecord record = pending.remove(i).record();
          write(pending, null);
          return record;
        }
      }
      return null;
    }

    @Override
    public void delete(String state) {
      List<Entry> pending = read();
      pending.removeIf(entry -> entry.state().equals(state));
      write(pending, null);
    }

    @Override
    public void clear() {
      cookies.delete(name, attributes);
    }
  }

  /** The record as every port seals it: camelCase, {@code createdAt} in epoch milliseconds. */
  static Map<String, @Nullable Object> recordToJson(AuthRequestRecord record) {
    Map<String, @Nullable Object> object = new LinkedHashMap<>();
    object.put("codeVerifier", record.codeVerifier().expose());
    if (record.returnTo() != null) {
      object.put("returnTo", record.returnTo());
    }
    if (record.scope() != null) {
      object.put("scope", record.scope());
    }
    switch (record.maxAge()) {
      case Presence.Absent<Long> absent -> {}
      case Presence.Null<Long> none -> object.put("maxAge", null);
      case Presence.Value<Long> seconds -> object.put("maxAge", seconds.value());
    }
    if (record.scopeForwarded() != null) {
      object.put("scopeForwarded", record.scopeForwarded());
    }
    Secret replaces = record.replacesSession();
    if (replaces != null) {
      object.put("replacesSession", replaces.expose());
    }
    object.put("createdAt", SessionJson.millis(record.createdAt()));
    return object;
  }

  /** Reads a sealed record, or {@code null} for any member of the wrong type. */
  static @Nullable AuthRequestRecord recordFromJson(@Nullable Object value) {
    if (!(value instanceof Map<?, ?> object)
        || !(object.get("codeVerifier") instanceof String codeVerifier)
        || object.get("createdAt") == null) {
      return null;
    }
    Instant createdAt = SessionJson.instant(Objects.requireNonNull(object.get("createdAt")));
    Object returnTo = object.get("returnTo");
    Object scope = object.get("scope");
    Object replaces = object.get("replacesSession");
    Object forwarded = object.get("scopeForwarded");
    if (createdAt == null
        || !(returnTo == null || returnTo instanceof String)
        || !(scope == null || scope instanceof String)
        || !(replaces == null || replaces instanceof String)
        || !(forwarded == null || forwarded instanceof Boolean)) {
      return null;
    }
    Presence<Long> maxAge;
    if (!object.containsKey("maxAge")) {
      maxAge = Presence.absent();
    } else if (object.get("maxAge") == null) {
      maxAge = Presence.ofNull();
    } else {
      Long seconds = wholeSeconds(Objects.requireNonNull(object.get("maxAge")));
      if (seconds == null) {
        return null;
      }
      maxAge = Presence.of(seconds);
    }
    return new AuthRequestRecord(
        Secret.of(codeVerifier),
        (String) returnTo,
        (String) scope,
        maxAge,
        (Boolean) forwarded,
        replaces == null ? null : Secret.of((String) replaces),
        createdAt);
  }

  private static @Nullable Long wholeSeconds(Object value) {
    long seconds;
    if (value instanceof Long n) {
      seconds = n;
    } else if (value instanceof BigDecimal n) {
      try {
        seconds = n.longValueExact();
      } catch (ArithmeticException e) {
        return null;
      }
    } else {
      return null;
    }
    return seconds >= 0 && seconds <= MAX_SAFE_INTEGER ? seconds : null;
  }
}
