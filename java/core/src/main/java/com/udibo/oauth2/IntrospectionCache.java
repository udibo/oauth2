package com.udibo.oauth2;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.time.Instant;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.function.LongSupplier;
import org.jspecify.annotations.Nullable;

/** Active introspection answers, keyed by a SHA-256 digest of the token. */
final class IntrospectionCache {
  /** When a lookup started, on the monotonic and the wall clock. */
  record Moment(long nanos, Instant wall) {}

  private record Entry(
      Map<String, @Nullable Object> claims, Moment asked, @Nullable Instant expiresAt) {}

  private final Duration ttl;
  private final int maxEntries;
  private final LongSupplier nanoTime;
  private final Map<String, Entry> entries = new LinkedHashMap<>();

  IntrospectionCache(Duration ttl, int maxEntries, LongSupplier nanoTime) {
    this.ttl = ttl;
    this.maxEntries = maxEntries;
    this.nanoTime = nanoTime;
  }

  static String key(String accessToken) {
    try {
      byte[] digest =
          MessageDigest.getInstance("SHA-256").digest(accessToken.getBytes(StandardCharsets.UTF_8));
      return java.util.HexFormat.of().formatHex(digest);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is required of every Java platform", e);
    }
  }

  Moment moment(Instant wall) {
    return new Moment(nanoTime.getAsLong(), wall);
  }

  synchronized @Nullable Map<String, @Nullable Object> get(String key, Moment now) {
    Entry entry = entries.get(key);
    if (entry == null) {
      return null;
    }
    boolean live =
        now.nanos() - entry.asked.nanos() < ttl.toNanos()
            && Duration.between(entry.asked.wall(), now.wall()).compareTo(ttl) < 0
            && (entry.expiresAt == null || entry.expiresAt.isAfter(now.wall()));
    if (!live) {
      entries.remove(key);
      return null;
    }
    return entry.claims;
  }

  /**
   * Keeps {@code claims} when they are active and their {@code exp}, if any, is ahead of {@code
   * now}. The window counts from {@code asked}, when the request was sent.
   */
  void keep(String key, Map<String, @Nullable Object> claims, Moment asked, Instant now) {
    if (!Boolean.TRUE.equals(claims.get("active"))) {
      return;
    }
    Instant expiresAt = null;
    if (claims.containsKey("exp")) {
      expiresAt = Claims.numericDate(claims.get("exp"));
      if (expiresAt == null || !expiresAt.isAfter(now)) {
        return;
      }
    }
    store(key, new Entry(claims, asked, expiresAt));
  }

  private synchronized void store(String key, Entry entry) {
    entries.remove(key);
    entries.put(key, entry);
    Iterator<String> oldest = entries.keySet().iterator();
    while (entries.size() > maxEntries) {
      oldest.next();
      oldest.remove();
    }
  }
}
