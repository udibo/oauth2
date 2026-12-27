package com.udibo.oauth2.bff;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.crypto.Crypto;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * Remembers, for a short grace period, which cookie replaced a rotated one, keyed by digests so no
 * cookie value is held as a key. A logout or revocation that ends a session forgets its whole
 * chain, and a rotation that was in flight when its session ended records nothing.
 */
final class RotatedCookies {
  private final Duration ttl;
  private final int maxEntries;
  private final Clock clock;
  private final ReentrantLock lock = new ReentrantLock();
  private final LinkedHashMap<String, Successor> successors = new LinkedHashMap<>();
  private final List<Pending> pending = new ArrayList<>();

  private record Successor(Secret cookieValue, String digest, Instant expiresAt) {}

  /** A rotation in flight from the cookie whose digest is {@code key}. */
  static final class Pending {
    private final String key;
    private boolean ended;

    private Pending(String key) {
      this.key = key;
    }
  }

  RotatedCookies(Duration ttl, int maxEntries, Clock clock) {
    this.ttl = ttl;
    this.maxEntries = maxEntries;
    this.clock = clock;
  }

  Pending start(String previous) {
    Pending started = new Pending(Crypto.sha256Hex(previous));
    lock.lock();
    try {
      pending.add(started);
    } finally {
      lock.unlock();
    }
    return started;
  }

  void finish(Pending rotation, @Nullable String successor) {
    lock.lock();
    try {
      pending.remove(rotation);
      if (successor == null || rotation.ended) {
        return;
      }
      successors.remove(rotation.key);
      Instant now = clock.instant();
      successors.put(
          rotation.key,
          new Successor(Secret.of(successor), Crypto.sha256Hex(successor), now.plus(ttl)));
      Iterator<Successor> oldest = successors.values().iterator();
      while (oldest.hasNext()) {
        Successor entry = oldest.next();
        if (successors.size() <= maxEntries && entry.expiresAt().isAfter(now)) {
          break;
        }
        oldest.remove();
      }
    } finally {
      lock.unlock();
    }
  }

  @Nullable String successor(String cookieValue) {
    String key = Crypto.sha256Hex(cookieValue);
    lock.lock();
    try {
      Successor entry = successors.get(key);
      if (entry == null) {
        return null;
      }
      if (!entry.expiresAt().isAfter(clock.instant())) {
        successors.remove(key);
        return null;
      }
      return entry.cookieValue().expose();
    } finally {
      lock.unlock();
    }
  }

  void forget(String cookieValue) {
    Set<String> ended = new HashSet<>();
    ended.add(Crypto.sha256Hex(cookieValue));
    lock.lock();
    try {
      boolean dropped = true;
      while (dropped) {
        dropped = false;
        Iterator<Map.Entry<String, Successor>> entries = successors.entrySet().iterator();
        while (entries.hasNext()) {
          Map.Entry<String, Successor> entry = entries.next();
          if (ended.contains(entry.getKey()) || ended.contains(entry.getValue().digest())) {
            entries.remove();
            ended.add(entry.getKey());
            ended.add(entry.getValue().digest());
            dropped = true;
          }
        }
      }
      for (Pending rotation : pending) {
        if (ended.contains(rotation.key)) {
          rotation.ended = true;
        }
      }
    } finally {
      lock.unlock();
    }
  }
}
