package com.udibo.oauth2.testing;

import com.udibo.oauth2.identity.OtpRecord;
import com.udibo.oauth2.identity.OtpStore;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * An {@link OtpStore} in one process's memory, for tests and local development. Records are lost on
 * restart. Every operation holds one lock, so each is atomic.
 */
public final class MemoryOtpStore implements OtpStore {
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, OtpRecord> records = new LinkedHashMap<>();
  private final Set<String> active = new LinkedHashSet<>();

  /** An empty store. */
  public MemoryOtpStore() {}

  @Override
  public void create(OtpRecord record) {
    lock.lock();
    try {
      records.put(record.id(), record);
      active.add(record.id());
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<OtpRecord> findActive(String email, String purpose) {
    lock.lock();
    try {
      @Nullable OtpRecord latest = null;
      for (String id : active) {
        OtpRecord record = records.get(id);
        if (record != null
            && record.email().equals(email)
            && record.purpose().equals(purpose)
            && (latest == null || !record.createdAt().isBefore(latest.createdAt()))) {
          latest = record;
        }
      }
      return Optional.ofNullable(latest);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public int recordAttempt(String id) {
    lock.lock();
    try {
      OtpRecord record = records.get(id);
      if (record == null) {
        return 0;
      }
      OtpRecord counted = record.withAttempts(record.attempts() + 1);
      records.put(id, counted);
      return counted.attempts();
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean consume(String id, @Nullable String subject) {
    lock.lock();
    try {
      OtpRecord claimed = records.get(id);
      if (claimed == null
          || !Objects.equals(claimed.subject(), subject)
          || !active.remove(id)) {
        return false;
      }
      active.removeIf(activeId -> {
        OtpRecord record = records.get(activeId);
        return record != null
            && record.email().equals(claimed.email())
            && record.purpose().equals(claimed.purpose())
            && !record.createdAt().isAfter(claimed.createdAt());
      });
      return true;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void invalidateById(String id) {
    lock.lock();
    try {
      active.remove(id);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void invalidate(String email, String purpose) {
    lock.lock();
    try {
      active.removeIf(id -> {
        OtpRecord record = records.get(id);
        return record != null && record.email().equals(email) && record.purpose().equals(purpose);
      });
    } finally {
      lock.unlock();
    }
  }
}
