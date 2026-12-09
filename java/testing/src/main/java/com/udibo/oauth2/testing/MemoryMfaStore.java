package com.udibo.oauth2.testing;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.MfaStore;
import com.udibo.oauth2.identity.MfaTotpRecord;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * An {@link MfaStore} in one process's memory, for tests and local development. State is lost on
 * restart. Every operation holds one lock, so the three guard methods are atomic.
 */
public final class MemoryMfaStore implements MfaStore {
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, MfaTotpRecord> totp = new HashMap<>();
  private final Map<String, List<String>> recovery = new HashMap<>();

  /** An empty store. */
  public MemoryMfaStore() {}

  @Override
  public Optional<MfaTotpRecord> getTotp(String userId) {
    lock.lock();
    try {
      return Optional.ofNullable(totp.get(userId));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void setPendingTotp(String userId, Secret secretBase32) {
    lock.lock();
    try {
      MfaTotpRecord record = totp.get(userId);
      totp.put(
          userId,
          record == null
              ? new MfaTotpRecord(null, null, secretBase32)
              : new MfaTotpRecord(record.secretBase32(), record.lastStep(), secretBase32));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean activateTotp(String userId, Secret secretBase32, long lastStep) {
    lock.lock();
    try {
      MfaTotpRecord record = totp.get(userId);
      Secret pending = record == null ? null : record.pendingSecretBase32();
      if (pending == null || !pending.matches(secretBase32)) {
        return false;
      }
      totp.put(userId, new MfaTotpRecord(pending, lastStep, null));
      return true;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void clearTotp(String userId) {
    lock.lock();
    try {
      totp.remove(userId);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean advanceLastStep(String userId, long step) {
    lock.lock();
    try {
      MfaTotpRecord record = totp.get(userId);
      if (record == null) {
        return false;
      }
      Long last = record.lastStep();
      if (step <= (last == null ? -1 : last)) {
        return false;
      }
      totp.put(
          userId, new MfaTotpRecord(record.secretBase32(), step, record.pendingSecretBase32()));
      return true;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public List<String> getRecoveryHashes(String userId) {
    lock.lock();
    try {
      return List.copyOf(recovery.getOrDefault(userId, List.of()));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void setRecoveryHashes(String userId, List<String> hashes) {
    lock.lock();
    try {
      recovery.put(userId, new ArrayList<>(hashes));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean consumeRecoveryHash(String userId, String hash) {
    lock.lock();
    try {
      List<String> hashes = recovery.get(userId);
      return hashes != null && hashes.remove(hash);
    } finally {
      lock.unlock();
    }
  }
}
