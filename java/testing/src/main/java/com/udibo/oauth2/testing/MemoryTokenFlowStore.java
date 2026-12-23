package com.udibo.oauth2.testing;

import com.udibo.oauth2.identity.TokenFlowRecord;
import com.udibo.oauth2.identity.TokenFlowStore;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;

/**
 * A {@link TokenFlowStore} in one process's memory, for tests and local development. Records are
 * lost on restart. Every operation holds one lock, so each is atomic.
 */
public final class MemoryTokenFlowStore implements TokenFlowStore {
  private final ReentrantLock lock = new ReentrantLock();
  private final Map<String, TokenFlowRecord> byHash = new LinkedHashMap<>();

  /** An empty store. */
  public MemoryTokenFlowStore() {}

  @Override
  public void save(TokenFlowRecord record) {
    lock.lock();
    try {
      byHash.put(record.tokenHash(), record);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<TokenFlowRecord> get(String tokenHash) {
    lock.lock();
    try {
      return Optional.ofNullable(byHash.get(tokenHash));
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean markConsumed(String tokenHash, Instant consumedAt) {
    lock.lock();
    try {
      TokenFlowRecord record = byHash.get(tokenHash);
      if (record == null || record.consumedAt() != null) {
        return false;
      }
      byHash.put(tokenHash, record.consumed(consumedAt));
      return true;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void deleteBySubject(String purpose, String subject) {
    lock.lock();
    try {
      deletePending(purpose, subject);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public void replacePending(TokenFlowRecord record) {
    lock.lock();
    try {
      deletePending(record.purpose(), record.subject());
      byHash.put(record.tokenHash(), record);
    } finally {
      lock.unlock();
    }
  }

  private void deletePending(String purpose, String subject) {
    byHash
        .values()
        .removeIf(r ->
            r.purpose().equals(purpose) && r.subject().equals(subject) && r.consumedAt() == null);
  }
}
