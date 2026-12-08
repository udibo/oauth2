package com.udibo.oauth2;

import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.Semaphore;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A {@link ClientCredentialStore} that serializes sessions within one process and keeps credentials
 * in memory. Applications with several instances implement the same lease over shared storage.
 */
public final class MemoryClientCredentialStore implements ClientCredentialStore {
  private static final class Row {
    final Semaphore gate = new Semaphore(1);
    int refs;
    @Nullable ClientToken token;
  }

  private final ReentrantLock lock = new ReentrantLock();
  private final Map<ClientCredentialKey, Row> rows = new HashMap<>();

  /** Creates an empty store. */
  public MemoryClientCredentialStore() {}

  @Override
  public ClientCredentialLease acquire(ClientCredentialKey key) throws InterruptedException {
    Row row;
    lock.lock();
    try {
      row = rows.computeIfAbsent(key, k -> new Row());
      row.refs++;
    } finally {
      lock.unlock();
    }
    try {
      row.gate.acquire();
    } catch (InterruptedException e) {
      lock.lock();
      try {
        drop(key, row);
      } finally {
        lock.unlock();
      }
      throw e;
    }
    return new Lease(key, row);
  }

  private void drop(ClientCredentialKey key, Row row) {
    row.refs--;
    if (row.refs == 0 && row.token == null) {
      rows.remove(key);
    }
  }

  private final class Lease implements ClientCredentialLease {
    private final ClientCredentialKey key;
    private final Row row;
    private boolean active = true;

    Lease(ClientCredentialKey key, Row row) {
      this.key = key;
      this.row = row;
    }

    @Override
    public @Nullable ClientToken load() {
      lock.lock();
      try {
        requireActive();
        return row.token;
      } finally {
        lock.unlock();
      }
    }

    @Override
    public void replace(@Nullable ClientToken token) {
      lock.lock();
      try {
        requireActive();
        row.token = token;
      } finally {
        lock.unlock();
      }
    }

    private void requireActive() {
      if (!active) {
        throw new IllegalStateException("credential lease expired");
      }
    }

    @Override
    public void close() {
      lock.lock();
      try {
        if (!active) {
          return;
        }
        active = false;
        row.gate.release();
        drop(key, row);
      } finally {
        lock.unlock();
      }
    }
  }

  @Override
  public String toString() {
    return "MemoryClientCredentialStore";
  }
}
