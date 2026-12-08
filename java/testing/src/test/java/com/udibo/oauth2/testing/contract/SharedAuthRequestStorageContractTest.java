package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.AuthRequestStorage;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;

/** Runs the suite with independent handles and a clear that removes every record. */
class SharedAuthRequestStorageContractTest implements AuthRequestStorageContract {
  private ConcurrentMap<String, AuthRequestRecord> backing = new ConcurrentHashMap<>();
  private final AtomicInteger open = new AtomicInteger();

  @Override
  public AuthRequestStorage newStorage() {
    backing = new ConcurrentHashMap<>();
    open.incrementAndGet();
    return new MapAuthRequestStorage(backing);
  }

  @Override
  public boolean independentHandles() {
    return true;
  }

  @Override
  public AuthRequestStorage openHandle() {
    open.incrementAndGet();
    return new MapAuthRequestStorage(backing);
  }

  @Override
  public void closeHandle(AuthRequestStorage storage) {
    open.decrementAndGet();
  }

  @AfterEach
  void closesEveryHandle() {
    assertEquals(0, open.get(), "the suite must close every handle it opens");
  }
}
