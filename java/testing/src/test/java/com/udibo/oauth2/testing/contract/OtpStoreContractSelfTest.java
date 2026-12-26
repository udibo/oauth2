package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.identity.OtpRecord;
import com.udibo.oauth2.identity.OtpStore;
import com.udibo.oauth2.testing.MemoryOtpStore;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Exercises the replacement case that a multi-code store skips. */
class OtpStoreContractSelfTest {
  private record SingleCodeSuite(OtpStore store) implements OtpStoreContract {
    @Override
    public boolean oneActiveCode() {
      return true;
    }

    @Override
    public OtpStore newStore() {
      return store;
    }
  }

  @Test
  void rejectsAStoreThatOnlyHidesTheOlderCode() {
    var suite = new SingleCodeSuite(new MemoryOtpStore());
    assertThrows(AssertionError.class, suite::findActiveReplacesPairsActiveCode);
  }

  @Test
  void acceptsAStoreThatReplacesTheOlderCode() {
    var suite = new SingleCodeSuite(new ReplacingStore());
    assertDoesNotThrow(suite::findActiveReplacesPairsActiveCode);
  }

  private static final class ReplacingStore implements OtpStore {
    private final MemoryOtpStore codes = new MemoryOtpStore();

    @Override
    public synchronized void create(OtpRecord record) {
      codes.invalidate(record.email(), record.purpose());
      codes.create(record);
    }

    @Override
    public synchronized Optional<OtpRecord> findActive(String email, String purpose) {
      return codes.findActive(email, purpose);
    }

    @Override
    public synchronized int recordAttempt(String id) {
      return codes.recordAttempt(id);
    }

    @Override
    public synchronized boolean consume(String id) {
      return codes.consume(id);
    }

    @Override
    public synchronized void invalidateById(String id) {
      codes.invalidateById(id);
    }

    @Override
    public synchronized void invalidate(String email, String purpose) {
      codes.invalidate(email, purpose);
    }
  }
}
