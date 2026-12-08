package com.udibo.oauth2.testing.contract;

import static org.junit.jupiter.api.Assertions.assertThrows;

import com.udibo.oauth2.AuthRequestRecord;
import com.udibo.oauth2.AuthRequestStorage;
import com.udibo.oauth2.Presence;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.Test;

/** The suite fails stores that break the contract, so a passing run means something. */
class AuthRequestContractSelfTest {
  /** Take reads but never removes. */
  private static final class Keeping implements AuthRequestStorageContract {
    @Override
    public AuthRequestStorage newStorage() {
      return new MapAuthRequestStorage() {
        @Override
        public @Nullable AuthRequestRecord take(String state) {
          return map.get(state);
        }
      };
    }
  }

  /** Drops a recorded null max age to absent and leaves take unimplemented. */
  private static final class Lossy implements AuthRequestStorageContract {
    @Override
    public AuthRequestStorage newStorage() {
      return new MapAuthRequestStorage() {
        @Override
        public void set(String state, AuthRequestRecord record) {
          super.set(
              state,
              record.maxAge() instanceof Presence.Null<Long>
                  ? new AuthRequestRecord(
                      record.codeVerifier(),
                      record.returnTo(),
                      record.scope(),
                      Presence.absent(),
                      record.scopeForwarded(),
                      record.replacesSession(),
                      record.createdAt())
                  : record);
        }

        @Override
        public @Nullable AuthRequestRecord take(String state) {
          throw new UnsupportedOperationException("take");
        }
      };
    }
  }

  /** Clears every record while claiming a scoped clear. */
  private static final class ClearsAll implements AuthRequestStorageContract {
    @Override
    public AuthRequestStorage newStorage() {
      return new MapAuthRequestStorage();
    }

    @Override
    public ClearScope clearScope() {
      return ClearScope.SCOPED;
    }
  }

  @Test
  void failsAStoreWhoseTakeKeepsTheRecord() {
    Keeping suite = new Keeping();
    assertThrows(AssertionError.class, suite::takeReturnsAndRemoves);
    assertThrows(AssertionError.class, suite::handsRecordToExactlyOneTaker);
  }

  @Test
  void failsALossyStore() {
    Lossy suite = new Lossy();
    assertThrows(AssertionError.class, suite::keepsRecordedNullMaxAge);
    assertThrows(AssertionError.class, suite::takeIsImplemented);
  }

  @Test
  void failsAScopedStoreThatClearsEverything() {
    assertThrows(AssertionError.class, new ClearsAll()::scopedClearLeavesLiveRecords);
  }

  @Test
  void openHandleIsUnsupportedByDefault() {
    AuthRequestStorageContract suite = MapAuthRequestStorage::new;
    assertThrows(UnsupportedOperationException.class, suite::openHandle);
  }
}
