package com.udibo.oauth2.conformance;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.LockoutRecord;
import com.udibo.oauth2.identity.LockoutStore;
import com.udibo.oauth2.identity.MfaStore;
import com.udibo.oauth2.identity.MfaTotpRecord;
import com.udibo.oauth2.identity.OtpRecord;
import com.udibo.oauth2.identity.OtpStore;
import com.udibo.oauth2.identity.RateLimitStore;
import com.udibo.oauth2.identity.RateLimitWindow;
import com.udibo.oauth2.identity.TokenFlowRecord;
import com.udibo.oauth2.identity.TokenFlowStore;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.jspecify.annotations.Nullable;

/**
 * The library stores the identity harness wraps: each method passes through its fault point ({@code
 * conformance/identity-ops.yaml}, {@code fault_points}) before the memory store runs.
 */
final class IdentityHarnessStores {
  private IdentityHarnessStores() {}

  /**
   * Wraps a lockout store. {@code set} has no fault point; a refused {@code lock} answers "not
   * locked".
   *
   * @param inner the memory store
   * @param hit the fault points
   * @return the wrapped store
   */
  static LockoutStore lockout(LockoutStore inner, IdentityHarnessUsers.Hit hit) {
    return new LockoutStore() {
      @Override
      public @Nullable LockoutRecord get(String userId, Instant now) throws Exception {
        hit.hit("lockout_store.get");
        return inner.get(userId, now);
      }

      @Override
      public LockoutRecord increment(String userId, Instant now) throws Exception {
        hit.hit("lockout_store.increment");
        return inner.increment(userId, now);
      }

      @Override
      public void set(String userId, LockoutRecord record) throws Exception {
        inner.set(userId, record);
      }

      @Override
      public @Nullable Instant lock(String userId, int failures, Instant lockedUntil, Instant now)
          throws Exception {
        return hit.hit("lockout_store.lock")
            ? null
            : inner.lock(userId, failures, lockedUntil, now);
      }

      @Override
      public void release(String userId, int maxAttempts, Instant now) throws Exception {
        hit.hit("lockout_store.release");
        inner.release(userId, maxAttempts, now);
      }

      @Override
      public void clear(String userId) throws Exception {
        hit.hit("lockout_store.clear");
        inner.clear(userId);
      }
    };
  }

  /**
   * Wraps a rate-limit store.
   *
   * @param inner the memory store
   * @param hit the fault points
   * @return the wrapped store
   */
  static RateLimitStore rate(RateLimitStore inner, IdentityHarnessUsers.Hit hit) {
    return new RateLimitStore() {
      @Override
      public RateLimitWindow increment(String key, Duration window, Instant now) throws Exception {
        hit.hit("rate_store.increment");
        return inner.increment(key, window, now);
      }

      @Override
      public void reset(String key) throws Exception {
        hit.hit("rate_store.reset");
        inner.reset(key);
      }
    };
  }

  /**
   * Wraps a token-flow store.
   *
   * @param inner the memory store
   * @param hit the fault points
   * @return the wrapped store
   */
  static TokenFlowStore tokens(TokenFlowStore inner, IdentityHarnessUsers.Hit hit) {
    return new TokenFlowStore() {
      @Override
      public void save(TokenFlowRecord record) throws Exception {
        hit.hit("token_store.save");
        inner.save(record);
      }

      @Override
      public Optional<TokenFlowRecord> get(String tokenHash) throws Exception {
        hit.hit("token_store.get");
        return inner.get(tokenHash);
      }

      @Override
      public boolean markConsumed(String tokenHash, Instant consumedAt) throws Exception {
        hit.hit("token_store.mark_consumed");
        return inner.markConsumed(tokenHash, consumedAt);
      }

      @Override
      public void deleteBySubject(String purpose, String subject) throws Exception {
        hit.hit("token_store.delete_by_subject");
        inner.deleteBySubject(purpose, subject);
      }

      @Override
      public void replacePending(TokenFlowRecord record) throws Exception {
        hit.hit("token_store.replace_pending");
        inner.replacePending(record);
      }
    };
  }

  /**
   * Wraps an OTP store.
   *
   * @param inner the memory store
   * @param hit the fault points
   * @return the wrapped store
   */
  static OtpStore otp(OtpStore inner, IdentityHarnessUsers.Hit hit) {
    return new OtpStore() {
      @Override
      public void create(OtpRecord record) throws Exception {
        hit.hit("otp_store.create");
        inner.create(record);
      }

      @Override
      public Optional<OtpRecord> findActive(String email, String purpose) throws Exception {
        hit.hit("otp_store.find_active");
        return inner.findActive(email, purpose);
      }

      @Override
      public int recordAttempt(String id) throws Exception {
        hit.hit("otp_store.record_attempt");
        return inner.recordAttempt(id);
      }

      @Override
      public boolean consume(String id, @Nullable String subject) throws Exception {
        hit.hit("otp_store.consume");
        return inner.consume(id, subject);
      }

      @Override
      public void invalidateById(String id) throws Exception {
        hit.hit("otp_store.invalidate_by_id");
        inner.invalidateById(id);
      }

      @Override
      public void invalidate(String email, String purpose) throws Exception {
        hit.hit("otp_store.invalidate");
        inner.invalidate(email, purpose);
      }
    };
  }

  /**
   * Wraps an MFA store, mapping its writes onto the semantic fault points: {@code confirm} (the
   * activation), {@code rotate_recovery} (new recovery hashes outside a confirm), {@code advance},
   * {@code spend_recovery}, {@code disable} (the empty recovery list that starts removing MFA) and
   * {@code get}.
   *
   * @param inner the memory store
   * @param hit the fault points
   * @return the wrapped store
   */
  static MfaStore mfa(MfaStore inner, IdentityHarnessUsers.Hit hit) {
    Set<String> confirming = ConcurrentHashMap.newKeySet();
    return new MfaStore() {
      @Override
      public Optional<MfaTotpRecord> getTotp(String userId) throws Exception {
        hit.hit("mfa_store.get");
        return inner.getTotp(userId);
      }

      @Override
      public void setPendingTotp(String userId, Secret secretBase32) throws Exception {
        inner.setPendingTotp(userId, secretBase32);
      }

      @Override
      public boolean activateTotp(String userId, Secret secretBase32, long lastStep)
          throws Exception {
        hit.hit("mfa_store.confirm");
        boolean activated = inner.activateTotp(userId, secretBase32, lastStep);
        if (activated) {
          confirming.add(userId);
        } else {
          confirming.remove(userId);
        }
        return activated;
      }

      @Override
      public void clearTotp(String userId) throws Exception {
        inner.clearTotp(userId);
      }

      @Override
      public boolean advanceLastStep(String userId, long step) throws Exception {
        hit.hit("mfa_store.advance");
        return inner.advanceLastStep(userId, step);
      }

      @Override
      public List<String> getRecoveryHashes(String userId) throws Exception {
        return inner.getRecoveryHashes(userId);
      }

      @Override
      public void setRecoveryHashes(String userId, List<String> hashes) throws Exception {
        boolean afterConfirm = confirming.remove(userId);
        if (hashes.isEmpty()) {
          hit.hit("mfa_store.disable");
        } else if (!afterConfirm) {
          hit.hit("mfa_store.rotate_recovery");
        }
        inner.setRecoveryHashes(userId, hashes);
      }

      @Override
      public boolean consumeRecoveryHash(String userId, String hash) throws Exception {
        hit.hit("mfa_store.spend_recovery");
        return inner.consumeRecoveryHash(userId, hash);
      }
    };
  }
}
