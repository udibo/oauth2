package com.udibo.oauth2.testing.contract;

import com.udibo.oauth2.AuthorizationCode;
import com.udibo.oauth2.AuthorizationCodeService;
import com.udibo.oauth2.AuthorizationCodeTokenStore;
import com.udibo.oauth2.Client;
import com.udibo.oauth2.CodeExchangeOutcome;
import com.udibo.oauth2.IssuedToken;
import com.udibo.oauth2.RefreshToken;
import com.udibo.oauth2.RefreshTokenStore;
import com.udibo.oauth2.Token;
import com.udibo.oauth2.TokenTypeHint;
import com.udibo.oauth2.User;
import com.udibo.oauth2.testing.MemoryTokenStore;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.locks.ReentrantLock;
import java.util.concurrent.locks.ReentrantReadWriteLock;
import org.jspecify.annotations.Nullable;

/**
 * A store shaped like a durable one, for the suites' own tests: a rotation holds its family's lock,
 * and a code exchange its code's lock, from its claim to its insert and calls the barrier in
 * between, so the held cases run. Handles share the backing store and its locks, as workers share a
 * database.
 */
final class FamilyLockedTokenStore<C extends Client, U extends User>
    implements AuthorizationCodeTokenStore<C, U>, RefreshTokenStore<C, U> {
  private final MemoryTokenStore<C, U> backing;
  private final AuthorizationCodeService<C, U> codes;
  private final TokenRotationBarriers barriers;
  private final CodeExchangeBarriers exchangeBarriers;
  private final ReentrantReadWriteLock storeLock;
  private final Map<String, ReentrantLock> familyLocks;
  private final Map<String, ReentrantLock> codeLocks;

  FamilyLockedTokenStore(
      MemoryTokenStore<C, U> backing,
      AuthorizationCodeService<C, U> codes,
      TokenRotationBarriers barriers,
      CodeExchangeBarriers exchangeBarriers) {
    this(
        backing,
        codes,
        barriers,
        exchangeBarriers,
        new ReentrantReadWriteLock(),
        new ConcurrentHashMap<>(),
        new ConcurrentHashMap<>());
  }

  private FamilyLockedTokenStore(
      MemoryTokenStore<C, U> backing,
      AuthorizationCodeService<C, U> codes,
      TokenRotationBarriers barriers,
      CodeExchangeBarriers exchangeBarriers,
      ReentrantReadWriteLock storeLock,
      Map<String, ReentrantLock> familyLocks,
      Map<String, ReentrantLock> codeLocks) {
    this.backing = backing;
    this.codes = codes;
    this.barriers = barriers;
    this.exchangeBarriers = exchangeBarriers;
    this.storeLock = storeLock;
    this.familyLocks = familyLocks;
    this.codeLocks = codeLocks;
  }

  /** Another handle onto the same backing store and locks. */
  FamilyLockedTokenStore<C, U> handle() {
    return new FamilyLockedTokenStore<>(
        backing, codes, barriers, exchangeBarriers, storeLock, familyLocks, codeLocks);
  }

  private ReentrantLock familyLock(@Nullable String familyId) {
    return familyLocks.computeIfAbsent(familyId == null ? "" : familyId, k -> new ReentrantLock());
  }

  @Override
  public @Nullable RefreshToken<C, U> rotate(RefreshToken<C, U> current, RefreshToken<C, U> next)
      throws Exception {
    storeLock.readLock().lock();
    ReentrantLock family = familyLock(current.familyId());
    family.lock();
    try {
      if (backing.getRefreshToken(current.refreshToken().expose()) == null) {
        return null;
      }
      barriers.afterClaim();
      return backing.rotate(current, next);
    } finally {
      family.unlock();
      storeLock.readLock().unlock();
    }
  }

  @Override
  public boolean revokeFamily(String familyId) {
    storeLock.readLock().lock();
    ReentrantLock family = familyLock(familyId);
    family.lock();
    try {
      return backing.revokeFamily(familyId);
    } finally {
      family.unlock();
      storeLock.readLock().unlock();
    }
  }

  @Override
  public boolean revokeByUser(String userId) {
    storeLock.writeLock().lock();
    try {
      return backing.revokeByUser(userId);
    } finally {
      storeLock.writeLock().unlock();
    }
  }

  @Override
  public boolean revokeCode(String code, @Nullable C client, @Nullable String codeVerifierHash) {
    storeLock.writeLock().lock();
    try {
      return backing.revokeCode(code, client, codeVerifierHash);
    } finally {
      storeLock.writeLock().unlock();
    }
  }

  @Override
  public CodeExchangeOutcome<C, U> exchangeCode(
      String code, AuthorizationCode<C, U> authorizationCode, IssuedToken<C, U> token)
      throws Exception {
    storeLock.readLock().lock();
    ReentrantLock codeLock = codeLocks.computeIfAbsent(code, k -> new ReentrantLock());
    codeLock.lock();
    try {
      if (codes.get(code) == null) {
        return new CodeExchangeOutcome.Claimed<>();
      }
      exchangeBarriers.afterClaim();
      return backing.exchangeCode(code, authorizationCode, token);
    } finally {
      codeLock.unlock();
      storeLock.readLock().unlock();
    }
  }

  @Override
  public @Nullable Token<C, U> getToken(String accessToken) {
    return backing.getToken(accessToken);
  }

  @Override
  public @Nullable RefreshToken<C, U> getRefreshToken(String refreshToken) {
    return backing.getRefreshToken(refreshToken);
  }

  @Override
  public Token<C, U> save(Token<C, U> token) {
    return backing.save(token);
  }

  @Override
  public RefreshToken<C, U> saveRefreshToken(RefreshToken<C, U> token) {
    return backing.saveRefreshToken(token);
  }

  @Override
  public boolean revoke(String value, TokenTypeHint tokenType) {
    return backing.revoke(value, tokenType);
  }

  @Override
  public @Nullable RefreshToken<C, U> getRevokedRefreshToken(String refreshToken) {
    return backing.getRevokedRefreshToken(refreshToken);
  }

  @Override
  public boolean hasLiveRefreshToken(String familyId) {
    return backing.hasLiveRefreshToken(familyId);
  }

  @Override
  public boolean isWithinReplayGrace(RefreshToken<C, U> tombstone, Duration grace) {
    return backing.isWithinReplayGrace(tombstone, grace);
  }
}
