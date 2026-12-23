package com.udibo.oauth2.testing;

import com.udibo.oauth2.identity.Passkey;
import com.udibo.oauth2.identity.PasskeyAddResult;
import com.udibo.oauth2.identity.PasskeyStore;
import com.udibo.oauth2.identity.PasskeyUse;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.locks.ReentrantLock;
import org.jspecify.annotations.Nullable;

/**
 * A {@link PasskeyStore} in one process's memory, for tests and local development. Passkeys are
 * lost on restart. Every operation holds one lock, so each is atomic.
 */
public final class MemoryPasskeyStore implements PasskeyStore {
  private final ReentrantLock lock = new ReentrantLock();
  private final List<Passkey> passkeys = new ArrayList<>();

  /** An empty store. */
  public MemoryPasskeyStore() {}

  @Override
  public List<Passkey> listPasskeys(String userId, @Nullable String rpId) {
    lock.lock();
    try {
      return passkeys.stream()
          .filter(passkey -> passkey.userId().equals(userId))
          .filter(passkey -> rpId == null || passkey.rpId().equals(rpId))
          .sorted(Comparator.comparing(Passkey::createdAt))
          .toList();
    } finally {
      lock.unlock();
    }
  }

  @Override
  public Optional<Passkey> findPasskey(String credentialId) {
    lock.lock();
    try {
      return find(credentialId);
    } finally {
      lock.unlock();
    }
  }

  @Override
  public PasskeyAddResult addPasskey(Passkey passkey, int limit) {
    lock.lock();
    try {
      if (find(passkey.credentialId()).isPresent()) {
        return PasskeyAddResult.DUPLICATE;
      }
      long held = passkeys.stream().filter(p -> p.userId().equals(passkey.userId())).count();
      if (held >= limit) {
        return PasskeyAddResult.LIMIT_REACHED;
      }
      passkeys.add(passkey);
      return PasskeyAddResult.ADDED;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean recordUse(String credentialId, PasskeyUse use) {
    lock.lock();
    try {
      for (int i = 0; i < passkeys.size(); i++) {
        Passkey passkey = passkeys.get(i);
        if (passkey.credentialId().equals(credentialId)) {
          if (passkey.signCount() != use.previousSignCount()) {
            return false;
          }
          passkeys.set(
              i,
              passkey.toBuilder()
                  .signCount(use.signCount())
                  .backedUp(use.backedUp())
                  .lastUsedAt(use.usedAt())
                  .build());
          return true;
        }
      }
      return false;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean renamePasskey(String userId, String credentialId, String name) {
    lock.lock();
    try {
      for (int i = 0; i < passkeys.size(); i++) {
        Passkey passkey = passkeys.get(i);
        if (passkey.credentialId().equals(credentialId) && passkey.userId().equals(userId)) {
          passkeys.set(i, passkey.toBuilder().name(name).build());
          return true;
        }
      }
      return false;
    } finally {
      lock.unlock();
    }
  }

  @Override
  public boolean removePasskey(String userId, String credentialId) {
    lock.lock();
    try {
      return passkeys.removeIf(passkey ->
          passkey.credentialId().equals(credentialId) && passkey.userId().equals(userId));
    } finally {
      lock.unlock();
    }
  }

  private Optional<Passkey> find(String credentialId) {
    return passkeys.stream().filter(p -> p.credentialId().equals(credentialId)).findFirst();
  }
}
