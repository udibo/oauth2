package com.udibo.oauth2.bff;

import com.udibo.oauth2.AuthRequestStorage;
import com.udibo.oauth2.MemoryAuthRequestStorage;

/**
 * Resolves the {@link AuthRequestStorage} for one request.
 *
 * <p>The BFF takes one of these rather than a storage because a cookie-backed storage reads and
 * writes through the request's {@link CookieJar}. Use {@link EncryptedCookieAuthRequestStorage}
 * when requests can reach more than one instance, {@link #memory()} for one process, or implement
 * it over storage every instance shares ({@link #of(AuthRequestStorage)} for a storage that needs
 * no request). Which one you pick is a reliability decision, not a security one: the BFF also binds
 * each {@code state} to the browser that started the sign-in, in a cookie of its own.
 */
@FunctionalInterface
public interface AuthRequestStorageFactory {
  /**
   * The storage bound to the request whose cookies are {@code cookies}.
   *
   * @param cookies the request's cookie jar
   * @return the storage
   */
  AuthRequestStorage forRequest(CookieJar cookies);

  /**
   * A factory that hands every request the same storage.
   *
   * @param storage the shared storage
   * @return the factory
   */
  static AuthRequestStorageFactory of(AuthRequestStorage storage) {
    return cookies -> storage;
  }

  /**
   * An in-process factory: every request shares one {@link MemoryAuthRequestStorage}, so a sign-in
   * completes only on the process that started it. TypeScript's {@code
   * MemoryAuthRequestStorageFactory}.
   *
   * @return the factory
   */
  static AuthRequestStorageFactory memory() {
    return of(MemoryAuthRequestStorage.create());
  }
}
