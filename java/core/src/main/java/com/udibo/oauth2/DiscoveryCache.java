package com.udibo.oauth2;

/**
 * A cache of authorization-server metadata keyed by issuer, shared by any number of clients.
 *
 * <p>Implement it to back discovery with something other than process memory (Redis, a file, a CDN
 * edge cache). The single {@link #resolve} method is get-or-load rather than get and set, so an
 * implementation can also collapse concurrent misses into one load.
 *
 * <p>Metadata is issuer-scoped and public: it carries no client id, secret or user data, so one
 * cache may serve many clients pointed at the same issuer. Do not share one cache between a stubbed
 * transport and live traffic.
 *
 * <p>The contract ({@code conformance/contracts/discovery-cache.yaml}): {@code load} is not called
 * while a fresh entry exists; a failed load is not kept, so the next call loads again; and when
 * loads are coalesced, a caller that overlaps a load gets that load's result, and a caller that
 * stops waiting (is interrupted) does not cancel the load for the others.
 */
@FunctionalInterface
public interface DiscoveryCache {
  /** Fetches an issuer's metadata document. */
  @FunctionalInterface
  interface Loader {
    /**
     * Fetches and validates the metadata document.
     *
     * @return the document as JSON text
     * @throws Exception when it cannot be fetched or is not valid
     */
    String load() throws Exception;
  }

  /**
   * The cached entry for an issuer, or the result of {@code load}, cached.
   *
   * @param issuer the issuer identifier
   * @param load fetches the document; called on the caller's thread
   * @return the entry
   * @throws InterruptedException when the calling thread is interrupted while it waits
   * @throws Exception what {@code load} threw; it is not cached
   */
  DiscoveryEntry resolve(String issuer, Loader load) throws Exception;
}
