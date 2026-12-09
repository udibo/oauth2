package com.udibo.oauth2.bff;

import org.jspecify.annotations.Nullable;

/**
 * Attribute overrides for a cookie the BFF sets. A {@code null} part takes the default.
 *
 * <p>The default name is prefix-aware: it carries {@code __Host-} only when {@code secure} is on,
 * {@code path} is {@code /} and there is no {@code domain}, and is the bare name otherwise. An
 * explicit {@code name} whose {@code __Host-} or {@code __Secure-} prefix the other attributes
 * contradict is refused when the store or BFF is built, instead of emitting a cookie every browser
 * drops.
 *
 * @param name the cookie name, or {@code null} for the prefix-aware default
 * @param path the cookie path, or {@code null} for {@code /}
 * @param secure whether the cookie is {@code Secure}, or {@code null} for on; turn it off only for
 *     local plain-HTTP development
 * @param sameSite the {@code SameSite} policy, or {@code null} for the cookie's own default
 * @param domain the cookie domain, or {@code null} (or empty) for a host-bound cookie
 */
public record CookieOptions(
    @Nullable String name,
    @Nullable String path,
    @Nullable Boolean secure,
    @Nullable SameSite sameSite,
    @Nullable String domain) {
  /** Every attribute at its default. */
  public static final CookieOptions DEFAULTS = new CookieOptions(null, null, null, null, null);

  /**
   * These options with another name.
   *
   * @param name the name, or {@code null} for the default
   * @return the changed copy
   */
  public CookieOptions withName(@Nullable String name) {
    return new CookieOptions(name, path, secure, sameSite, domain);
  }

  /**
   * These options with another path.
   *
   * @param path the path, or {@code null} for {@code /}
   * @return the changed copy
   */
  public CookieOptions withPath(@Nullable String path) {
    return new CookieOptions(name, path, secure, sameSite, domain);
  }

  /**
   * These options with {@code Secure} on or off.
   *
   * @param secure whether the cookie is {@code Secure}, or {@code null} for on
   * @return the changed copy
   */
  public CookieOptions withSecure(@Nullable Boolean secure) {
    return new CookieOptions(name, path, secure, sameSite, domain);
  }

  /**
   * These options with another {@code SameSite} policy.
   *
   * @param sameSite the policy, or {@code null} for the cookie's default
   * @return the changed copy
   */
  public CookieOptions withSameSite(@Nullable SameSite sameSite) {
    return new CookieOptions(name, path, secure, sameSite, domain);
  }

  /**
   * These options with another domain.
   *
   * @param domain the domain, or {@code null} for a host-bound cookie
   * @return the changed copy
   */
  public CookieOptions withDomain(@Nullable String domain) {
    return new CookieOptions(name, path, secure, sameSite, domain);
  }
}
