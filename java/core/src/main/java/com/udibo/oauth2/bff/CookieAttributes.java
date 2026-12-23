package com.udibo.oauth2.bff;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.jspecify.annotations.Nullable;

/** The attributes a cookie's prefix constrains, with their defaults resolved. */
record CookieAttributes(
    boolean secure, String path, @Nullable String domain, SameSite sameSite, boolean httpOnly) {
  static CookieAttributes resolve(CookieOptions options, SameSite defaultSameSite) {
    String domain = options.domain();
    SameSite sameSite = options.sameSite();
    String path = options.path();
    Boolean secure = options.secure();
    return new CookieAttributes(
        secure == null || secure,
        path == null ? "/" : path,
        domain == null || domain.isEmpty() ? null : domain,
        sameSite == null ? defaultSameSite : sameSite,
        true);
  }

  private boolean hostPrefixOk() {
    return secure && path.equals("/") && domain == null;
  }

  /**
   * Validates {@code options} and answers the cookie's name: the explicit one, or {@code
   * __Host-<base>} when the attributes allow that prefix, else {@code base}.
   *
   * @throws IllegalArgumentException for a configuration no browser would accept
   */
  String resolveName(CookieOptions options, String base, String consequence) {
    if (sameSite == SameSite.NONE && !secure) {
      throw new IllegalArgumentException(
          "cookie sameSite is None, which requires Secure, but cookie secure is false. Every"
              + " browser rejects such a cookie, so "
              + consequence
              + ". Leave cookie secure on, or use Lax for local http development.");
    }
    checkAttribute("path", path);
    checkAttribute("domain", domain);
    String name = options.name();
    if (name == null) {
      return hostPrefixOk() ? "__Host-" + base : base;
    }
    if (name.isEmpty() || !name.chars().allMatch(CookieAttributes::isNameChar)) {
      throw new IllegalArgumentException("cookie name \"" + name + "\" is not a valid token");
    }
    String lower = name.toLowerCase(Locale.ROOT);
    if (lower.startsWith("__host-")) {
      List<String> conflicts = new ArrayList<>();
      if (!secure) {
        conflicts.add("cookie secure is false");
      }
      if (domain != null) {
        conflicts.add("cookie domain is \"" + domain + "\"");
      }
      if (!path.equals("/")) {
        conflicts.add("cookie path is \"" + path + "\"");
      }
      if (!conflicts.isEmpty()) {
        throw new IllegalArgumentException(
            "cookie name \""
                + name
                + "\" uses the \"__Host-\" prefix, which requires Secure, Path=/, and no Domain,"
                + " but "
                + String.join(" and ", conflicts)
                + ". Every browser rejects such a cookie, so "
                + consequence
                + ". Remove the conflicting attribute or drop the prefix from the cookie name.");
      }
    } else if (lower.startsWith("__secure-") && !secure) {
      throw new IllegalArgumentException(
          "cookie name \""
              + name
              + "\" uses the \"__Secure-\" prefix, which requires Secure, but cookie secure is"
              + " false. Every browser rejects such a cookie, so "
              + consequence
              + ". Leave cookie secure on or drop the prefix from the cookie name.");
    }
    return name;
  }

  private static void checkAttribute(String attribute, @Nullable String value) {
    if (value != null
        && (value.indexOf(';') >= 0 || value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0)) {
      throw new IllegalArgumentException(
          "cookie " + attribute + " must not contain \";\", CR or LF");
    }
  }

  static boolean isNameChar(int c) {
    return (c >= 'a' && c <= 'z')
        || (c >= 'A' && c <= 'Z')
        || (c >= '0' && c <= '9')
        || "_!#$%&'*.^`|~+-".indexOf(c) >= 0;
  }
}
