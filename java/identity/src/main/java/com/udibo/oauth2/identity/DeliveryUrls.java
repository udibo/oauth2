package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.net.URI;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * Builds absolute action links that carry a token as a query parameter, so apps stop assembling
 * {@code https://host/verify-email?token=...} by hand.
 */
public final class DeliveryUrls {
  /** The query parameter a token goes in unless another is named. */
  public static final String DEFAULT_PARAM = "token";

  private DeliveryUrls() {}

  /**
   * Resolves {@code path} against {@code base} and sets the token as the {@code token} query
   * parameter.
   *
   * @param base an origin such as {@code https://app.example}, or an origin and path prefix
   * @param path the route the token is consumed at, such as {@code /reset-password}
   * @param token the raw token
   * @return the link
   * @throws IllegalArgumentException when {@code base} is not an absolute URL
   */
  public static String buildTokenUrl(String base, String path, Secret token) {
    return buildTokenUrl(base, path, token, DEFAULT_PARAM);
  }

  /**
   * Resolves {@code path} against {@code base} and sets the token as the {@code param} query
   * parameter, replacing any value it had; other parameters keep their order.
   *
   * @param base an origin such as {@code https://app.example}, or an origin and path prefix
   * @param path the route the token is consumed at, such as {@code /reset-password}
   * @param token the raw token
   * @param param the query parameter name
   * @return the link
   * @throws IllegalArgumentException when {@code base} is not an absolute URL
   */
  public static String buildTokenUrl(String base, String path, Secret token, String param) {
    Objects.requireNonNull(token, "token");
    Objects.requireNonNull(param, "param");
    URI baseUri = URI.create(base);
    if (!baseUri.isAbsolute() || baseUri.getRawAuthority() == null) {
      throw new IllegalArgumentException("base must be an absolute URL");
    }
    if (baseUri.getRawPath() == null || baseUri.getRawPath().isEmpty()) {
      baseUri = baseUri.resolve("/");
    }
    return withParam(baseUri.resolve(URI.create(path)), param, token.expose());
  }

  /**
   * Sets one query parameter on an absolute URL, replacing any value it had.
   *
   * @param url the URL
   * @param param the parameter name
   * @param value the value
   * @return the URL with the parameter set
   */
  static String withParam(String url, String param, String value) {
    return withParam(URI.create(url), param, value);
  }

  private static String withParam(URI resolved, String param, String value) {
    List<String[]> pairs = new ArrayList<>();
    String query = resolved.getRawQuery();
    if (query != null && !query.isEmpty()) {
      for (String part : query.split("&", -1)) {
        if (part.isEmpty()) {
          continue;
        }
        int eq = part.indexOf('=');
        String name = decode(eq < 0 ? part : part.substring(0, eq));
        String current = eq < 0 ? "" : decode(part.substring(eq + 1));
        if (!name.equals(param)) {
          pairs.add(new String[] {name, current});
        }
      }
    }
    pairs.add(new String[] {param, value});
    StringBuilder out = new StringBuilder();
    out.append(resolved.getScheme()).append("://").append(resolved.getRawAuthority());
    String rawPath = resolved.getRawPath();
    out.append(rawPath == null || rawPath.isEmpty() ? "/" : rawPath).append('?');
    for (int i = 0; i < pairs.size(); i++) {
      if (i > 0) {
        out.append('&');
      }
      out.append(encode(pairs.get(i)[0])).append('=').append(encode(pairs.get(i)[1]));
    }
    String fragment = resolved.getRawFragment();
    if (fragment != null) {
      out.append('#').append(fragment);
    }
    return out.toString();
  }

  /**
   * Builds an email-verification link at {@code /verify-email}.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @return the link
   */
  public static String buildVerificationUrl(String base, Secret token) {
    return buildVerificationUrl(base, token, "/verify-email");
  }

  /**
   * Builds an email-verification link.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @param path the route
   * @return the link
   */
  public static String buildVerificationUrl(String base, Secret token, String path) {
    return buildTokenUrl(base, path, token);
  }

  /**
   * Builds a password-reset link at {@code /reset-password}.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @return the link
   */
  public static String buildResetUrl(String base, Secret token) {
    return buildResetUrl(base, token, "/reset-password");
  }

  /**
   * Builds a password-reset link.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @param path the route
   * @return the link
   */
  public static String buildResetUrl(String base, Secret token, String path) {
    return buildTokenUrl(base, path, token);
  }

  /**
   * Builds a passwordless sign-in link at {@code /signin-link}.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @return the link
   */
  public static String buildSignInUrl(String base, Secret token) {
    return buildSignInUrl(base, token, "/signin-link");
  }

  /**
   * Builds a passwordless sign-in link.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @param path the route
   * @return the link
   */
  public static String buildSignInUrl(String base, Secret token, String path) {
    return buildTokenUrl(base, path, token);
  }

  /**
   * Builds an account-unlock link at {@code /unlock-account}.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @return the link
   */
  public static String buildUnlockUrl(String base, Secret token) {
    return buildUnlockUrl(base, token, "/unlock-account");
  }

  /**
   * Builds an account-unlock link.
   *
   * @param base the origin or origin and path prefix
   * @param token the raw token
   * @param path the route
   * @return the link
   */
  public static String buildUnlockUrl(String base, Secret token, String path) {
    return buildTokenUrl(base, path, token);
  }

  private static String decode(String text) {
    return URLDecoder.decode(text, StandardCharsets.UTF_8);
  }

  // application/x-www-form-urlencoded, as URLSearchParams writes it.
  private static String encode(String text) {
    return URLEncoder.encode(text, StandardCharsets.UTF_8);
  }
}
