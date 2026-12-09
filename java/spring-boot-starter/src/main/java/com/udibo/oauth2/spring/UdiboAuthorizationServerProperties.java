package com.udibo.oauth2.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

/** Settings under {@code udibo.oauth2.authorization-server}. */
@ConfigurationProperties(prefix = "udibo.oauth2.authorization-server")
public class UdiboAuthorizationServerProperties {
  private String path = "";

  /** Creates the defaults. */
  public UdiboAuthorizationServerProperties() {}

  /**
   * The path the endpoints are served below, such as {@code /oauth2}; empty (the default) serves
   * them at the root, where an issuer that is the application's origin advertises them.
   *
   * @return the path, without a trailing slash
   */
  public String getPath() {
    return path;
  }

  /**
   * Sets the path the endpoints are served below.
   *
   * @param path the path, such as {@code /oauth2}, or empty for the root
   * @throws IllegalArgumentException when a non-empty path does not start with {@code /} or ends
   *     with one
   */
  public void setPath(String path) {
    if (!path.isEmpty() && (!path.startsWith("/") || path.endsWith("/"))) {
      throw new IllegalArgumentException(
          "udibo.oauth2.authorization-server.path must start with / and not end with one");
    }
    this.path = path;
  }

  /**
   * The servlet mappings for the endpoints: each default path at the root, or {@code <path>/*}
   * below a path.
   *
   * @return the URL patterns
   */
  public java.util.List<String> urlPatterns() {
    return path.isEmpty()
        ? com.udibo.oauth2.servlet.AuthorizationServerServlet.urlPatterns()
        : java.util.List.of(path + "/*");
  }
}
