package com.udibo.oauth2.bff;

import java.util.Objects;

/**
 * Where the BFF's routes live. Every path sits under {@code basePath}, so an adapter that mounts
 * the BFF there serves each route at the URL the BFF advertises; an empty {@code basePath} mounts
 * every path verbatim.
 *
 * @param basePath the common prefix; {@code /auth} by default
 * @param login the login route; {@code /auth/login} by default
 * @param callback the redirect URI's path; {@code /auth/callback} by default
 * @param logout the logout route; {@code /auth/logout} by default
 * @param session the session probe; {@code /auth/session} by default
 * @param backchannel the back-channel logout receiver; {@code /auth/backchannel} by default
 */
public record BffPaths(
    String basePath,
    String login,
    String callback,
    String logout,
    String session,
    String backchannel) {
  /** The default paths, under {@code /auth}. */
  public static final BffPaths DEFAULTS =
      new BffPaths(
          "/auth",
          "/auth/login",
          "/auth/callback",
          "/auth/logout",
          "/auth/session",
          "/auth/backchannel");

  /** Checks that no path is null. */
  public BffPaths {
    Objects.requireNonNull(basePath, "basePath");
    Objects.requireNonNull(login, "login");
    Objects.requireNonNull(callback, "callback");
    Objects.requireNonNull(logout, "logout");
    Objects.requireNonNull(session, "session");
    Objects.requireNonNull(backchannel, "backchannel");
  }

  /**
   * These paths with another base path.
   *
   * @param basePath the base path
   * @return the new paths
   */
  public BffPaths withBasePath(String basePath) {
    return new BffPaths(basePath, login, callback, logout, session, backchannel);
  }

  /**
   * These paths with another login path.
   *
   * @param login the login path
   * @return the new paths
   */
  public BffPaths withLogin(String login) {
    return new BffPaths(basePath, login, callback, logout, session, backchannel);
  }

  /**
   * These paths with another callback path.
   *
   * @param callback the callback path
   * @return the new paths
   */
  public BffPaths withCallback(String callback) {
    return new BffPaths(basePath, login, callback, logout, session, backchannel);
  }

  /**
   * These paths with another logout path.
   *
   * @param logout the logout path
   * @return the new paths
   */
  public BffPaths withLogout(String logout) {
    return new BffPaths(basePath, login, callback, logout, session, backchannel);
  }

  /**
   * These paths with another session probe path.
   *
   * @param session the session path
   * @return the new paths
   */
  public BffPaths withSession(String session) {
    return new BffPaths(basePath, login, callback, logout, session, backchannel);
  }

  /**
   * These paths with another back-channel logout path.
   *
   * @param backchannel the back-channel path
   * @return the new paths
   */
  public BffPaths withBackchannel(String backchannel) {
    return new BffPaths(basePath, login, callback, logout, session, backchannel);
  }
}
