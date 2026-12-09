package com.udibo.oauth2.identity;

/** The least the identity flows need of an application's user record. */
public interface IdentityUser {
  /**
   * The opaque user id the flows address users by; never interpreted by the library.
   *
   * @return the id
   */
  String id();
}
