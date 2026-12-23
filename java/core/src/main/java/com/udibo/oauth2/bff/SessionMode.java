package com.udibo.oauth2.bff;

/** Who owns the session cookie's lifetime. */
public enum SessionMode {
  /**
   * The BFF owns the session: every sign-in starts a new session, replacing any earlier one, and
   * the cookie lasts as long as the session.
   */
  OWN,
  /**
   * The application shares the session with the BFF: a sign-in updates the session the browser
   * already holds, and the cookie is a browser-session cookie unless configured.
   */
  SHARED
}
