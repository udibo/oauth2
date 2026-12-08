package com.udibo.oauth2;

import java.io.Serial;

/**
 * Thrown when a scope string or token is not valid RFC 6749 scope syntax. It is a plain error, not
 * an OAuth error: a request parameter that fails is answered {@code invalid_scope}, and a stored
 * scope that fails is corrupt data, answered {@code server_error}.
 */
public final class ScopeSyntaxException extends IllegalArgumentException {
  @Serial private static final long serialVersionUID = 1L;

  /** Creates the exception. The message never repeats the input. */
  public ScopeSyntaxException() {
    super("invalid scope");
  }
}
