package com.udibo.oauth2.cli;

/** Why a command failed, printed as {@code error: <message>} on stderr. */
final class CommandException extends Exception {
  private static final long serialVersionUID = 1L;

  CommandException(String message) {
    super(message);
  }
}
