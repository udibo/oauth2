package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import org.jspecify.annotations.Nullable;

/** One rule of a {@link PasswordPolicy}, run after the length checks. */
@FunctionalInterface
public interface PasswordValidator {
  /**
   * Checks a password.
   *
   * @param password the candidate password
   * @return a message for the user when the password breaks the rule, or {@code null}
   * @throws Exception when the check cannot run
   */
  @Nullable String check(Secret password) throws Exception;
}
