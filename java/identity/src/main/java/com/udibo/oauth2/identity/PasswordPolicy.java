package com.udibo.oauth2.identity;

import com.udibo.oauth2.Secret;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * A small password policy: a length floor and ceiling (NIST's length over composition rules) plus
 * the application's own validators, such as a breach check. Lengths count UTF-16 code units, as
 * {@link String#length()} and TypeScript do.
 */
public final class PasswordPolicy {
  private static final PasswordPolicy DEFAULT = builder().build();

  private final int minLength;
  private final int maxLength;
  private final List<PasswordValidator> validators;

  private PasswordPolicy(Builder builder) {
    this.minLength = builder.minLength;
    this.maxLength = builder.maxLength;
    this.validators = List.copyOf(builder.validators);
  }

  /**
   * The default policy: 8 to 256 characters, no validators.
   *
   * @return the default policy
   */
  public static PasswordPolicy defaults() {
    return DEFAULT;
  }

  /**
   * Starts a policy at the defaults.
   *
   * @return a builder
   */
  public static Builder builder() {
    return new Builder();
  }

  /**
   * The shortest password allowed.
   *
   * @return the minimum length
   */
  public int minLength() {
    return minLength;
  }

  /**
   * The longest password allowed, a guard on the hash input's size.
   *
   * @return the maximum length
   */
  public int maxLength() {
    return maxLength;
  }

  /**
   * Checks a password against every rule and collects each problem.
   *
   * @param password the candidate password
   * @return the result
   * @throws Exception when a validator fails
   */
  public Result check(Secret password) throws Exception {
    List<String> issues = new ArrayList<>();
    int length = password.expose().length();
    if (length < minLength) {
      issues.add("Password must be at least " + minLength + " characters.");
    }
    if (length > maxLength) {
      issues.add("Password must be at most " + maxLength + " characters.");
    }
    for (PasswordValidator validator : validators) {
      String issue = validator.check(password);
      if (issue != null && !issue.isEmpty()) {
        issues.add(issue);
      }
    }
    return new Result(issues);
  }

  /**
   * Checks a password and refuses it with {@link IdentityErrorCode#WEAK_PASSWORD}: the issues
   * joined by spaces, or "Password could not be validated." when a validator fails with anything
   * but an {@link IdentityException}, which passes through.
   *
   * @param password the candidate password
   * @throws IdentityException when the password breaks a rule or cannot be validated
   * @throws InterruptedException when a validator is interrupted
   */
  public void enforce(Secret password) throws IdentityException, InterruptedException {
    Result result;
    try {
      result = check(password);
    } catch (IdentityException | InterruptedException e) {
      throw e;
    } catch (Exception e) {
      throw new IdentityException(
          IdentityErrorCode.WEAK_PASSWORD, "Password could not be validated.", e);
    }
    if (!result.ok()) {
      throw new IdentityException(
          IdentityErrorCode.WEAK_PASSWORD, String.join(" ", result.issues()));
    }
  }

  /**
   * The outcome of {@link PasswordPolicy#check}.
   *
   * @param issues each rule the password breaks, in order; empty when it passes
   */
  public record Result(List<String> issues) {
    /**
     * Copies the issues.
     *
     * @param issues each problem
     */
    public Result {
      issues = List.copyOf(issues);
    }

    /**
     * Whether the password passes every rule.
     *
     * @return whether there are no issues
     */
    public boolean ok() {
      return issues.isEmpty();
    }
  }

  /** Configures a {@link PasswordPolicy}. */
  public static final class Builder {
    private int minLength = 8;
    private int maxLength = 256;
    private final List<PasswordValidator> validators = new ArrayList<>();

    private Builder() {}

    /**
     * Sets the shortest password allowed (default 8).
     *
     * @param minLength the minimum length
     * @return this builder
     */
    public Builder minLength(int minLength) {
      this.minLength = minLength;
      return this;
    }

    /**
     * Sets the longest password allowed (default 256).
     *
     * @param maxLength the maximum length
     * @return this builder
     */
    public Builder maxLength(int maxLength) {
      this.maxLength = maxLength;
      return this;
    }

    /**
     * Adds a validator, run in order after the length checks.
     *
     * @param validator the rule
     * @return this builder
     */
    public Builder validator(PasswordValidator validator) {
      validators.add(Objects.requireNonNull(validator, "validator"));
      return this;
    }

    /**
     * Builds the policy.
     *
     * @return the policy
     */
    public PasswordPolicy build() {
      return new PasswordPolicy(this);
    }
  }
}
