package com.udibo.oauth2.conformance;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.conformance.IdentityHarness.BadArgs;
import com.udibo.oauth2.conformance.IdentityHarness.Op;
import com.udibo.oauth2.identity.ConsumeSignInLinkOptions;
import com.udibo.oauth2.identity.ConsumeSignInLinkResult;
import com.udibo.oauth2.identity.LockoutAttempt;
import com.udibo.oauth2.identity.LockoutRecord;
import com.udibo.oauth2.identity.LockoutStatus;
import com.udibo.oauth2.identity.MfaEnrollmentConfirmation;
import com.udibo.oauth2.identity.MfaEnrollmentStart;
import com.udibo.oauth2.identity.MfaMethod;
import com.udibo.oauth2.identity.MfaVerification;
import com.udibo.oauth2.identity.PasswordCredential;
import com.udibo.oauth2.identity.RateLimitResult;
import com.udibo.oauth2.identity.RateLimitWindow;
import com.udibo.oauth2.identity.UnlockAccountResult;
import com.udibo.oauth2.identity.VerifyEmailResult;
import com.udibo.oauth2.identity.VerifySignInCodeResult;
import java.time.Duration;
import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * The identity harness's ops ({@code conformance/identity-ops.yaml}): each renames its arguments,
 * calls the export the ops file names and serialises the result.
 */
final class IdentityHarnessOps {
  private IdentityHarnessOps() {}

  /** Each op's arguments ({@code identity-ops.yaml}, {@code args}); {@code info} lists them. */
  static final Map<String, List<String>> OP_ARGS;

  static {
    Map<String, List<String>> args = new LinkedHashMap<>();
    args.put("users.get", List.of("id"));
    args.put("users.seed", List.of("login", "email"));
    args.put("users.import", List.of("login", "email", "legacy"));
    args.put("sign_up", List.of("login", "email", "password"));
    args.put("sign_in", List.of("identifier", "password"));
    args.put("reset_sign_in_throttle", List.of("identifier"));
    args.put("lockout.reserve", List.of("user"));
    args.put("lockout.release", List.of("user"));
    args.put("lockout.reset", List.of("user"));
    args.put("lockout.status", List.of("user"));
    args.put("lockout_store.increment", List.of("user", "at_ms"));
    args.put("lockout_store.get", List.of("user", "at_ms"));
    args.put("lockout_store.size", List.of());
    args.put("rate.check", List.of("key"));
    args.put("rate.reset", List.of("key"));
    args.put("rate_store.increment", List.of("key", "window_ms", "at_ms"));
    args.put("rate_store.size", List.of());
    args.put("mfa_store.activate", List.of("user", "secret", "step"));
    args.put("mfa.start_enrollment", List.of("user", "issuer", "account_name"));
    args.put("mfa.confirm_enrollment", List.of("user", "code"));
    args.put("mfa.verify", List.of("user", "code", "method"));
    args.put("mfa.regenerate_recovery_codes", List.of("user"));
    args.put("mfa.disable", List.of("user"));
    args.put("mfa.status", List.of("user"));
    args.put("request_password_reset", List.of("email"));
    args.put("reset_password", List.of("token", "password"));
    args.put("request_email_verification", List.of("user", "email"));
    args.put("verify_email", List.of("token", "session_user"));
    args.put("request_account_unlock", List.of("user", "email"));
    args.put("unlock_account", List.of("token"));
    args.put("request_sign_in_link", List.of("email", "binding"));
    args.put("consume_sign_in_link", List.of("token", "nonce", "require_binding"));
    args.put("request_sign_in_code", List.of("email"));
    args.put("verify_sign_in_code", List.of("email", "code"));
    args.put("external.start", List.of("redirect_uri", "scopes", "prompt"));
    args.put("external.finish", List.of("params", "transient"));
    args.put("external.alter_transient", List.of("transient", "set"));
    args.put("passkeys.start_registration", List.of("user_id", "name", "display_name"));
    args.put("passkeys.finish_registration", List.of("ceremony_id", "user_id", "response", "name"));
    args.put("passkeys.start_authentication", List.of("user_id"));
    args.put("passkeys.finish_authentication", List.of("ceremony_id", "response", "user_id"));
    args.put("passkeys.list", List.of("user_id"));
    args.put("passkeys.rename", List.of("user_id", "credential_id", "name"));
    args.put("passkeys.remove", List.of("user_id", "credential_id"));
    OP_ARGS = Collections.unmodifiableMap(args);
  }

  /**
   * Names a missing or extra argument, so a scenario mistake is a 400, never an answer.
   *
   * @param op the op
   * @param args its arguments
   * @return the problem, or {@code null}
   */
  static @Nullable String argProblem(String op, @Nullable Object args) {
    Map<?, ?> given;
    if (args == null) {
      given = Map.of();
    } else if (args instanceof Map<?, ?> map) {
      given = map;
    } else {
      return op + ": args must be an object";
    }
    List<String> wanted = OP_ARGS.getOrDefault(op, List.of());
    for (Object key : given.keySet()) {
      if (!wanted.contains(key)) {
        return op + " takes no argument " + key;
      }
    }
    for (String key : wanted) {
      if (!given.containsKey(key)) {
        return op + " needs argument " + key;
      }
    }
    return null;
  }

  private static String s(Map<String, @Nullable Object> args, String key) {
    if (args.get(key) instanceof String value) {
      return value;
    }
    throw new BadArgs(key + ": expected a string, got " + args.get(key));
  }

  private static @Nullable String nullableString(Map<String, @Nullable Object> args, String key) {
    return args.get(key) == null ? null : s(args, key);
  }

  private static long n(Map<String, @Nullable Object> args, String key) {
    if (args.get(key) instanceof Long value) {
      return value;
    }
    throw new BadArgs(key + ": expected an integer, got " + args.get(key));
  }

  private static Instant at(Map<String, @Nullable Object> args, String key) {
    return Instant.ofEpochMilli(n(args, key));
  }

  private static @Nullable Object ms(@Nullable Instant instant) {
    return instant == null ? null : IdentityHarness.ms(instant);
  }

  private static Map<String, @Nullable Object> map(@Nullable Object... pairs) {
    Map<String, @Nullable Object> out = new LinkedHashMap<>();
    for (int i = 0; i < pairs.length; i += 2) {
      out.put(String.valueOf(pairs[i]), pairs[i + 1]);
    }
    return out;
  }

  private static Map<String, @Nullable Object> lockout(LockoutStatus status) {
    return map(
        "failures", status.failures(),
        "locked", status.locked(),
        "locked_until_ms", ms(status.lockedUntil()));
  }

  private static Map<String, @Nullable Object> record(LockoutRecord record) {
    return map("failures", record.failures(), "locked_until_ms", ms(record.lockedUntil()));
  }

  private static List<String> exposed(List<Secret> secrets) {
    return secrets.stream().map(Secret::expose).toList();
  }

  /** The ops, by name. */
  static final Map<String, Op> OPS;

  static {
    Map<String, Op> ops = new LinkedHashMap<>();
    ops.put(
        "users.get",
        (st, a) -> {
          IdentityHarnessUsers.Peek peek = st.users.peek(s(a, "id"));
          PasswordCredential credential = peek.credential();
          Map<String, @Nullable Object> params = null;
          if (credential != null && credential.params() != null) {
            params =
                map(
                    "algorithm", credential.params().algorithm(),
                    "iterations", credential.params().iterations());
            if (credential.params().settings() != null) {
              params.put("settings", credential.params().settings());
            }
          }
          return map(
              "has_credential",
              credential != null,
              "credential_params",
              params,
              "legacy",
              peek.legacy(),
              "verified",
              peek.verified());
        });
    ops.put(
        "users.seed",
        (st, a) ->
            map(
                "user_id",
                st.users
                    .seed(s(a, "login"), s(a, "email"), null)
                    .orElseThrow(() -> new BadArgs("users.seed: the login or email is taken"))));
    ops.put(
        "users.import",
        (st, a) ->
            map(
                "user_id",
                st.users
                    .seed(s(a, "login"), s(a, "email"), s(a, "legacy"))
                    .orElseThrow(() -> new BadArgs("users.import: the login or email is taken"))));
    ops.put(
        "sign_up",
        (st, a) ->
            map(
                "user_id",
                st.service
                    .signUp(
                        Secret.of(s(a, "password")),
                        Map.of("login", s(a, "login"), "email", s(a, "email")))
                    .id()));
    ops.put(
        "sign_in",
        (st, a) ->
            map(
                "user_id",
                st.service
                    .signIn(s(a, "identifier"), Secret.of(s(a, "password")))
                    .map(IdentityHarnessUsers.User::id)
                    .orElse(null)));
    ops.put(
        "reset_sign_in_throttle",
        (st, a) -> {
          st.service.resetSignInThrottle(s(a, "identifier"));
          return map();
        });
    ops.put(
        "lockout.reserve",
        (st, a) -> {
          LockoutAttempt attempt = st.lockout.reserveAttempt(s(a, "user"));
          return map(
              "failures", attempt.failures(),
              "locked", attempt.locked(),
              "just_locked", attempt.justLocked(),
              "locked_until_ms", ms(attempt.lockedUntil()));
        });
    ops.put(
        "lockout.release",
        (st, a) -> {
          st.lockout.releaseAttempt(s(a, "user"));
          return map();
        });
    ops.put(
        "lockout.reset",
        (st, a) -> {
          st.lockout.reset(s(a, "user"));
          return map();
        });
    ops.put("lockout.status", (st, a) -> lockout(st.lockout.status(s(a, "user"))));
    ops.put(
        "lockout_store.increment",
        (st, a) -> record(st.locks.increment(s(a, "user"), at(a, "at_ms"))));
    ops.put(
        "lockout_store.get",
        (st, a) -> {
          LockoutRecord found = st.locks.get(s(a, "user"), at(a, "at_ms"));
          return found == null ? null : record(found);
        });
    ops.put("lockout_store.size", (st, a) -> map("size", st.locks.size()));
    ops.put(
        "rate.check",
        (st, a) -> {
          RateLimitResult result = st.limiter.check(s(a, "key"));
          return map(
              "allowed", result.allowed(),
              "remaining", result.remaining(),
              "reset_at_ms", IdentityHarness.ms(result.resetAt()),
              "retry_after_ms", IdentityHarness.ms(result.retryAfter()));
        });
    ops.put(
        "rate.reset",
        (st, a) -> {
          st.limiter.reset(s(a, "key"));
          return map();
        });
    ops.put(
        "rate_store.increment",
        (st, a) -> {
          RateLimitWindow window =
              st.rates.increment(s(a, "key"), Duration.ofMillis(n(a, "window_ms")), at(a, "at_ms"));
          return map("count", window.count(), "reset_at_ms", IdentityHarness.ms(window.resetAt()));
        });
    ops.put("rate_store.size", (st, a) -> map("size", st.rates.size()));
    ops.put(
        "mfa_store.activate",
        (st, a) -> {
          String user = s(a, "user");
          st.mfaStore.setPendingTotp(user, Secret.of(s(a, "secret")));
          return map(
              "activated", st.mfaStore.activateTotp(user, Secret.of(s(a, "secret")), n(a, "step")));
        });
    ops.put(
        "mfa.start_enrollment",
        (st, a) -> {
          MfaEnrollmentStart start =
              st.mfa.startEnrollment(s(a, "user"), s(a, "issuer"), s(a, "account_name"));
          return map(
              "secret", start.base32().expose(),
              "provisioning_uri", start.otpauthUri().expose());
        });
    ops.put(
        "mfa.confirm_enrollment",
        (st, a) -> {
          MfaEnrollmentConfirmation result =
              st.mfa.confirmEnrollment(s(a, "user"), Secret.of(s(a, "code")));
          return map(
              "confirmed",
              result.confirmed(),
              "recovery_codes",
              result.confirmed() ? exposed(result.recoveryCodes()) : List.of());
        });
    ops.put(
        "mfa.verify",
        (st, a) -> {
          @Nullable Object kind = a.get("method");
          MfaMethod method;
          if (kind == null) {
            method = null;
          } else if ("totp".equals(kind)) {
            method = MfaMethod.TOTP;
          } else if ("recovery".equals(kind)) {
            method = MfaMethod.RECOVERY;
          } else {
            throw new BadArgs("expected null, \"totp\" or \"recovery\", got " + kind);
          }
          MfaVerification result = st.mfa.verify(s(a, "user"), Secret.of(s(a, "code")), method);
          return switch (result) {
            case MfaVerification.Refused refused ->
                map(
                    "valid",
                    false,
                    "reason",
                    refused.reason().value(),
                    "method",
                    null,
                    "remaining_recovery_codes",
                    null);
            case MfaVerification.TotpAccepted totp ->
                map(
                    "valid",
                    true,
                    "reason",
                    null,
                    "method",
                    MfaMethod.TOTP.value(),
                    "remaining_recovery_codes",
                    null);
            case MfaVerification.RecoveryAccepted recovery ->
                map(
                    "valid",
                    true,
                    "reason",
                    null,
                    "method",
                    MfaMethod.RECOVERY.value(),
                    "remaining_recovery_codes",
                    recovery.remainingRecoveryCodes());
          };
        });
    ops.put(
        "mfa.regenerate_recovery_codes",
        (st, a) -> map("recovery_codes", exposed(st.mfa.regenerateRecoveryCodes(s(a, "user")))));
    ops.put(
        "mfa.disable",
        (st, a) -> {
          st.mfa.disable(s(a, "user"));
          return map();
        });
    ops.put(
        "mfa.status",
        (st, a) ->
            map("status", st.mfa.enrollmentStatus(s(a, "user")).name().toLowerCase(Locale.ROOT)));
    ops.put(
        "request_password_reset",
        (st, a) -> {
          st.service.requestPasswordReset(s(a, "email"));
          return map();
        });
    ops.put(
        "reset_password",
        (st, a) ->
            map(
                "user_id",
                st.service.resetPassword(s(a, "token"), Secret.of(s(a, "password"))).orElse(null)));
    ops.put(
        "request_email_verification",
        (st, a) -> {
          st.service.requestEmailVerification(s(a, "user"), s(a, "email"));
          return map();
        });
    ops.put(
        "verify_email",
        (st, a) -> {
          VerifyEmailResult result =
              st.service.verifyEmail(s(a, "token"), nullableString(a, "session_user"));
          return result instanceof VerifyEmailResult.Success success
              ? map(
                  "status", result.status(),
                  "user_id", success.userId(),
                  "email", success.email())
              : map("status", result.status());
        });
    ops.put(
        "request_account_unlock",
        (st, a) -> {
          st.service.requestAccountUnlock(s(a, "user"), s(a, "email"));
          return map();
        });
    ops.put(
        "unlock_account",
        (st, a) -> {
          UnlockAccountResult result = st.service.unlockAccount(s(a, "token"));
          return result instanceof UnlockAccountResult.Success success
              ? map("status", result.status(), "user_id", success.userId())
              : map("status", result.status());
        });
    ops.put(
        "request_sign_in_link",
        (st, a) -> {
          st.service.requestSignInLink(s(a, "email"), null, nullableString(a, "binding"));
          return map();
        });
    ops.put(
        "consume_sign_in_link",
        (st, a) -> {
          if (!(a.get("require_binding") instanceof Boolean requireBinding)) {
            throw new BadArgs("require_binding must be a boolean");
          }
          ConsumeSignInLinkResult result =
              st.service.consumeSignInLink(
                  s(a, "token"),
                  new ConsumeSignInLinkOptions(
                      Secret.ofNullable(nullableString(a, "nonce")), requireBinding));
          return result instanceof ConsumeSignInLinkResult.Success success
              ? map(
                  "status", result.status(),
                  "user_id", success.userId(),
                  "email", success.email())
              : map("status", result.status());
        });
    ops.put(
        "request_sign_in_code",
        (st, a) -> {
          st.service.requestSignInCode(s(a, "email"));
          return map();
        });
    ops.put(
        "verify_sign_in_code",
        (st, a) -> {
          VerifySignInCodeResult result =
              st.service.verifySignInCode(s(a, "email"), Secret.of(s(a, "code")));
          return result instanceof VerifySignInCodeResult.Success success
              ? map("status", result.status(), "user_id", success.userId())
              : map("status", result.status());
        });
    ops.put("external.start", IdentityHarnessExternal::start);
    ops.put("external.finish", IdentityHarnessExternal::finish);
    ops.put("external.alter_transient", IdentityHarnessExternal::alterTransient);
    ops.put("passkeys.start_registration", IdentityHarnessPasskeys::startRegistration);
    ops.put("passkeys.finish_registration", IdentityHarnessPasskeys::finishRegistration);
    ops.put("passkeys.start_authentication", IdentityHarnessPasskeys::startAuthentication);
    ops.put("passkeys.finish_authentication", IdentityHarnessPasskeys::finishAuthentication);
    ops.put("passkeys.list", IdentityHarnessPasskeys::listPasskeys);
    ops.put("passkeys.rename", IdentityHarnessPasskeys::renamePasskey);
    ops.put("passkeys.remove", IdentityHarnessPasskeys::removePasskey);
    OPS = Collections.unmodifiableMap(ops);
  }
}
