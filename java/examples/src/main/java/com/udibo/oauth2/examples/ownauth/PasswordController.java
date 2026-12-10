package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.Secret;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.TokenFlowService;
import com.udibo.oauth2.identity.TokenPurpose;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Password reset: {@code /forgot-password} mails a single-use, expiring link (answering the same
 * whether or not the address has an account), and {@code /reset-password} checks the link without
 * spending it, then sets the new password and signs the user out everywhere through {@link
 * AppSessions}.
 */
@RestController
class PasswordController {
  private static final String SUCCESS_MESSAGE =
      "If an account exists for that address, a password reset link has been sent.";

  private final IdentityService<DemoUser> identity;
  private final TokenFlowService flowTokens;

  PasswordController(IdentityService<DemoUser> identity, TokenFlowService flowTokens) {
    this.identity = identity;
    this.flowTokens = flowTokens;
  }

  @GetMapping("/forgot-password")
  ResponseEntity<String> forgotPasswordForm() {
    return Web.page(HttpStatus.OK, forgotPasswordPage(null));
  }

  @PostMapping("/forgot-password")
  ResponseEntity<String> requestReset(@RequestParam(defaultValue = "") String email) {
    String trimmed = email.trim();
    if (!trimmed.isEmpty()) {
      try {
        identity.requestPasswordReset(trimmed);
      } catch (Exception e) {
        // The answer is the same either way, so a failure tells an attacker nothing.
      }
    }
    return Web.page(HttpStatus.OK, forgotPasswordPage(SUCCESS_MESSAGE));
  }

  @GetMapping("/reset-password")
  ResponseEntity<String> resetForm(@RequestParam(defaultValue = "") String token) {
    boolean valid;
    try {
      valid =
          !token.isEmpty() && flowTokens.validate(TokenPurpose.PASSWORD_RESET, token).isPresent();
    } catch (Exception e) {
      valid = false;
    }
    return valid
        ? Web.page(HttpStatus.OK, resetPage(token, null))
        : Web.page(HttpStatus.BAD_REQUEST, INVALID_PAGE);
  }

  @PostMapping("/reset-password")
  ResponseEntity<String> reset(
      @RequestParam(defaultValue = "") String token,
      @RequestParam(defaultValue = "") String password) {
    if (Secret.isPlaceholder(password)) {
      return Web.page(
          HttpStatus.UNPROCESSABLE_CONTENT, resetPage(token, "Choose another password."));
    }
    Optional<String> reset;
    try {
      reset = identity.resetPassword(token, Secret.of(password));
    } catch (IdentityException e) {
      if (e.code() == IdentityErrorCode.WEAK_PASSWORD) {
        return Web.page(
            HttpStatus.UNPROCESSABLE_CONTENT,
            resetPage(token, "Password must be at least 8 characters."));
      }
      return unavailable();
    } catch (Exception e) {
      return unavailable();
    }
    return reset.isPresent()
        ? Web.page(HttpStatus.OK, SUCCESS_PAGE)
        : Web.page(HttpStatus.BAD_REQUEST, INVALID_PAGE);
  }

  private static ResponseEntity<String> unavailable() {
    return Web.page(
        HttpStatus.INTERNAL_SERVER_ERROR,
        "<!doctype html>\n<title>Error</title>\n<h1>Password reset is unavailable</h1>");
  }

  private static String forgotPasswordPage(@Nullable String message) {
    String body =
        message != null
            ? "<p style=\"color:green\">" + Web.escape(message) + "</p>"
            : """
            <form method="post" action="/forgot-password">
              <p>
                <label>Email <input name="email" type="email" autocomplete="email" required></label>
              </p>
              <button type="submit">Send reset link</button>
            </form>\
            """;
    return """
    <!doctype html>
    <title>Reset your password</title>
    <h1>Reset your password</h1>
    <p>Enter your email and we'll send a link to reset your password.</p>
    %s
    <p style="font-size:smaller;color:#666">
      <a href="/auth/login">Back to sign in</a>
    </p>\
    """
        .formatted(body);
  }

  private static String resetPage(String token, @Nullable String error) {
    return """
    <!doctype html>
    <title>Choose a new password</title>
    <h1>Choose a new password</h1>
    %s
    <form method="post" action="/reset-password">
      <input type="hidden" name="token" value="%s">
      <p>
        <label>New password <input name="password" type="password" \
    autocomplete="new-password" required></label>
      </p>
      <button type="submit">Reset password</button>
    </form>\
    """
        .formatted(Web.errorLine(error), Web.escape(token));
  }

  private static final String INVALID_PAGE =
      """
      <!doctype html>
      <title>Link invalid</title>
      <h1>This reset link is invalid or has expired</h1>
      <p>Reset links are single-use and expire after an hour.</p>
      <p><a href="/forgot-password">Request a new one</a></p>\
      """;

  private static final String SUCCESS_PAGE =
      """
      <!doctype html>
      <title>Password reset</title>
      <h1>Password reset</h1>
      <p>Your password has been changed and any other sessions were signed out.</p>
      <p><a href="/auth/login">Sign in</a></p>\
      """;
}
