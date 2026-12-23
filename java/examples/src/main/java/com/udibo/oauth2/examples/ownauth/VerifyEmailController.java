package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.identity.IdentityService;
import com.udibo.oauth2.identity.VerifyEmailResult;
import jakarta.servlet.http.HttpServletRequest;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Email verification: the link from sign-up verifies the address only from a session for the
 * account it was sent for. Anyone else is asked to sign in, and the link stays usable.
 */
@RestController
class VerifyEmailController {
  private final IdentityService<DemoUser> identity;
  private final IdpSessions sessions;

  VerifyEmailController(IdentityService<DemoUser> identity, IdpSessions sessions) {
    this.identity = identity;
    this.sessions = sessions;
  }

  @GetMapping("/verify-email")
  ResponseEntity<String> verify(
      HttpServletRequest request,
      @RequestParam(defaultValue = "") String token,
      @CookieValue(name = IdpSessions.COOKIE, required = false) @Nullable String session) {
    IdpSessions.SignedIn signedIn = sessions.read(session);
    String here =
        request.getQueryString() == null
            ? "/verify-email"
            : "/verify-email?" + request.getQueryString();
    String signIn = "/login?return_to=" + Web.encode(here);
    VerifyEmailResult result;
    try {
      result =
          token.isEmpty()
              ? new VerifyEmailResult.Invalid()
              : identity.verifyEmail(token, signedIn == null ? null : signedIn.userId());
    } catch (Exception e) {
      return Web.page(
          HttpStatus.INTERNAL_SERVER_ERROR,
          outcomePage("Verification is unavailable", "Try the link again later.", null));
    }
    return switch (result) {
      case VerifyEmailResult.Success success ->
          Web.page(
              HttpStatus.OK,
              outcomePage("Email verified", "Your email address is confirmed.", null));
      case VerifyEmailResult.Expired expired ->
          Web.page(
              HttpStatus.BAD_REQUEST,
              outcomePage(
                  "Verification link expired",
                  "Verification links are single-use and expire after 24 hours. Sign in and"
                      + " request a fresh one.",
                  null));
      case VerifyEmailResult.SignInRequired required ->
          Web.page(
              HttpStatus.UNAUTHORIZED,
              outcomePage(
                  "Sign in to verify your email",
                  "Sign in to the account this link was sent for, then open the link again.",
                  signIn));
      case VerifyEmailResult.WrongAccount wrong ->
          Web.page(
              HttpStatus.FORBIDDEN,
              outcomePage(
                  "This link is for another account",
                  "Sign in as the account this link was sent for, then open the link again.",
                  signIn));
      case VerifyEmailResult.Invalid invalid ->
          Web.page(
              HttpStatus.BAD_REQUEST,
              outcomePage(
                  "Verification link invalid", "This link is invalid or was already used.", null));
    };
  }

  private static String outcomePage(String title, String detail, @Nullable String signIn) {
    return """
    <!doctype html>
    <title>%1$s</title>
    <h1>%1$s</h1>
    <p>%2$s</p>
    <p><a href="%3$s">Sign in</a></p>\
    """
        .formatted(title, detail, Web.escape(signIn == null ? "/auth/login" : signIn));
  }
}
