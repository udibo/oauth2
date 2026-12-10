package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.ReturnTo;
import com.udibo.oauth2.Secret;
import com.udibo.oauth2.bff.Bff;
import com.udibo.oauth2.identity.IdentityErrorCode;
import com.udibo.oauth2.identity.IdentityException;
import com.udibo.oauth2.identity.IdentityService;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * Sign-in and sign-out for the identity provider.
 *
 * <p>{@code /login} checks the password with {@link IdentityService#signIn}, which throttles by
 * identifier and holds every failure to the same floor, so an unknown username answers no faster
 * than a wrong password. It opens an IDP session and returns to {@code return_to} (usually the
 * authorize URL the authorize hook left), allowing same-origin paths only.
 *
 * <p>{@code /create-account} is reached two ways. From the home page there is no authorize request
 * in flight, so after sign-up it starts a fresh BFF sign-in; from the sign-in form's link, {@code
 * return_to} is the authorize URL whose {@code state} is already minted, so it resumes that. {@link
 * Bff#loginContinuation} makes that choice.
 *
 * <p>Left out, as a real app would add them: CSRF protection on these forms and a captcha.
 */
@RestController
class AccountController {
  private final IdentityService<DemoUser> identity;
  private final IdpSessions sessions;
  private final DemoUsers users;
  private final Bff bff;

  AccountController(
      IdentityService<DemoUser> identity, IdpSessions sessions, DemoUsers users, Bff bff) {
    this.identity = identity;
    this.sessions = sessions;
    this.users = users;
    this.bff = bff;
  }

  @GetMapping("/login")
  ResponseEntity<String> loginForm(
      @RequestParam(name = "return_to", required = false) @Nullable String returnTo) {
    return Web.page(HttpStatus.OK, loginPage(ReturnTo.safe(returnTo, "/"), null));
  }

  @PostMapping("/login")
  ResponseEntity<String> login(
      @RequestParam(defaultValue = "") String username,
      @RequestParam(defaultValue = "") String password,
      @RequestParam(name = "return_to", required = false) @Nullable String returnTo) {
    String back = ReturnTo.safe(returnTo, "/");
    Optional<DemoUser> user;
    try {
      // A password that reads as the redacted placeholder cannot be a Secret; it is simply wrong.
      user =
          Secret.isPlaceholder(password)
              ? Optional.empty()
              : identity.signIn(username, Secret.of(password));
    } catch (IdentityException e) {
      if (e.code() == IdentityErrorCode.RATE_LIMITED) {
        return Web.page(
            HttpStatus.TOO_MANY_REQUESTS, loginPage(back, "Too many attempts. Try again later."));
      }
      return Web.page(HttpStatus.INTERNAL_SERVER_ERROR, loginPage(back, "Sign-in is unavailable."));
    } catch (Exception e) {
      return Web.page(HttpStatus.INTERNAL_SERVER_ERROR, loginPage(back, "Sign-in is unavailable."));
    }
    if (user.isEmpty()) {
      return Web.page(HttpStatus.UNAUTHORIZED, loginPage(back, "Invalid username or password."));
    }
    return Web.redirect(back, sessions.start(user.get().id(), back));
  }

  @GetMapping("/create-account")
  ResponseEntity<String> createAccountForm(
      @RequestParam(name = "return_to", required = false) @Nullable String returnTo) {
    return Web.page(HttpStatus.OK, createAccountPage(ReturnTo.safe(returnTo, "/"), null));
  }

  @PostMapping("/create-account")
  ResponseEntity<String> createAccount(
      @RequestParam(defaultValue = "") String username,
      @RequestParam(defaultValue = "") String name,
      @RequestParam(defaultValue = "") String email,
      @RequestParam(defaultValue = "") String password,
      @RequestParam(name = "return_to", required = false) @Nullable String returnTo) {
    String back = ReturnTo.safe(returnTo, "/");
    String trimmed = username.trim();
    if (trimmed.isEmpty() || password.isEmpty()) {
      return Web.page(
          HttpStatus.BAD_REQUEST, createAccountPage(back, "Username and password are required."));
    }
    if (users.findByUsername(trimmed) != null) {
      return Web.page(HttpStatus.CONFLICT, createAccountPage(back, "That username is taken."));
    }
    if (Secret.isPlaceholder(password)) {
      return Web.page(
          HttpStatus.UNPROCESSABLE_CONTENT, createAccountPage(back, "Choose another password."));
    }
    Map<String, Object> profile = new LinkedHashMap<>();
    profile.put("username", trimmed);
    profile.put("name", name.trim());
    profile.put("email", email.trim());
    DemoUser user;
    try {
      user = identity.signUp(Secret.of(password), profile);
    } catch (IdentityException e) {
      if (e.code() == IdentityErrorCode.WEAK_PASSWORD) {
        return Web.page(
            HttpStatus.UNPROCESSABLE_CONTENT,
            createAccountPage(back, "Password must be at least 8 characters."));
      }
      return Web.page(
          HttpStatus.INTERNAL_SERVER_ERROR, createAccountPage(back, "Sign-up is unavailable."));
    } catch (Exception e) {
      return Web.page(
          HttpStatus.INTERNAL_SERVER_ERROR, createAccountPage(back, "Sign-up is unavailable."));
    }
    String userEmail = user.email();
    if (userEmail != null) {
      try {
        identity.requestEmailVerification(user.id(), userEmail);
      } catch (Exception e) {
        return Web.page(
            HttpStatus.INTERNAL_SERVER_ERROR, createAccountPage(back, "Sign-up is unavailable."));
      }
    }
    return Web.redirect(bff.loginContinuation(back), sessions.start(user.id(), back));
  }

  /** Ends the IDP session, then returns to a same-origin {@code return_to} or answers 204. */
  @PostMapping("/logout")
  ResponseEntity<String> logout(
      @CookieValue(name = IdpSessions.COOKIE, required = false) @Nullable String session,
      @RequestParam(name = "return_to", required = false) @Nullable String returnTo) {
    String cleared = sessions.end(session);
    String back = ReturnTo.safe(returnTo, "");
    if (back.isEmpty()) {
      return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, cleared).build();
    }
    return Web.redirect(back, cleared);
  }

  private String createAccountPage(String returnTo, @Nullable String error) {
    String signIn = Web.escape(bff.loginContinuation(returnTo));
    return """
    <!doctype html>
    <title>Create account</title>
    <h1>Create your account</h1>
    %s
    <form method="post" action="/create-account">
      <input type="hidden" name="return_to" value="%s">
      <p>
        <label>Username <input name="username" autocomplete="username" required></label>
      </p>
      <p>
        <label>Name <input name="name" autocomplete="name"></label>
      </p>
      <p>
        <label>Email <input name="email" type="email" autocomplete="email"></label>
      </p>
      <p>
        <label>Password <input name="password" type="password" autocomplete="new-password" required></label>
      </p>
      <button type="submit">Create account</button>
    </form>
    <p style="font-size:smaller;color:#666">
      Already have an account? <a href="%s">Sign in</a>
    </p>
    """
        .formatted(Web.errorLine(error), Web.escape(returnTo), signIn);
  }

  static String loginPage(String returnTo, @Nullable String error) {
    String create = Web.escape("/create-account?return_to=" + Web.encode(returnTo));
    return """
    <!doctype html>
    <title>Sign in</title>
    <h1>Sign in</h1>
    %s
    <form method="post" action="/login">
      <input type="hidden" name="return_to" value="%s">
      <p>
        <label>Username <input name="username" autocomplete="username" required></label>
      </p>
      <p>
        <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
      </p>
      <button type="submit">Sign in</button>
    </form>
    <p style="font-size:smaller">
      <a href="%s">Create account</a> &middot;
      <a href="/forgot-password">Forgot password?</a>
    </p>
    <p style="font-size:smaller;color:#666">
      Demo credentials: <code>admin</code> / <code>password</code> or <code>user</code> / <code>password</code>
    </p>
    """
        .formatted(Web.errorLine(error), Web.escape(returnTo), create);
  }
}
