package com.udibo.oauth2.examples.ownauth;

import com.udibo.oauth2.DeviceAuthorization;
import com.udibo.oauth2.DeviceAuthorizationKey;
import com.udibo.oauth2.Scope;
import org.jspecify.annotations.Nullable;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * The device verification page (RFC 8628): a signed-in user enters the code a device shows, then
 * approves or denies it. The approval stores the requested scope narrowed to what the user may
 * grant.
 */
@RestController
class DeviceController {
  private final IdpSessions sessions;
  private final DemoUsers users;
  private final SessionBoundDevices devices;

  DeviceController(IdpSessions sessions, DemoUsers users, SessionBoundDevices devices) {
    this.sessions = sessions;
    this.users = users;
    this.devices = devices;
  }

  private static ResponseEntity<String> signIn(String userCode) {
    String back = userCode.isEmpty() ? "/device" : "/device?user_code=" + Web.encode(userCode);
    return Web.redirect("/login?return_to=" + Web.encode(back));
  }

  private @Nullable DemoUser signedIn() {
    IdpSessions.SignedIn session = sessions.read(IssuerSession.current().idpSession());
    return session == null ? null : users.user(session.userId());
  }

  @GetMapping("/device")
  ResponseEntity<String> show(
      @RequestParam(name = "user_code", required = false) @Nullable String userCode,
      @RequestParam(required = false) @Nullable String error) {
    if (signedIn() == null) {
      return signIn(userCode == null ? "" : userCode);
    }
    return Web.page(HttpStatus.OK, entryPage(userCode, error));
  }

  @PostMapping("/device")
  ResponseEntity<String> submit(
      @RequestParam(name = "user_code", defaultValue = "") String rawCode,
      @RequestParam(defaultValue = "") String decision) {
    String userCode = rawCode.trim();
    DemoUser user = signedIn();
    if (user == null) {
      return signIn(userCode);
    }
    DeviceAuthorization<DemoClient, DemoUser> authorization;
    try {
      authorization = userCode.isEmpty() ? null : devices.getByUserCode(userCode);
    } catch (Exception e) {
      authorization = null;
    }
    if (authorization == null) {
      return Web.page(HttpStatus.BAD_REQUEST, entryPage(userCode, "Unknown code."));
    }
    if (decision.isEmpty()) {
      return Web.page(HttpStatus.OK, approvalPage(userCode, authorization.client().id()));
    }
    DeviceAuthorizationKey key = DeviceAuthorizationKey.of(authorization);
    boolean approve = decision.equals("approve");
    try {
      if (approve) {
        Scope requested = authorization.scope();
        devices.approve(
            key, user, requested == null ? null : requested.intersection(user.maxScope()));
      } else {
        devices.deny(key);
      }
    } catch (Exception e) {
      return Web.page(
          HttpStatus.BAD_REQUEST, entryPage(userCode, "This code was already used or expired."));
    }
    String message = approve ? "Device approved. You can return to the device." : "Device denied.";
    return Web.page(
        HttpStatus.OK, "<!doctype html>\n<title>Done</title>\n<h1>" + message + "</h1>");
  }

  private static String entryPage(@Nullable String userCode, @Nullable String error) {
    return """
    <!doctype html>
    <title>Authorize a device</title>
    <h1>Authorize a device</h1>
    %s
    <p>Enter the code shown on your device.</p>
    <form method="post" action="/device">
      <input name="user_code" required autofocus value="%s">
      <button type="submit">Continue</button>
    </form>
    <p style="font-size:smaller;color:#666">
      The <code>user_code</code> identifies the device asking for access; you
      already signed in, so any approval here will issue the token to your
      account.
    </p>
    """
        .formatted(Web.errorLine(error), Web.escape(userCode));
  }

  private static String approvalPage(String userCode, String clientId) {
    String code = Web.escape(userCode);
    return """
    <!doctype html>
    <title>Authorize device</title>
    <h1>Authorize <em>%s</em>?</h1>
    <p>Code: <code>%s</code></p>
    <form method="post" action="/device">
      <input type="hidden" name="user_code" value="%s">
      <button name="decision" value="approve" type="submit">Approve</button>
      <button name="decision" value="deny" type="submit">Deny</button>
    </form>
    """
        .formatted(Web.escape(clientId), code, code);
  }
}
