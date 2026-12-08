package com.example.consumer;

import com.udibo.oauth2.ErrorCode;
import com.udibo.oauth2.OAuth2Exception;
import com.udibo.oauth2.Scope;
import com.udibo.oauth2.Secret;

/** Fails with a non-zero exit when the published artifacts do not behave as documented. */
public final class Main {
  private Main() {}

  public static void main(String[] args) {
    OAuth2Exception error =
        OAuth2Exception.of(ErrorCode.Standard.INVALID_GRANT, "The code has expired.");
    String body = error.toOAuth2Json();
    check(
        body.equals(
            "{\"error\":\"invalid_grant\",\"error_description\":\"The code has expired.\"}"),
        body);
    check(error.toJson().contains("\"status\":400"), error.toJson());
    Scope scope = Scope.parse("read write read");
    check(scope.toString().equals("read write"), scope.toString());
    Secret secret = Secret.of("s3cr3t");
    check(("token=" + secret).equals("token=[REDACTED]"), "secret printed its value");
    System.out.println("udibo-oauth2 consumer check passed");
  }

  private static void check(boolean ok, String message) {
    if (!ok) {
      throw new AssertionError(message);
    }
  }
}
