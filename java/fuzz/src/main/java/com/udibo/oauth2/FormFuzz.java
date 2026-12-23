package com.udibo.oauth2;

import java.util.List;

/**
 * Fuzzes form decoding, the authentication request parameters and the scope inside it; every name
 * the form lists is one it has.
 */
public final class FormFuzz {
  private static final List<String> PROMPTS = List.of("none", "login", "consent", "select_account");

  private FormFuzz() {}

  /**
   * One input.
   *
   * @param input the form body
   */
  public static void fuzzerTestOneInput(byte[] input) {
    Form form = Form.parse(input);
    try {
      AuthenticationRequest.parse(form, PROMPTS);
    } catch (OAuth2Exception e) {
      // Refused.
    }
    try {
      Scope.parseNullable(form.first("scope"));
    } catch (ScopeSyntaxException e) {
      // Refused.
    }
    try {
      Grants.resourceIndicatorOf(form);
    } catch (OAuth2Exception e) {
      // Refused.
    }
    for (String name : form.names()) {
      Fuzz.check(form.has(name) && form.first(name) != null, "a listed name is missing: " + name);
    }
  }
}
